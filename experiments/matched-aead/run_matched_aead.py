"""R2-1 paired native-object benchmark. Research-only keys, no clinical output retained."""
import argparse, csv, hashlib, importlib.util, json, os, platform, random, statistics, struct, subprocess, sys, tempfile, time, types
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'source'),str(ROOT/'source/replay-receiver')]
METHODS=('AMIE-Q64','AES-256-GCM')
def sha(b): return hashlib.sha256(b).hexdigest()
def timed(fn,*a,**kw):
    t=time.perf_counter_ns(); result=fn(*a,**kw);return result,(time.perf_counter_ns()-t)/1e9
def frozen():
    expected=json.loads((ROOT/'frozen_source_sha256.json').read_text()); actual={n:sha((ROOT/'source'/n).read_bytes()) for n in expected}
    if actual!=expected: raise RuntimeError('Frozen source mismatch')
    return actual
def preflight(root):
    jobs=[]
    for mod,folder,m in [('MR','data/selected','selected_images.csv'),('CT','data/ct_lidc_selected','selected_ct_images.csv')]:
        d=root/folder
        with (d/m).open(encoding='utf-8-sig',newline='') as f: rows=list(csv.DictReader(f))
        names={('image' if mod=='MR' else 'ct')+f'_{i:03d}.dcm' for i in range(1,101)}
        if len(rows)!=100 or {r['destination_name'] for r in rows}!=names: raise ValueError('manifest names/count')
        for r in sorted(rows,key=lambda r:r['destination_name']):
            p=d/r['destination_name']; raw=p.read_bytes()
            if len(raw)!=int(r['source_size_bytes']) or sha(raw)!=r['sha256']: raise ValueError('manifest mismatch '+p.name)
            jobs.append((mod,p))
    return jobs

def build(root,out):
    subprocess.run(['go','build','-o',str(out),'.'],cwd=root,check=True)
def send(method,path,key,nonce,ex):
    if method==METHODS[0]:
        import native_dicom_authenticated_package_CFP9 as native
        from native_dicom_package_serialization_CFP9 import serialize_native_dicom_package
        pkg,e=native.encrypt_native_dicom_package(path,key,session_nonce=nonce,executor=ex)
        return serialize_native_dicom_package(pkg),len(e['original_pixel_data'])
    from matched_aead import send as aes_send
    return aes_send(path,key,nonce)
def py_recover(method,blob,key,ex):
    if method==METHODS[0]:
        from native_dicom_package_serialization_CFP9 import deserialize_native_dicom_package
        from native_dicom_authenticated_package_CFP9 import decrypt_native_dicom_package
        p=deserialize_native_dicom_package(blob); rec,e=decrypt_native_dicom_package(p,key,executor=ex)
        if not e['outer_authentication_verified'] or not e['inner_authentication_verified']: raise RuntimeError('HMAC evidence')
        return rec
    from matched_aead import open_package
    return open_package(blob,key)[0]
class Rejected(Exception): pass

def cli(method,binary,p,key,auth_only,out=None):
    args=[str(binary),'-package',str(p),'-key-hex',key.hex()]
    if auth_only: args+=['-auth-only']
    else: args+=['-out-dicom',str(out)]
    cp=subprocess.run(args,capture_output=True,text=True,timeout=120)
    if cp.returncode:
        if cp.returncode!=1 or not cp.stderr.startswith('FAIL:'): raise RuntimeError('unexpected receiver failure: '+str(cp.returncode))
        raise Rejected(cp.stderr.strip()[:220])
    r=json.loads(cp.stdout)
    if r.get('pass') is not True or (method==METHODS[0] and not (r.get('inner_hmac_verified') is True and r.get('outer_hmac_verified') is True)) or (method==METHODS[1] and r.get('aead_verified') is not True): raise RuntimeError('receiver evidence')
    return r

def receive(method,binary,blob,key,cache,scratch):
    from hardened_replay_cache import replay_key_namespace
    ns=replay_key_namespace(key); fingerprint=sha(blob)
    with tempfile.TemporaryDirectory(dir=scratch,prefix='snapshot-') as td:
        p=Path(td)/'packet'; out=Path(td)/'recovered.dcm'
        with p.open('xb') as f:
            if os.name=='posix': os.chmod(p,0o600)
            f.write(blob);f.flush();os.fsync(f.fileno())
        auth,auth_s=timed(cli,method,binary,p,key,True)
        if auth['serialized_package_sha256']!=fingerprint or out.exists(): raise RuntimeError('auth snapshot mismatch')
        if method==METHODS[0]:
            # Same nonce extraction from the authenticated snapshot; no untrusted reservation.
            spans=field_spans(blob,method); nonce=bytes.fromhex(json.loads(blob[slice(*spans['amie-metadata'])])['session_nonce_hex'])
        else:
            nonce=bytes.fromhex(auth['nonce_hex'])
        _,reserve_s=timed(cache.reserve,key_namespace=ns,nonce=nonce,package_fingerprint=fingerprint)
        r,full_s=timed(cli,method,binary,p,key,False,out)
        rec=out.read_bytes()
        if r['native_dicom_decrypted'] is not True or r['serialized_package_sha256']!=fingerprint or r['recovered_dicom_sha256']!=sha(rec): raise RuntimeError('full receiver evidence')
        _,commit_s=timed(cache.mark_accepted,key_namespace=ns,nonce=nonce)
        return rec,dict(auth_process_s=auth_s,full_process_s=full_s,reserve_s=reserve_s,commit_s=commit_s)

def receive_aes_once(binary,blob,key,cache,scratch):
    # Secondary latency sensitivity: one GCM Open, private temporary output
    # before reserve; no return/delivery until durable commit. Different staging.
    from hardened_replay_cache import replay_key_namespace
    ns=replay_key_namespace(key); fingerprint=sha(blob)
    with tempfile.TemporaryDirectory(dir=scratch,prefix='single-open-') as td:
        p=Path(td)/'packet';out=Path(td)/'recovered.dcm'
        with p.open('xb') as f:
            if os.name=='posix':os.chmod(p,0o600)
            f.write(blob);f.flush();os.fsync(f.fileno())
        r=cli(METHODS[1],binary,p,key,False,out)
        if r['serialized_package_sha256']!=fingerprint or r['native_dicom_decrypted'] is not True:raise RuntimeError('single-open evidence')
        nonce=bytes.fromhex(r['nonce_hex']);cache.reserve(key_namespace=ns,nonce=nonce,package_fingerprint=fingerprint)
        rec=out.read_bytes()
        if r['recovered_dicom_sha256']!=sha(rec):raise RuntimeError('single-open output hash')
        cache.mark_accepted(key_namespace=ns,nonce=nonce)
        return rec

def field_spans(blob,method):
    from matched_aead import MAGIC
    from native_dicom_package_serialization_CFP9 import PACKAGE_MAGIC
    off=len(PACKAGE_MAGIC if method==METHODS[0] else MAGIC); count=struct.unpack_from('>H',blob,off)[0];off+=2; spans={}
    for _ in range(count):
        n=struct.unpack_from('>H',blob,off)[0];off+=2; label=blob[off:off+n].decode('ascii');off+=n;size=struct.unpack_from('>Q',blob,off)[0];off+=8;spans[label]=(off,off+size);off+=size
    if off!=len(blob): raise RuntimeError('span mismatch')
    return spans

def mutation_cases(blob,method,key):
    spans=field_spans(blob,method)
    def flip(pos):
        x=bytearray(blob); x[pos]^=1; return bytes(x)
    def json_flip(label,field):
        a,b=spans[label]; token=('"'+field+'":"').encode();pos=blob.index(token,a,b)+len(token);x=bytearray(blob);x[pos]=ord('1') if x[pos]==ord('0') else ord('0');return bytes(x)
    cipher='amie-ciphertext' if method==METHODS[0] else 'aead-sealed'
    meta='amie-metadata' if method==METHODS[0] else 'aead-metadata'
    for label in ('dicom-prefix','dicom-suffix'):
        a,b=spans[label]
        if b>a: yield label,flip(a),key
    yield 'context',json_flip('dicom-context','dicom_prefix_sha256'),key
    yield 'metadata_nonce',json_flip(meta,'session_nonce_hex'),key
    yield 'ciphertext',flip(spans[cipher][0]),key
    yield 'tag',flip(spans['dicom-outer-tag' if method==METHODS[0] else cipher][1]-1),key
    yield 'wrong_key',blob,bytes([key[0]^1])+key[1:]
    yield 'trailing_bytes',blob+b'\x00',key

def expect_rejected(method,binary,blob,key,cache,scratch,expected,label=None):
    from hardened_replay_cache import ReplayDetectedError
    before=cache.count_entries()
    try: receive(method,binary,blob,key,cache,scratch)
    except (Rejected,ReplayDetectedError) as e:
        if not isinstance(e,expected): raise RuntimeError('wrong rejection category') from e
        if cache.count_entries()!=before: raise RuntimeError('rejection mutated replay state')
        if isinstance(e,Rejected):
            want=('FAIL: trailing bytes after 7th frame' if method==METHODS[0] else 'FAIL: trailing/empty') if label=='trailing_bytes' else ('FAIL: outer HMAC authentication failed' if method==METHODS[0] else 'FAIL: GCM authentication failed')
            if str(e)!=want:raise RuntimeError('unexpected rejection reason: '+str(e)) from e
        return 'replay' if isinstance(e,ReplayDetectedError) else str(e)
    raise RuntimeError('unexpected acceptance')

def aggregate(rows):
    out=[]
    for mod in sorted({r['modality'] for r in rows}):
        groups={m:{} for m in METHODS}
        for r in rows:
            if r['modality']==mod: groups[r['method']].setdefault(r['name'],[]).append(r)
        names=sorted(groups[METHODS[0]]); assert set(names)==set(groups[METHODS[1]])
        for method in METHODS:
            g=groups[method]; per=[{k:statistics.mean(r[k] for r in g[n]) for k in ('sender_s','receiver_s','roundtrip_s','application_elapsed_s','auth_process_s','full_process_s','reserve_s','commit_s')}|{k:g[n][0][k] for k in ('pixel_bytes','original_bytes','package_bytes')} for n in names]
            q=dict(modality=mod,method=method,images=len(per),executions=sum(len(x) for x in g.values()),pixel_bytes=sum(x['pixel_bytes'] for x in per),original_bytes=sum(x['original_bytes'] for x in per),package_bytes=sum(x['package_bytes'] for x in per))
            q['storage_overhead_percent']=100*(q['package_bytes']/q['original_bytes']-1)
            for k in ('sender_s','receiver_s','roundtrip_s','application_elapsed_s','auth_process_s','full_process_s','reserve_s','commit_s'):
                v=[x[k] for x in per];q[k+'_mean']=statistics.mean(v);q[k+'_sd']=statistics.stdev(v) if len(v)>1 else None;q[k+'_median']=statistics.median(v)
                if k in ('sender_s','receiver_s','roundtrip_s','application_elapsed_s'):q[k+'_pixel_MB_s']=q['pixel_bytes']/sum(v)/1e6
            if method==METHODS[1]:
                for k in ('single_open_receiver_s','single_open_roundtrip_s'):
                    vals=[statistics.mean(r[k] for r in g[n]) for n in names];q[k+'_mean']=statistics.mean(vals);q[k+'_sd']=statistics.stdev(vals) if len(vals)>1 else None;q[k+'_pixel_MB_s']=q['pixel_bytes']/sum(vals)/1e6
            out.append(q)
        # paired bootstrap of per-image mean differences, not treating repeated timings as independent subjects
        for k in ('sender_s','receiver_s','roundtrip_s','application_elapsed_s'):
            d=[statistics.mean(r[k] for r in groups[METHODS[0]][n])-statistics.mean(r[k] for r in groups[METHODS[1]][n]) for n in names]
            rng=random.Random(2026); ci=sorted(statistics.mean(rng.choices(d,k=len(d))) for _ in range(5000)) if len(d)>1 else None
            out.append(dict(modality=mod,comparison='AMIE minus AES-GCM',operation=k,images=len(d),paired_mean_difference_s=statistics.mean(d),bootstrap_95_percent_CI_s=[ci[124],ci[4874]] if ci else None))
    return out

def main():
    a=argparse.ArgumentParser();g=a.add_mutually_exclusive_group(required=True);g.add_argument('--smoke',action='store_true');g.add_argument('--dataset-dir',type=Path)
    a.add_argument('--layout-diagnostic',action='store_true',help='synthetic fixture only, no actual pydicom parser');a.add_argument('--repeats',type=int,default=3);a.add_argument('--workers',type=int,default=8);a.add_argument('--report',type=Path,required=True);a.add_argument('--scratch-dir',type=Path,help='operator-approved protected temporary directory')
    args=a.parse_args();
    if args.report.exists() or args.repeats<1 or args.workers!=8 or (args.layout_diagnostic and not args.smoke):a.error('new report, repeats >=1, workers=8, diagnostic only with smoke')
    if args.layout_diagnostic:
        if importlib.util.find_spec('pydicom') is None:
            p=types.ModuleType('pydicom');d=types.ModuleType('pydicom.dataset');d.Dataset=type('Dataset',(),{});p.dataset=d;p.dcmread=lambda *a,**k: (_ for _ in ()).throw(RuntimeError('diagnostic shim'));sys.modules['pydicom']=p;sys.modules['pydicom.dataset']=d
        import native_dicom_authenticated_package_CFP9 as native
        from dicom_native_adapter import NativePixelLayout
        native.read_native_pixel_layout=lambda path:NativePixelLayout(128,128,1,1,16,12,11,0,'MONOCHROME2','1.2.840.10008.1.2.1',2,32768,128,256)
    import numpy, pydicom, cryptography
    from hardened_replay_cache import HardenedReplayCache,ReplayDetectedError
    from v4_secure_pipeline import ALGORITHM_VERSION
    assert ALGORITHM_VERSION=='AMIE-BakerChen-Q64-v3'
    source=frozen();jobs=[('SYN',ROOT/'synthetic/fixture.dcm')] if args.smoke else preflight(args.dataset_dir)
    report=dict(algorithm=ALGORITHM_VERSION,baseline='AES-256-GCM-Native-v1',scope='synthetic smoke' if args.smoke else '100 MR + 100 CT native objects',layout_diagnostic=args.layout_diagnostic,manifest_verified=not args.smoke,platform=platform.platform(),python=sys.version,processor=platform.processor(),cpu_count=os.cpu_count(),go=subprocess.check_output(['go','version'],text=True).strip(),numpy=numpy.__version__,pydicom=getattr(pydicom,'__version__','shim'),cryptography=cryptography.__version__,workers=args.workers,repeats=args.repeats,run_id=os.urandom(12).hex(),source_sha256=source,new_source_sha256={n:sha((ROOT/n).read_bytes()) for n in ('run_matched_aead.py','matched_aead.py','aead-go/main.go','aead-go/go.mod')},rows=[],security=[],completed=False,pass_=False)
    def save():
        p=args.report.with_suffix(args.report.suffix+'.tmp');p.write_text(json.dumps(report,indent=2),encoding='utf-8');p.replace(args.report)
    save(); key=os.urandom(32); nonce_prefix=os.urandom(8); counter=0
    def next_nonce():
        nonlocal counter
        counter+=1;return nonce_prefix+counter.to_bytes(8,'big')
    with tempfile.TemporaryDirectory(dir=args.scratch_dir,prefix='r21-') as td, ProcessPoolExecutor(max_workers=args.workers) as ex:
        scratch=Path(td); exe='.exe' if os.name=='nt' else ''; binaries={METHODS[0]:scratch/('amie'+exe),METHODS[1]:scratch/('aes'+exe)}
        build(ROOT/'source/go-receiver',binaries[METHODS[0]]);build(ROOT/'aead-go',binaries[METHODS[1]])
        paths={m:scratch/(str(i)+'.sqlite') for i,m in enumerate(METHODS)};caches={m:HardenedReplayCache.provision(paths[m],receiver_id='R21-'+str(i)) for i,m in enumerate(METHODS)}
        single=HardenedReplayCache.provision(scratch/'aes_single.sqlite',receiver_id='R21-AES-single')
        def trial(m,path,measure,mod,rep,security=False):
            original=path.read_bytes();nonce=next_nonce();t0=time.perf_counter_ns();(blob,pixel),sender=timed(send,m,path,key,nonce,ex)
            # Negative controls precede valid delivery to test no replay-state poisoning.
            controls=[]
            if security:
                for label,b,k in mutation_cases(blob,m,key):
                    reason=expect_rejected(m,binaries[m],b,k,caches[m],scratch,Rejected,label);controls.append(dict(test=label,reason=reason,passed=True))
            # keep negative traffic out of measured positive reception in separate trial (below)
            extra={}
            (rec,parts),receiver=timed(receive,m,binaries[m],blob,key,caches[m],scratch)
            application_elapsed=(time.perf_counter_ns()-t0)/1e9
            if m==METHODS[1] and not security:
                one,one_s=timed(receive_aes_once,binaries[m],blob,key,single,scratch)
                if one!=original:raise RuntimeError('single-open recovery mismatch')
                extra=dict(single_open_receiver_s=one_s,single_open_roundtrip_s=sender+one_s,single_open_exact=True)
            if rec!=original:raise RuntimeError('Go recovery mismatch')
            from hardened_replay_cache import replay_key_namespace
            if caches[m].get_state(key_namespace=replay_key_namespace(key),nonce=nonce)!='accepted':raise RuntimeError('missing accepted record')
            if security:
                if py_recover(m,blob,key,ex)!=original:raise RuntimeError('Python recovery mismatch')
                reason=expect_rejected(m,binaries[m],blob,key,caches[m],scratch,ReplayDetectedError);controls.append(dict(test='immediate_replay',reason=reason,passed=True))
                caches[m].close();caches[m]=HardenedReplayCache.open(paths[m],receiver_id='R21-'+str(METHODS.index(m)))
                reason=expect_rejected(m,binaries[m],blob,key,caches[m],scratch,ReplayDetectedError);controls.append(dict(test='reopen_replay',reason=reason,passed=True))
                report['security'].append(dict(method=m,modality=mod,name=path.name,python_exact=True,go_exact=True,controls=controls))
            if measure:report['rows'].append(dict(method=m,modality=mod,name=path.name,repeat=rep,pixel_bytes=pixel,original_bytes=len(original),package_bytes=len(blob),sender_s=sender,receiver_s=receiver,roundtrip_s=sender+receiver,application_elapsed_s=application_elapsed,exact=True,**parts,**extra))
            spans=field_spans(blob,m)
            return tuple(sha(blob[slice(*spans[l])]) for l in ('dicom-prefix','dicom-suffix','dicom-context'))+(pixel,len(original))
        try:
            for m in METHODS:trial(m,jobs[0][1],False,jobs[0][0],0)
            for i,(mod,path) in enumerate(jobs):
                for r in range(args.repeats):
                    order=METHODS if (i+r)%2==0 else METHODS[::-1]
                    checks=[trial(m,path,True,mod,r+1) for m in order]
                    if checks[0]!=checks[1]:raise RuntimeError('unmatched clear context or logical payload')
                    for row in report['rows'][-2:]:row['matched_clear_fields']=True
                # Separate security campaign, no contaminated timing observations.
                security_pair=[trial(m,path,False,mod,0,security=True) for m in METHODS]
                if security_pair[0]!=security_pair[1]:raise RuntimeError('unmatched security campaign context')
                save();print(mod,path.name,'PASS',flush=True)
        finally:
            for c in caches.values():c.close()
            single.close()
    expected=len(jobs)*args.repeats*2;assert len(report['rows'])==expected and len(report['security'])==len(jobs)*2
    report['summary']=aggregate(report['rows']);report['aes_single_open_measured']=sum(r.get('single_open_exact',False) for r in report['rows']);report['negative_controls']=sum(len(x['controls']) for x in report['security']);report['python_positive_controls']=len(report['security']);report['go_positive_controls']=len(report['security']);report['measured_roundtrips']=expected;report['completed']=report['pass_']=True;save();print(f'PASS: {expected} measured roundtrips; {report["negative_controls"]} negative controls; report: {args.report}')
if __name__=='__main__':main()
