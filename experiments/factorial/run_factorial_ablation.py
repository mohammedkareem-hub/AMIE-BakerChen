"""R2-2 full factorial, paired by normalized MR image. No clinical output saved."""
import argparse,csv,hashlib,json,os,platform,random,sys,time,uuid
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor,as_completed
from collections import defaultdict
import numpy as np
ROOT=Path(__file__).resolve().parent
FACTORS=('C','B','F','G','X'); CELLS=tuple(f'{i:05b}' for i in range(32))
METRICS=('npcr_percent','uaci_percent','entropy','reduced_chi_square','mean_abs_corr','encrypt_s','decrypt_s')
def sha(b): return hashlib.sha256(b).hexdigest()
def frozen():
    e=json.loads((ROOT/'frozen_source_sha256.json').read_text()); a={n:sha((ROOT/'source'/n).read_bytes()) for n in e}
    if e!=a: raise RuntimeError('Frozen source mismatch')
    return a
def jobs_from(root):
    d=root/'data/selected'
    with (d/'selected_images.csv').open(encoding='utf-8-sig',newline='') as f: rows=list(csv.DictReader(f))
    if len(rows)!=100 or {r['destination_name'] for r in rows}!={f'image_{i:03d}.dcm' for i in range(1,101)}: raise RuntimeError('Manifest names/count')
    canonical=sorted((r['destination_name'],int(r['source_size_bytes']),r['sha256']) for r in rows)
    digest_path=d/'frozen_manifest_sha256.txt'
    if not digest_path.is_file(): raise RuntimeError('Supply the privately retained frozen manifest digest; never commit it')
    expected_digest=digest_path.read_text(encoding='ascii').strip().lower()
    if len(expected_digest)!=64 or any(c not in '0123456789abcdef' for c in expected_digest): raise RuntimeError('Invalid private manifest digest')
    if sha(json.dumps(canonical,separators=(',',':')).encode())!=expected_digest: raise RuntimeError('Manifest differs from supplied frozen R1 dataset digest')
    for r in rows:
        p=d/r['destination_name']; data=p.read_bytes()
        if len(data)!=int(r['source_size_bytes']) or sha(data)!=r['sha256']: raise RuntimeError('Manifest mismatch '+p.name)
    return [(i,d/f'image_{i:03d}.dcm') for i in range(1,101)]
def timed(fn,*a):
    t=time.perf_counter_ns(); v=fn(*a); return v,(time.perf_counter_ns()-t)/1e9

def run_image(job):
    i,src=job
    from factorial_engine import variant,encrypt,decrypt,p
    from metrics import calculate_correlations
    if isinstance(src,Path):
        from dicom_loader import load_dicom_as_uint8
        x=load_dicom_as_uint8(src)
    else: x=src
    assert x.ndim==2 and x.dtype==np.uint8
    y=x.copy(); y[x.shape[0]//2,x.shape[1]//2]^=np.uint8(1)
    nonce=hashlib.sha256(b'R2-2|paired test only|'+i.to_bytes(8,'big')).digest()[:16]
    order=list(CELLS);random.Random(20261222+i).shuffle(order)
    # The full cell calls the unmodified frozen engine. Warm-up excluded.
    with variant('11111'):
        w=np.arange(64,dtype=np.uint8).reshape(8,8)
        assert np.array_equal(w,decrypt(encrypt(w,b'\x00'*16)))
    rows=[]
    for cell in order:
        with variant(cell):
            q,te=timed(encrypt,x,nonce); rec,td=timed(decrypt,q)
            z=encrypt(y,nonce); rec2=decrypt(z)
            if not np.array_equal(x,rec) or not np.array_equal(y,rec2): raise RuntimeError('Recovery '+cell)
            c,d=q['encrypted_image'],z['encrypted_image']; assert c.shape==d.shape
            # Check the same inner HMAC rejects ciphertext tampering in every cell.
            tampered=c.copy();tampered.flat[0]^=np.uint8(1)
            try: decrypt(dict(q,encrypted_image=tampered))
            except ValueError as e:
                if not str(e).startswith('Authentication failed:'): raise
            else: raise RuntimeError('Unexpected acceptance '+cell)
            changed=int(np.count_nonzero(c!=d)); context_changed=q['metadata']['plaintext_context_hex']!=z['metadata']['plaintext_context_hex']
            if context_changed!=bool(int(cell[4])): raise RuntimeError('Context invariant '+cell)
            if cell[2:]=='000' and changed!=1: raise RuntimeError('Pointwise control invariant '+cell)
            hist=np.bincount(c.ravel(),minlength=256); prob=hist[hist>0]/c.size
            corr=calculate_correlations(c)
            rows.append(dict(name=f'image_{i:03d}',cell=cell,order=len(rows)+1,shape=list(x.shape),cipher_shape=list(c.shape),input_sha256=sha(x.tobytes()),cipher_sha256=sha(c.tobytes()),modified_cipher_sha256=sha(d.tobytes()),logical_bytes=int(x.size),cipher_bytes=int(c.size),changed_bytes=changed,context_changed=context_changed,exact=True,modified_exact=True,inner_tamper_rejected=True,encrypt_s=te,decrypt_s=td,npcr_percent=100*changed/c.size,uaci_percent=float(100*np.mean(np.abs(c.astype(np.int16)-d.astype(np.int16)))/255),entropy=float(-np.sum(prob*np.log2(prob))),reduced_chi_square=float(np.sum((hist-c.size/256)**2/(c.size/256))/255),mean_abs_corr=float(np.mean([abs(v) for v in corr.values()]))))
    assert p.ALGORITHM_VERSION=='AMIE-BakerChen-Q64-v3'
    return rows

def summarize(rows):
    # Bootstrap whole images; preserve all 32 matched observations per resample.
    names=sorted({r['name'] for r in rows}); by={(r['name'],r['cell']):r for r in rows}
    if len(rows)!=len(names)*32 or len(by)!=len(rows): raise ValueError('Incomplete design')
    rng=np.random.default_rng(22026); idx=rng.integers(0,len(names),(5000,len(names)))
    codes=np.array([[1 if v=='1' else -1 for v in c] for c in CELLS]); results=[]; cells=[]
    for m in METRICS:
        a=np.array([[by[n,c][m] for c in CELLS] for n in names]); assert np.isfinite(a).all()
        for j,c in enumerate(CELLS):
            v=a[:,j]; cells.append(dict(metric=m,cell=c,mean=float(v.mean()),sd=float(v.std(ddof=1)) if len(v)>1 else None))
        contrasts=[]
        for mask in range(1,32):
            inds=[j for j in range(5) if mask&(1<<j)]; label=':'.join(FACTORS[j] for j in inds)
            # Conventional factorial effect: difference of mean at +/- product sign.
            contrasts.append(('factorial',label,a@np.prod(codes[:,inds],axis=1)/16))
        for j,f in enumerate(FACTORS):
            off='11111'[:j]+'0'+'11111'[j+1:]; contrasts.append(('full-minus-single-control',f,a[:,-1]-a[:,CELLS.index(off)]))
        for kind,label,v in contrasts:
            ci=np.quantile(v[idx].mean(axis=1),[.025,.975]) if len(v)>1 else [None,None]
            results.append(dict(metric=m,contrast=kind,effect=label,mean=float(v.mean()),ci95=[None if x is None else float(x) for x in ci]))
    return cells,results

def main():
    ap=argparse.ArgumentParser(); g=ap.add_mutually_exclusive_group(required=True);g.add_argument('--dataset-dir',type=Path);g.add_argument('--smoke',action='store_true');ap.add_argument('--workers',type=int,default=8);ap.add_argument('--report',type=Path,required=True);ap.add_argument('--prior-baseline-report',type=Path)
    a=ap.parse_args(); assert a.workers>=1
    if a.report.exists(): ap.error('Use a new report path')
    hashes=frozen(); jobs=[(1,np.arange(16*24,dtype=np.uint8).reshape(16,24)),(2,np.random.default_rng(2212).integers(0,256,(65,67),dtype=np.uint8))] if a.smoke else jobs_from(a.dataset_dir)
    import pydicom
    report=dict(algorithm='AMIE-BakerChen-Q64-v3',scope='synthetic smoke' if a.smoke else '100 normalized MR',manifest_verified=not a.smoke,platform=platform.platform(),python=sys.version,numpy=np.__version__,pydicom=getattr(pydicom,'__version__','import-only test shim'),cpu_count=os.cpu_count(),workers=a.workers,run_id=uuid.uuid4().hex,source_sha256=hashes,harness_sha256={f:sha((ROOT/f).read_bytes()) for f in ('factorial_engine.py','run_factorial_ablation.py')},factor_order=list(FACTORS),cells=list(CELLS),rows=[],completed=False,pass_=False,notes='One deterministic key/nonce pair per image shared by cells; deliberate nonce reuse only in local controlled research. 32 cells, original and center LSB flip. Wall API times: first input only, includes inner HMAC; serial per cipher, concurrent images when workers>1; excludes native envelope, replay, I/O, differential encryption, metrics. CI pointwise exploratory.')
    def save():
        tmp=a.report.with_suffix('.tmp');tmp.write_text(json.dumps(report,indent=2,allow_nan=False),encoding='utf8');tmp.replace(a.report)
    save()
    if a.workers==1:
        for job in jobs:
            report['rows'].extend(run_image(job));save();print(f'image_{job[0]:03d} PASS 32/32',flush=True)
    else:
        with ProcessPoolExecutor(max_workers=a.workers) as ex:
            futures={ex.submit(run_image,j):j[0] for j in jobs}
            for f in as_completed(futures):
                report['rows'].extend(f.result());save();print(f'image_{futures[f]:03d} PASS 32/32',flush=True)
    report['rows'].sort(key=lambda r:(r['name'],r['cell']))
    if a.prior_baseline_report:
        previous=json.loads(a.prior_baseline_report.read_text()); old={r['name']:r['input_sha256'] for r in previous['rows'] if r['method']=='AMIE-Q64' and r['profile']=='main'}; new={r['name']:r['input_sha256'] for r in report['rows']}; assert old==new;report['prior_input_hashes_match']=len(new)
    assert len(report['rows'])==len(jobs)*32
    report['cell_summary'],report['paired_effects']=summarize(report['rows']);report['completed']=report['pass_']=True;save();print(f'PASS: {len(report["rows"])} factorial cells; {len(jobs)} inputs; report: {a.report}',flush=True)
if __name__=='__main__': main()
