"""R1-4 synthetic full-package interoperability and complete numerical traces."""
import argparse, hashlib, json, os, platform, shutil, subprocess, sys, tempfile, importlib.util
from pathlib import Path
from collections import Counter
ROOT=Path(__file__).resolve().parent
SRC=ROOT/'source'
def H(b): return hashlib.sha256(b).hexdigest()
def check(ok,msg):
    if not ok: raise RuntimeError(msg)
def write(path,obj): path.write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n',encoding='utf-8')
def run(cmd,**kw): return subprocess.run(cmd,check=True,capture_output=True,text=True,**kw).stdout
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--report',type=Path,required=True)
    ap.add_argument('--out',type=Path,default=ROOT/'generated')
    a=ap.parse_args()
    if a.report.exists() or a.out.exists(): ap.error('Choose fresh report and output paths')
    a.out=a.out.resolve(); a.out.mkdir(parents=True)
    manifest=json.loads((ROOT/'frozen_source_sha256.json').read_text())
    check(all(H((SRC/n).read_bytes())==v for n,v in manifest.items()),'frozen source mismatch')
    sys.path.insert(0,str(SRC/'synthetic-public-vector'))
    import generate_public_synthetic_vector as gen
    shim=importlib.util.find_spec('pydicom') is None
    if shim: os.environ['AMIE_SYNTHETIC_IMPORT_SHIM']='1'
    gen.setup_modules(SRC)
    import numpy as np
    from dicom_native_io import split_native_dicom_bytes
    from dicom_native_adapter import NativePixelLayout,pixel_data_to_uint8_matrix,read_native_pixel_layout
    import native_dicom_authenticated_package_CFP9 as native
    from native_dicom_package_serialization_CFP9 import serialize_native_dicom_package,deserialize_native_dicom_package,canonical_json_bytes
    from v4_secure_pipeline import encrypt_image_secure
    from q64_core import load,stream,rd,canon,S
    import chaotic_generator as cg
    import q64_core
    import key_schedule_v4 as ks
    # Public fixtures: independent keys/nonces, one nonce per encryption.
    dims=[(8,8),(31,33),(64,32),(65,65),(128,128),(129,97)]
    cases=[]; requests=[]; traces=[]
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td); exe=tmp/('receiver.exe' if os.name=='nt' else 'receiver')
        run(['go','build','-o',str(exe),'.'],cwd=SRC/'go-receiver')
        for idx,(r,c) in enumerate(dims):
            name=f'vector_{idx+1:02d}'; folder=a.out/name; folder.mkdir()
            K=hashlib.sha256(b'R1-4-PUBLIC-KEY|'+bytes([idx])).digest()
            N=hashlib.sha256(b'R1-4-PUBLIC-NONCE|'+bytes([idx])).digest()[:16]
            gen.ROWS,gen.COLS=r,c
            # Synthetic object identifiers distinct across fixtures.
            original_uid=gen.uid
            gen.uid=lambda x: original_uid(name+'|'+x)
            raw=gen.build_dicom()
            gen.uid=original_uid
            orig=folder/'synthetic_128x128_original.dcm'; orig.write_bytes(raw)
            parts=split_native_dicom_bytes(raw)
            layout=NativePixelLayout(rows=r,columns=c,samples_per_pixel=1,number_of_frames=1,
                bits_allocated=16,bits_stored=12,high_bit=11,pixel_representation=0,
                photometric_interpretation='MONOCHROME2',transfer_syntax_uid=gen.TS,
                bytes_per_sample=2,expected_pixel_data_bytes=r*c*2,matrix_rows=r,matrix_columns=c*2)
            if not shim: check(read_native_pixel_layout(orig)==layout,'layout mismatch')
            check(parts.pixel_data_length==r*c*2,'pixel length')
            matrix=pixel_data_to_uint8_matrix(parts.pixel_data,layout)
            captured=[]
            def capture(raw,salt,table):
                b=stream(raw,salt,table)
                captured.append((raw,salt,b))
                return b
            cg.stream=capture
            try: enc=encrypt_image_secure(matrix,K,session_nonce=N,block_size=64,max_workers=1)
            finally: cg.stream=stream
            pkg=native.AuthenticatedNativeDicomPackage(enc['encrypted_image'],enc['metadata'],enc['authentication_tag'],parts.prefix,parts.suffix,native.build_dicom_context(parts=parts,layout=layout,native_matrix=matrix),b'')
            pkg.dicom_authentication_tag=native.compute_dicom_envelope_tag(pkg,native._derive_dicom_envelope_key(K,N))
            wire=serialize_native_dicom_package(pkg); package=folder/'synthetic_128x128.amiedcm'; package.write_bytes(wire)
            restored_pkg=deserialize_native_dicom_package(wire)
            check(serialize_native_dicom_package(restored_pkg)==wire,'binary round trip')
            # Native wrapper uses configured PARALLEL_WORKERS, set to 1 for this test harness only.
            native.PARALLEL_WORKERS=1
            recovered,ev=native.decrypt_native_dicom_package(restored_pkg,K,executor=None)
            check(recovered==raw,'Python byte exact')
            hashes=dict(serialized_package_sha256=H(wire),original_dicom_sha256=H(raw),recovered_dicom_sha256=H(recovered),
                 amie_ciphertext_sha256=H(pkg.encrypted_image.tobytes()),amie_metadata_canonical_json_sha256=H(canonical_json_bytes(pkg.amie_metadata)),
                 dicom_context_canonical_json_sha256=H(canonical_json_bytes(pkg.dicom_context)),dicom_prefix_sha256=H(parts.prefix),dicom_suffix_sha256=H(parts.suffix))
            tags=dict(amie_inner_hmac_sha256_hex=pkg.amie_authentication_tag.hex(),dicom_outer_hmac_sha256_hex=pkg.dicom_authentication_tag.hex())
            vec=dict(synthetic_only=True,validation_master_key_hex=K.hex(),validation_session_nonce_hex=N.hex(),expected_hashes=hashes,expected_tags=tags,rows=r,columns=c)
            vf=folder/'synthetic_128x128_test_vector.json';write(vf,vec)
            go_out=tmp/'recovered.dcm'
            go=json.loads(run([str(exe),'-package',str(package),'-vector',str(vf),'-out-dicom',str(go_out)]))
            check(go_out.read_bytes()==raw and go['pass'] and go['inner_hmac_verified'] and go['outer_hmac_verified'],'Go recovery')
            refp=folder/'trace.json'
            run([sys.executable,'-S',str(ROOT/'verify_spec_vector.py'),'--fixture-dir',str(folder),'--report',str(refp)])
            ref=json.loads(refp.read_text())
            check(len(captured)==len(ref['seed_traces']),'seed count')
            for j,((rawkey,salt,b),t) in enumerate(zip(captured,ref['seed_traces'])):
                check(rawkey.hex()==ref['derived_keys_and_salts_hex']['R'] and salt.hex()==t['salt_hex'] and b.hex()==t['seed_hex'],'seed mismatch')
                requests.append(dict(name=f'{name}/{j}',initial_material_hex=rawkey.hex(),salt_hex=salt.hex()))
                traces.append(t)
            cases.append(dict(name=name,rows=r,columns=c,logical_payload_bytes=r*c*2,padded_payload_bytes=pkg.encrypted_image.size,
                              key_hex=K.hex(),nonce_hex=N.hex(),package_sha256=H(wire),trace_sha256=H(refp.read_bytes()),seed_count=len(captured),
                              original_sha256=H(raw),inner_tag=tags['amie_inner_hmac_sha256_hex'],outer_tag=tags['dicom_outer_hmac_sha256_hex'],
                              python_exact=True,go_exact=True,reference_exact=True))
            print(name,'PASS',len(captured),flush=True)
        # Instrument a temporary copy of Go's frozen loop, retaining exact arithmetic.
        g=tmp/'trace-go'; shutil.copytree(SRC/'go-receiver',g)
        path=g/'chen.go'; code=path.read_text()
        def replace_once(old,new):
            nonlocal code
            check(code.count(old)==1,'trace anchor mismatch')
            code=code.replace(old,new)
        replace_once('states := []q64Vec{ini}','states := []q64Vec{ini}\n\tpredictors := []q64Vec{}')
        replace_once('fd := q64F(predicted)','predictors = append(predictors, predicted)\n\t\tfd := q64F(predicted)')
        replace_once('return o, stream','if traceHook != nil { traceHook(states, predictors, o, stream) }\n\treturn o, stream')
        path.write_text(code,encoding='utf-8',newline='\n')
        (g/'r14_trace_test.go').write_text((ROOT/'r14_trace_test.go.txt').read_text(),encoding='utf-8')
        req=tmp/'requests.json';out=tmp/'go_trace.json';write(req,requests)
        env=dict(os.environ,R14_REQUESTS=str(req),R14_OUTPUT=str(out))
        run(['go','test','-run','^TestR14Trace$','-count=1','.'],cwd=g,env=env)
        gtrace=json.loads(out.read_text())
        write(a.out/'go_trace.json',gtrace)
        write(a.out/'trace_requests.json',requests)
        check(len(gtrace)==len(traces),'Go trace count')
        for t,v in zip(traces,gtrace):
            for k in ['all_corrected_q64','all_predictor_q64','canonical_ascii','seed_hex']:
                check(t[k]==v[k],f'Go trace mismatch {k}')
        # Re-run the exact frozen Python loop with observation-only trace hooks.
        pc=(SRC/'q64_core.py').read_text()
        for before,after in [
            ('result=[ini]','result=[ini]; predictors=[]'),
            ('fd=f(predicted)','predictors.append(predicted); fd=f(predicted)'),
            ('return result[-2:]','trace_hook(result,predictors); return result[-2:]')
        ]:
            check(pc.count(before)==1,'Python trace anchor mismatch'); pc=pc.replace(before,after)
        ptrace=[]
        def hook(c,p):
            ptrace.append(dict(all_corrected_q64=[list(map(str,x)) for x in c],
                               all_predictor_q64=[list(map(str,x)) for x in p]))
        ns={'__file__':str(SRC/'q64_core.py'),'trace_hook':hook,'__name__':'r14_observed_core'}
        exec(compile(pc,'<observation-only frozen q64_core.py>','exec'),ns)
        for req,t in zip(requests,traces):
            b=ns['stream'](bytes.fromhex(req['initial_material_hex']),bytes.fromhex(req['salt_hex']),ns['load']())
            check(b.hex()==t['seed_hex'],'observed Python stream mismatch')
            for k in ['all_corrected_q64','all_predictor_q64']:
                check(ptrace[-1][k]==t[k],f'observed Python trace mismatch {k}')
        write(a.out/'python_trace.json',ptrace)
        # Round-to-nearest ties-to-even controls in production Python and Go.
        tie_cases=[(1,2,0),(3,2,2),(5,2,2),(7,2,4),(-1,2,0),(-3,2,-2),(-5,2,-2),(-7,2,-4),(2,3,1),(-2,3,-1)]
        check(all(rd(n,d)==x for n,d,x in tie_cases),'Python rounding')
        v=1<<54
        expected_canon='ChenState-Q64-ABM102-candidate-v1|0.000976562|0.002929688|-0.000976562|-0.002929688'
        check(canon((v,3*v,-v,-3*v)).decode()==expected_canon,'nine-decimal serialization ties')
        check(canon((1,-1,0,0)).decode().endswith('|0.000000000|0.000000000|0.000000000|0.000000000'),'canonical zero')
        for bad_length in (0,32,63,65):
            try: cg.generate_chaotic_byte_sequence(bad_length,{'initial_material':bytes(32)},b'')
            except ValueError: pass
            else: raise RuntimeError('invalid seed length accepted')
        # Actual arithmetic core is integer-only. No float-state tests claimed.
        report=dict(algorithm='AMIE-BakerChen-Q64-v3',scope='six wholly fabricated native-DICOM fixtures; public keys only',
                    platform=platform.platform(),python=sys.version,go=run(['go','version']).strip(),numpy=np.__version__,
                    synthetic_layout_shim=shim,source_sha256=manifest,coefficient_sha256=H((ROOT/'coefficients.json').read_bytes()),
                    instrumented_go_sha256=H(path.read_bytes()),vectors=cases,
                    seeds=len(traces),corrected_scalar_comparisons=len(traces)*102*4,predictor_scalar_comparisons=len(traces)*101*4,
                    canonical_comparisons=len(traces)*2,seed_byte_comparisons=len(traces)*64,
                    python_rounding_cases=len(tie_cases),go_rounding_cases=len(tie_cases),
                    python_decimal_controls=6,go_decimal_controls=6,production_python_observed=True,python_invalid_length_cases=4,go_invalid_length_cases=4,
                    pass_=True)
        write(a.report,report)
        print(f'PASS: {len(cases)}/{len(cases)} packages; {len(traces)} complete seed traces.')
if __name__=='__main__':main()
