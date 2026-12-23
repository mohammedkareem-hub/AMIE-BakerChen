"""R1-5: Q64-v3 timing with explicit, non-overlapping measurement scopes."""
import argparse, csv, hashlib, json, os, platform, secrets, statistics, sys, time
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/"source"))
def sha(b): return hashlib.sha256(b).hexdigest()
def timed(fn,*a,**kw):
    t=time.perf_counter_ns(); result=fn(*a,**kw); return result,(time.perf_counter_ns()-t)/1e9
def source_check():
    expected=json.loads((ROOT/"frozen_source_sha256.json").read_text())
    actual={n:sha((ROOT/"source"/n).read_bytes()) for n in expected}
    if actual!=expected: raise RuntimeError("Frozen source mismatch")
    return actual
def preflight(root):
    jobs=[]
    for mod,folder,m in [("MR","data/selected","selected_images.csv"),("CT","data/ct_lidc_selected","selected_ct_images.csv")]:
        d=root/folder
        with (d/m).open(encoding="utf-8-sig",newline="") as f: rows=list(csv.DictReader(f))
        expected={("image" if mod=="MR" else "ct")+f"_{i:03d}.dcm" for i in range(1,101)}
        if len(rows)!=100 or {r["destination_name"] for r in rows}!=expected: raise ValueError("Manifest names/count mismatch")
        for r in sorted(rows,key=lambda r:r["destination_name"]):
            path=d/r["destination_name"]; raw=path.read_bytes()
            if len(raw)!=int(r["source_size_bytes"]) or sha(raw)!=r["sha256"]: raise ValueError("Manifest mismatch: "+path.name)
            jobs.append((mod,path))
    return jobs
def normalized(image,key,nonce,workers,ex):
    import numpy as np
    from v4_secure_pipeline import encrypt_image_secure,decrypt_image_secure,verify_authentication_tag,CHAOS_PARAMS
    from key_schedule_v4 import derive_key_material
    pkg,enc=timed(encrypt_image_secure,image,key,session_nonce=nonce,max_workers=workers,executor=ex)
    rec,dec=timed(decrypt_image_secure,pkg["encrypted_image"],pkg["metadata"],pkg["authentication_tag"],key,max_workers=workers,executor=ex)
    if not np.array_equal(image,rec["decrypted_image"]): raise RuntimeError("Normalized recovery failed")
    derived=derive_key_material(key,nonce,CHAOS_PARAMS)
    _,auth=timed(verify_authentication_tag,pkg["encrypted_image"],pkg["metadata"],derived.authentication_key,pkg["authentication_tag"])
    return dict(logical_bytes=int(image.nbytes),padded_bytes=int(pkg["encrypted_image"].nbytes),encryption_s=enc,decryption_s=dec,inner_verify_only_s=auth,exact=True)
def native_case(path,key,nonce,ex):
    import native_dicom_authenticated_package_CFP9 as native
    from native_dicom_package_serialization_CFP9 import serialize_native_dicom_package,deserialize_native_dicom_package
    from v4_secure_pipeline import verify_authentication_tag,CHAOS_PARAMS
    from key_schedule_v4 import derive_key_material
    original=path.read_bytes() # comparison reference; not part of timed API
    (pkg,ev),enc=timed(native.encrypt_native_dicom_package,path,key,session_nonce=nonce,executor=ex)
    blob,ser=timed(serialize_native_dicom_package,pkg)
    decoded,deser=timed(deserialize_native_dicom_package,blob)
    (rec,dev),dec=timed(native.decrypt_native_dicom_package,decoded,key,executor=ex)
    if rec!=original or not dev["outer_authentication_verified"] or not dev["inner_authentication_verified"]: raise RuntimeError("Native recovery failed")
    _,outer=timed(native.verify_dicom_envelope_before_decryption,decoded,key)
    derived=derive_key_material(key,nonce,CHAOS_PARAMS)
    _,inner=timed(verify_authentication_tag,decoded.encrypted_image,decoded.amie_metadata,derived.authentication_key,decoded.amie_authentication_tag)
    return dict(logical_bytes=len(ev["original_pixel_data"]),padded_bytes=int(pkg.encrypted_image.nbytes),original_dicom_bytes=len(original),binary_package_bytes=len(blob),encryption_s=enc,decryption_s=dec,serialization_s=ser,deserialization_s=deser,sender_api_plus_serialization_s=enc+ser,receiver_api_plus_deserialization_s=dec+deser,inner_verify_only_s=inner,outer_verify_with_key_derivation_s=outer,native_inner_reported_encryption_s=ev["inner_encryption_time_sec"],native_inner_reported_decryption_s=dev["inner_decryption_time_sec"],exact=True)
def aggregate(rows):
    result=[]
    for scope,mod,mode in sorted({(r["scope"],r["modality"],r["mode"]) for r in rows}):
        group=[r for r in rows if (r["scope"],r["modality"],r["mode"])==(scope,mod,mode)]
        for field in ("encryption_s","decryption_s","sender_api_plus_serialization_s","receiver_api_plus_deserialization_s","inner_verify_only_s","outer_verify_with_key_derivation_s","serialization_s","deserialization_s"):
            if field not in group[0]: continue
            per=[]
            for name in sorted({r["name"] for r in group}):
                rr=[r for r in group if r["name"]==name]
                assert len({r["logical_bytes"] for r in rr})==len({r["padded_bytes"] for r in rr})==1
                per.append((rr[0]["logical_bytes"],rr[0]["padded_bytes"],statistics.mean(r[field] for r in rr)))
            secs=[x[2] for x in per]; assert min(secs)>0
            q=dict(scope=scope,modality=mod,mode=mode,operation=field,images=len(per),executions=len(group),logical_bytes=sum(x[0] for x in per),padded_bytes=sum(x[1] for x in per),mean_image_s=statistics.mean(secs),sd_image_s=statistics.stdev(secs) if len(secs)>1 else None,median_image_s=statistics.median(secs),logical_weighted_MB_s=sum(x[0] for x in per)/sum(secs)/1e6,logical_mean_image_MB_s=statistics.mean(x[0]/x[2]/1e6 for x in per),padded_mean_image_MB_s=statistics.mean(x[1]/x[2]/1e6 for x in per))
            # Authentication-only and serialization rates are deliberately not labelled encryption throughput.
            result.append(q)
    return result
def main():
    a=argparse.ArgumentParser()
    g=a.add_mutually_exclusive_group(required=True); g.add_argument("--dataset-dir",type=Path); g.add_argument("--smoke",action="store_true")
    a.add_argument("--workers",type=int,default=8);a.add_argument("--repeats",type=int,default=3)
    a.add_argument("--report",type=Path,required=True)
    args=a.parse_args()
    if args.report.exists(): a.error("Report exists; choose a new name")
    if args.workers<2 or args.repeats<1: a.error("workers >=2, repeats >=1")
    import numpy as np, pydicom
    from dicom_loader import load_dicom_as_uint8
    from v4_secure_pipeline import ALGORITHM_VERSION
    expected=source_check()
    if ALGORITHM_VERSION!="AMIE-BakerChen-Q64-v3": raise RuntimeError("Wrong algorithm")
    jobs=[("SYN",ROOT/"synthetic"/"fixture.dcm")] if args.smoke else preflight(args.dataset_dir)
    key=secrets.token_bytes(32); prefix=secrets.token_bytes(8); counter=0
    def nonce():
        nonlocal counter
        counter+=1; return prefix+counter.to_bytes(8,"big")
    report=dict(algorithm=ALGORITHM_VERSION,scope="synthetic smoke" if args.smoke else "100 normalized MR + 200 native MR/CT",platform=platform.platform(),processor=platform.processor(),python=sys.version,numpy=np.__version__,pydicom=pydicom.__version__,cpu_count=os.cpu_count(),workers=args.workers,repeats=args.repeats,source_sha256=expected,harness_sha256=sha(Path(__file__).read_bytes()),manifest_verified=not args.smoke,preflight_count=len(jobs),run_id=secrets.token_hex(12),nonce_policy="fresh random benchmark-only key, unique counter nonces; key not exported",rows=[],completed=False,pass_=False)
    def save():
        tmp=args.report.with_suffix(args.report.suffix+".tmp")
        tmp.write_text(json.dumps(report,indent=2),encoding="utf-8");tmp.replace(args.report)
    save()
    with ProcessPoolExecutor(max_workers=args.workers) as ex:
        # Warm up the persistent pool and both paths; exclude these calls.
        warm=np.arange(128*128,dtype=np.uint8).reshape(128,128)
        normalized(warm,key,nonce(),1,None);normalized(warm,key,nonce(),args.workers,ex)
        native_case(jobs[0][1],key,nonce(),ex)
        for idx,(mod,path) in enumerate(jobs):
            if mod in ("MR","SYN"):
                image=load_dicom_as_uint8(path)
                for r in range(args.repeats):
                    modes=[1,args.workers] if (idx+r)%2==0 else [args.workers,1]
                    for w in modes:
                        data=normalized(image,key,nonce(),w,None if w==1 else ex)
                        report["rows"].append(dict(scope="normalized_uint8",modality=mod,name=path.name,mode=f"workers_{w}",repeat=r+1,**data))
            for r in range(args.repeats):
                data=native_case(path,key,nonce(),ex)
                report["rows"].append(dict(scope="native_pixel_data",modality=mod,name=path.name,mode=f"workers_{args.workers}",repeat=r+1,**data))
            save(); print(mod,path.name,"PASS",flush=True)
    expected_count=(3 if args.smoke else 400)*args.repeats
    assert len(report["rows"])==expected_count and all(r["exact"] for r in report["rows"])
    report["summary"]=aggregate(report["rows"])
    report["completed"]=report["pass_"]=True
    report["measured_roundtrips"]=expected_count
    save();print(f"PASS: {expected_count} measured roundtrips; report: {args.report}")
if __name__=="__main__": main()
