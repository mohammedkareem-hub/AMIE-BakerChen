"""R1-6: synchronized one-bit experiment, local normalized MR only."""
from __future__ import annotations
import argparse, csv, hashlib, json, math, platform, statistics, sys, time
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor
import numpy as np
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/"source"))
from afzal_p21 import AfzalP21Config, encrypt as ae, decrypt as ad
from kamal2021_repro import Kamal2021
from liu2026_repro import Liu2026, Liu2026Config, grayscale_to_rgb
from metrics import calculate_correlations
SEED="Afzal-P21-same-hardware-baseline-2025"
KEY=hashlib.sha256(b"AMIE R1-6 PUBLIC BENCHMARK ONLY").digest()
METHODS=("AMIE-Q64","Kamal2021","Afzal2025","Liu2026-adapted")
SAMPLES={1,21,50,75,100}
def sha(b): return hashlib.sha256(b).hexdigest()
def timed(fn,*args,**kw):
    t=time.perf_counter_ns(); obj=fn(*args,**kw); return obj,(time.perf_counter_ns()-t)/1e9
def profiles():
    a=dict(alpha=3.99,x0=0.123456789,stream_hash_source="HK",dna_rule_hash_source="HK",index_encoding="underscore_decimal",fib_mode="worked_example")
    changes={"current_baseline":{},"stream_K_only":{"stream_hash_source":"K"},"dna_K_only":{"dna_rule_hash_source":"K"},"raw_u64_index_only":{"index_encoding":"raw_u64_be"},"equation_fibonacci_only":{"fib_mode":"equation"},"method_equation_profile":{"dna_rule_hash_source":"K","fib_mode":"equation"},"rom_example_profile":{"stream_hash_source":"K","dna_rule_hash_source":"K"}}
    return {name:AfzalP21Config(**(a|delta)) for name,delta in changes.items()}
def changed_image(x):
    y=x.copy(); i,j=x.shape[0]//2,x.shape[1]//2
    y[i,j]^=np.uint8(1)
    assert np.count_nonzero(x!=y)==1
    return y
def rgb_adapter(x):
    h,w=x.shape; n=((max(h,w)+3)//4)*4
    return grayscale_to_rgb(np.pad(x,((0,n-h),(0,n-w)),mode="edge"))
def cipher_metrics(c,d):
    assert c.shape==d.shape and c.dtype==d.dtype==np.uint8
    channels=[c] if c.ndim==2 else [c[:,:,i] for i in range(3)]
    ds=[d] if d.ndim==2 else [d[:,:,i] for i in range(3)]
    detail=[]
    for label,a,b in zip(("gray",) if c.ndim==2 else ("R","G","B"),channels,ds):
        counts=np.bincount(a.ravel(),minlength=256).astype(float)
        probs=counts[counts>0]/a.size
        co=calculate_correlations(a)
        detail.append(dict(channel=label,entropy=float(-(probs*np.log2(probs)).sum()),reduced_chi_square=float(((counts-a.size/256)**2/(a.size/256)).sum()/255),npcr_percent=float(100*np.mean(a!=b)),uaci_percent=float(100*np.mean(np.abs(a.astype(np.int16)-b.astype(np.int16)))/255),**co))
    counts=np.bincount(c.ravel(),minlength=256).astype(float)
    probs=counts[counts>0]/c.size
    corr={k:statistics.mean(q[k] for q in detail) for k in ("corr_horizontal","corr_vertical","corr_diagonal")}
    return dict(cipher_shape=list(c.shape),cipher_bytes=int(c.size),cipher_changed_bytes=int(np.count_nonzero(c!=d)),npcr_percent=float(100*np.mean(c!=d)),uaci_percent=float(100*np.mean(np.abs(c.astype(np.int16)-d.astype(np.int16)))/255),entropy_pooled=float(-(probs*np.log2(probs)).sum()),entropy_channel_mean=statistics.mean(q["entropy"] for q in detail),reduced_chi_square_channel_mean=statistics.mean(q["reduced_chi_square"] for q in detail),**corr,mean_abs_corr=statistics.mean(abs(v) for v in corr.values()),mean_abs_channel_direction_corr=statistics.mean(abs(q[k]) for q in detail for k in corr),channels=detail)
def pair(method,x,y,nonce,workers,ex,config=None):
    # Adapter and logical-input loading excluded from core timings for every method.
    if method=="Afzal2025":
        config=config or profiles()["current_baseline"]
        enc=lambda a:ae(a,seed=SEED,config=config)
        packet,te=timed(enc,x); rec,td=timed(ad,packet,seed=SEED,config=config)
        c=packet.image; d=enc(y).image; exact=np.array_equal(x,rec)
        input_changed=1
    elif method=="Kamal2021":
        k=Kamal2021(block_size=16,a=3.9,n0=1000,rng_seed=2021)
        (c,meta,_),te=timed(k.encrypt_array,x); (rec,_),td=timed(k.decrypt_array,c,meta)
        d,_,_=k.encrypt_array(y); exact=np.array_equal(x,rec); input_changed=1
    elif method=="Liu2026-adapted":
        xx,yy=rgb_adapter(x),rgb_adapter(y)
        k=Liu2026(config or Liu2026Config(it_rounds=3,stream_mode="fixed64_low32"))
        (c,meta,_),te=timed(k.encrypt_rgb,xx); (rec,_),td=timed(k.decrypt_rgb,c,meta)
        d,_,_=k.encrypt_rgb(yy); exact=np.array_equal(xx,rec) and np.array_equal(x,rec[:x.shape[0],:x.shape[1],0])
        input_changed=int(np.count_nonzero(xx!=yy))
        if input_changed!=3: raise RuntimeError("RGB adapter changed unexpected number of bytes")
    else:
        from v4_secure_pipeline import encrypt_image_secure,decrypt_image_secure
        enc=lambda a:encrypt_image_secure(a,KEY,session_nonce=nonce,max_workers=workers,executor=ex)
        packet,te=timed(enc,x)
        rec,td=timed(decrypt_image_secure,packet["encrypted_image"],packet["metadata"],packet["authentication_tag"],KEY,max_workers=workers,executor=ex)
        c=packet["encrypted_image"]; d=enc(y)["encrypted_image"]; exact=np.array_equal(x,rec["decrypted_image"]); input_changed=1
    if not exact: raise RuntimeError(method+" recovery mismatch")
    m=cipher_metrics(c,d)
    if method=="Afzal2025" and m["cipher_changed_bytes"]!=1: raise RuntimeError("Afzal local-byte invariant failed")
    return dict(exact=bool(exact),logical_bytes=int(x.size),adapted_input_changed_bytes=input_changed,encrypt_s=te,decrypt_s=td,**m)
def source_check():
    e=json.loads((ROOT/"source_hashes.json").read_text())
    a={n:sha((ROOT/"source"/n).read_bytes()) for n in e}
    if a!=e: raise RuntimeError("Source hash mismatch")
    return a
def load_jobs(root):
    d=root/"data"/"selected"
    with (d/"selected_images.csv").open(encoding="utf-8-sig",newline="") as f: rows=list(csv.DictReader(f))
    expected={f"image_{i:03d}.dcm" for i in range(1,101)}
    if len(rows)!=100 or {r["destination_name"] for r in rows}!=expected: raise RuntimeError("Manifest names/count mismatch")
    for r in rows:
        path=d/r["destination_name"]; b=path.read_bytes()
        if len(b)!=int(r["source_size_bytes"]) or sha(b)!=r["sha256"]: raise RuntimeError("Manifest mismatch: "+path.name)
    return [(i,d/f"image_{i:03d}.dcm") for i in range(1,101)]
def summarize(rows):
    result=[]
    for group in sorted({(r["method"],r["profile"]) for r in rows}):
        g=[r for r in rows if (r["method"],r["profile"])==group]
        per=[]
        for name in sorted({r["name"] for r in g}):
            rr=[r for r in g if r["name"]==name]
            per.append({k:statistics.mean(r[k] for r in rr) for k in ("logical_bytes","cipher_bytes","encrypt_s","decrypt_s","npcr_percent","uaci_percent","entropy_pooled","entropy_channel_mean","reduced_chi_square_channel_mean","mean_abs_corr","mean_abs_channel_direction_corr","corr_horizontal","corr_vertical","corr_diagonal")})
        m=dict(method=group[0],profile=group[1],images=len(per),executions=len(g),exact=sum(r["exact"] for r in g),logical_bytes=sum(x["logical_bytes"] for x in per),cipher_bytes=sum(x["cipher_bytes"] for x in per))
        for k in ("encrypt_s","decrypt_s","npcr_percent","uaci_percent","entropy_pooled","entropy_channel_mean","reduced_chi_square_channel_mean","mean_abs_corr","mean_abs_channel_direction_corr","corr_horizontal","corr_vertical","corr_diagonal"):
            vals=[x[k] for x in per];m[k+"_mean"]=statistics.mean(vals);m[k+"_sd"]=statistics.stdev(vals) if len(vals)>1 else None
        for k in ("encrypt_s","decrypt_s"):
            m[k+"_logical_weighted_MB_s"]=m["logical_bytes"]/sum(x[k] for x in per)/1e6
            m[k+"_cipher_weighted_MB_s"]=m["cipher_bytes"]/sum(x[k] for x in per)/1e6
        result.append(m)
    return result
def main():
    a=argparse.ArgumentParser()
    g=a.add_mutually_exclusive_group(required=True);g.add_argument("--dataset-dir",type=Path);g.add_argument("--smoke",action="store_true")
    a.add_argument("--workers",type=int,default=8);a.add_argument("--repeats",type=int,default=3);a.add_argument("--report",required=True,type=Path)
    args=a.parse_args()
    if args.report.exists() or args.workers<1 or args.repeats<1: a.error("Use a new report; positive workers/repeats")
    from dicom_loader import load_dicom_as_uint8
    import pydicom, os
    from v4_secure_pipeline import ALGORITHM_VERSION
    assert ALGORITHM_VERSION=="AMIE-BakerChen-Q64-v3"
    hashes=source_check()
    if args.smoke:
        jobs=[(1,np.arange(32*48,dtype=np.uint8).reshape(32,48)),(21,np.arange(64*64,dtype=np.uint8).reshape(64,64))]
    else: jobs=load_jobs(args.dataset_dir)
    report=dict(algorithm=ALGORITHM_VERSION,platform=platform.platform(),processor=platform.processor(),cpu_count=os.cpu_count(),python=sys.version,numpy=np.__version__,pydicom=getattr(pydicom,"__version__","local import-only shim"),workers=args.workers,repeats=args.repeats,source_sha256=hashes,harness_sha256=sha(Path(__file__).read_bytes()),scope="synthetic" if args.smoke else "100 normalized MR; manifest verified",perturbation="center grayscale byte XOR 1; fixed parameters within pair; RGB adapter copies changed bit into 3 channels; full ciphertext including padding",timing="core API wall time; input loading, RGB adaptation, metrics, differential encryption and warmup excluded; AMIE authentication included; not equal services",nonce_policy="public benchmark-only key and deterministic per-case nonce, reused within controlled differential pair only; never production",rows=[],completed=False)
    def save():
        tmp=args.report.with_suffix(".tmp");tmp.write_text(json.dumps(report,indent=2,allow_nan=False),encoding="utf-8");tmp.replace(args.report)
    save()
    with ProcessPoolExecutor(max_workers=args.workers) as ex:
        warm=np.arange(32*32,dtype=np.uint8).reshape(32,32)
        for method in METHODS: pair(method,warm,changed_image(warm),bytes(16),args.workers,ex)
        for ix,job in jobs:
            x=job if args.smoke else load_dicom_as_uint8(job)
            if x.dtype!=np.uint8 or x.ndim!=2: raise RuntimeError("Expected uint8 grayscale")
            y=changed_image(x)
            for rep in range(args.repeats):
                # Rotate ordering deterministically to reduce order bias.
                offset=(ix+rep)%len(METHODS)
                for method in METHODS[offset:]+METHODS[:offset]:
                    nonce=(ix*100000+rep+1).to_bytes(16,"big")
                    q=pair(method,x,y,nonce,args.workers,ex)
                    report["rows"].append(dict(name=f"image_{ix:03d}",method=method,profile="main",repeat=rep+1,shape=list(x.shape),input_sha256=sha(x.tobytes(order="C")),**q))
            if ix in SAMPLES:
                for prof,config in profiles().items():
                    q=pair("Afzal2025",x,y,bytes(16),args.workers,ex,config)
                    report["rows"].append(dict(name=f"image_{ix:03d}",method="Afzal2025",profile=prof,repeat=1,shape=list(x.shape),input_sha256=sha(x.tobytes(order="C")),**q))
            save();print(f"image_{ix:03d} PASS",flush=True)
    n=len(jobs); target=n*4*args.repeats+sum(i in SAMPLES for i,_ in jobs)*7
    assert len(report["rows"])==target and all(r["exact"] for r in report["rows"])
    report["summary"]=summarize(report["rows"]);report["completed"]=report["pass"]=True
    save(); print(f"PASS: {target} measured pairs; {n} inputs; report: {args.report}",flush=True)
if __name__=="__main__": main()
