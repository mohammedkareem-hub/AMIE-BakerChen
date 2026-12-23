"""Final Q64 normalized-image results and synchronized figures. Research only."""
from __future__ import annotations
import argparse, csv, hashlib, json, platform, statistics, sys
from concurrent.futures import ProcessPoolExecutor
from contextlib import nullcontext
from pathlib import Path
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from PIL import Image, ImageDraw, ImageFont

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/"source"))
KEY=hashlib.sha256(b"AMIE FINAL-1 PUBLIC TEST KEY NOT FOR PRODUCTION").digest()
KEY2=bytes([KEY[0]^1])+KEY[1:]
NAMES=("processed_plaintext","global_permutation","baker_block_diffusion","final_ciphertext","recovered_processed_image")
LABELS=("Processed plaintext","Global permutation","Baker block diffusion","Final ciphertext","Recovered processed image")
LUT=np.array([i.bit_count() for i in range(256)],dtype=np.uint8)
def sha(b): return hashlib.sha256(b).hexdigest()
def array_hash(a): return sha(a.tobytes(order="C"))
def source_check():
    expected=json.loads((ROOT/"frozen_source_sha256.json").read_text())
    actual={n:sha((ROOT/"source"/n).read_bytes()) for n in expected}
    if len(expected)!=36 or actual!=expected: raise RuntimeError("Frozen source mismatch")
    return actual
def load_jobs(root):
    folder=root/"data"/"selected"
    with (folder/"selected_images.csv").open(encoding="utf-8-sig",newline="") as f: rows=list(csv.DictReader(f))
    expected={f"image_{i:03d}.dcm" for i in range(1,101)}
    if len(rows)!=100 or {r["destination_name"] for r in rows}!=expected: raise RuntimeError("MR manifest mismatch")
    for r in rows:
        b=(folder/r["destination_name"]).read_bytes()
        if len(b)!=int(r["source_size_bytes"]) or sha(b)!=r["sha256"]: raise RuntimeError("DICOM hash mismatch: "+r["destination_name"])
    return [(i,folder/f"image_{i:03d}.dcm") for i in range(1,101)]
def stats(a):
    from metrics import calculate_entropy,calculate_chi_square_uniformity,calculate_correlations
    co=calculate_correlations(a)
    return dict(entropy=calculate_entropy(a),reduced_chi_square=calculate_chi_square_uniformity(a)["reduced_chi_square"],**co,mean_abs_corr=statistics.mean(abs(v) for v in co.values()))
def diff(c,d):
    if c.shape!=d.shape: raise RuntimeError("Cipher shape mismatch")
    changed=int(np.count_nonzero(c!=d))
    abs_sum=int(np.abs(c.astype(np.int16)-d.astype(np.int16)).sum(dtype=np.int64))
    bit_count=int(LUT[np.bitwise_xor(c,d)].sum(dtype=np.int64))
    return dict(changed_bytes=changed,absolute_difference_sum=abs_sum,changed_bits=bit_count,npcr_percent=100*changed/c.size,uaci_percent=100*abs_sum/(255*c.size),bit_hd_percent=100*bit_count/(8*c.size))
def summarize(rows):
    metrics=list(rows[0]["cipher_stats"])
    def mean_sd(v): return dict(mean=statistics.mean(v),sd=statistics.stdev(v) if len(v)>1 else None)
    return dict(cipher={k:mean_sd([r["cipher_stats"][k] for r in rows]) for k in metrics},
        differential={label:{k:mean_sd([r[label][k] for r in rows]) for k in ("npcr_percent","uaci_percent","bit_hd_percent")} for label in ("plaintext_change","key_change")},
        stage={n:{k:mean_sd([r["stages"][n]["stats"][k] for r in rows]) for k in metrics} for n in ("logical_plaintext","padded_plaintext","global_permutation","baker_block_diffusion","final_ciphertext","recovered_processed_image")},
        final_vs_block={k:{op:sum((r["stages"]["final_ciphertext"]["stats"][k]>r["stages"]["baker_block_diffusion"]["stats"][k]) if op=="increased" else (r["stages"]["final_ciphertext"]["stats"][k]<r["stages"]["baker_block_diffusion"]["stats"][k]) if op=="decreased" else (r["stages"]["final_ciphertext"]["stats"][k]==r["stages"]["baker_block_diffusion"]["stats"][k]) for r in rows) for op in ("increased","decreased","equal")} for k in ("entropy","mean_abs_corr")},
        exact_recoveries=sum(sum(r["recovery"].values()) for r in rows),permutation_histogram_matches=sum(r["permutation_histogram_equal"] for r in rows))
def fig_files(folder, arrays):
    folder.mkdir(parents=True,exist_ok=False)
    h,w=arrays[0].shape
    if any(a.shape!=(h,w) or a.dtype!=np.uint8 for a in arrays): raise RuntimeError("Representative must be unpadded and same-size")
    hist=[np.bincount(a.ravel(),minlength=256) for a in arrays]
    if not np.array_equal(arrays[0],arrays[-1]) or not np.array_equal(hist[0],hist[1]): raise RuntimeError("Figure invariants")
    gap,margin,label_h=12,12,48
    panel=Image.new("L",(5*w+4*gap+2*margin,h+margin+label_h),255)
    draw=ImageDraw.Draw(panel)
    try: font=ImageFont.truetype("DejaVuSerif.ttf",23)
    except OSError: font=ImageFont.load_default()
    for i,(n,a) in enumerate(zip(NAMES,arrays)):
        Image.fromarray(a).save(folder/f"stage{i}_{n}.png")
        x=margin+i*(w+gap)
        panel.paste(Image.fromarray(a),(x,margin))
        draw.text((x+w//2,margin+h+22),f"({chr(97+i)})",font=font,fill=0,anchor="mm")
        assert np.array_equal(np.asarray(panel.crop((x,margin,x+w,margin+h))),a)
    panel.save(folder/"Fig2_Q64.png",dpi=(300,300))
    plt.rcParams.update({"font.family":"DejaVu Serif","font.size":11})
    fig,ax=plt.subplots(5,1,figsize=(7.2,9.8),layout="constrained")
    for i,(a,counts,label) in enumerate(zip(ax,hist,LABELS)):
        a.plot(np.arange(256),counts,linewidth=.85)
        a.set(xlim=(0,255),ylim=(0,None),title=f"({chr(97+i)}) {label}",xlabel="Pixel intensity",ylabel="Frequency")
        a.grid(alpha=.18)
    fig.savefig(folder/"Fig3_Q64.png",dpi=300,facecolor="white");plt.close(fig)
    fig,ax=plt.subplots(3,2,figsize=(7.8,9.5),layout="constrained")
    for col,(a,title) in enumerate([(arrays[0],"Processed plaintext"),(arrays[3],"Final ciphertext")]):
        pairs=[(a[:-1,:-1],a[1:,1:]),(a[:,:-1],a[:,1:]),(a[:-1,:],a[1:,:])]
        for row,((u,v),direction) in enumerate(zip(pairs,("Diagonal","Horizontal","Vertical"))):
            u,v=u.ravel(),v.ravel()
            idx=np.random.default_rng(2026).choice(u.size,min(5000,u.size),replace=False)
            q=ax[row,col];q.scatter(u[idx],v[idx],s=4,alpha=.3,linewidths=0)
            q.set(xlim=(0,255),ylim=(0,255),title=f"({chr(97+2*row+col)}) {title}: {direction}",xlabel="Pixel value",ylabel="Adjacent pixel value")
            q.grid(alpha=.15)
    fig.savefig(folder/"Fig4_Q64.png",dpi=300,facecolor="white");plt.close(fig)
    with (folder/"histogram_counts.csv").open("w",newline="") as f:
        wr=csv.writer(f);wr.writerow(["intensity",*NAMES]);wr.writerows(zip(range(256),*hist))
    return dict(shape=[h,w],display_scaling="none; exact grayscale uint8, no resizing of Fig2 panels",scatter_seed=2026,scatter_max_pairs=5000,panel_margin=margin,panel_gap=gap,
        array_sha256={n:array_hash(a) for n,a in zip(NAMES,arrays)},files_sha256={f.name:sha(f.read_bytes()) for f in sorted(folder.iterdir()) if f.is_file()})
def main():
    ap=argparse.ArgumentParser()
    g=ap.add_mutually_exclusive_group(required=True);g.add_argument("--smoke",action="store_true");g.add_argument("--dataset-dir",type=Path)
    ap.add_argument("--workers",type=int,default=8);ap.add_argument("--out",type=Path,required=True)
    a=ap.parse_args()
    if a.out.exists() or a.workers<1: ap.error("Use new output directory and positive workers.")
    from v4_secure_pipeline import ALGORITHM_VERSION,encrypt_image_secure,decrypt_image_secure
    from dicom_loader import load_dicom_as_uint8
    import pydicom
    if ALGORITHM_VERSION!="AMIE-BakerChen-Q64-v3": raise RuntimeError("Algorithm mismatch")
    hashes=source_check()
    ref=json.loads((ROOT/"normalized_reference_hashes.json").read_text())
    jobs=[(1,(np.indices((64,64))[0]*3+np.indices((64,64))[1]*2).astype(np.uint8)),(2,np.arange(65*67,dtype=np.uint8).reshape(65,67))] if a.smoke else load_jobs(a.dataset_dir)
    figure_index=1 if a.smoke else 21
    a.out.mkdir(parents=True)
    report=dict(algorithm=ALGORITHM_VERSION,scope="synthetic" if a.smoke else "100 normalized MR images",platform=platform.platform(),python=sys.version,numpy=np.__version__,pydicom=getattr(pydicom,"__version__","import-only shim"),workers=a.workers,source_sha256=hashes,harness_sha256=sha(Path(__file__).read_bytes()),reference_hashes_sha256=sha((ROOT/"normalized_reference_hashes.json").read_bytes()),protocol=dict(plaintext_change="center byte XOR 1",key_change="first key byte XOR 1",nonce="image index as 16-byte big-endian; reused only within differential/key-sensitivity research case",key="fixed public benchmark key; not production",cipher_statistics="all padded ciphertext bytes; all adjacent pairs",stage_statistics="permutation input is padded; logical plaintext and recovered also separately measured",summary="mean and sample SD across images; no independent repeat claim"),rows=[],completed=False)
    report_path=a.out/"Final1_Report.json"
    def save():
        tmp=report_path.with_suffix(".tmp");tmp.write_text(json.dumps(report,indent=2,allow_nan=False));tmp.replace(report_path)
    save()
    with (ProcessPoolExecutor(max_workers=a.workers) if a.workers>1 else nullcontext(None)) as ex:
        for i,job in jobs:
            x=job if a.smoke else load_dicom_as_uint8(job)
            name=f"image_{i:03d}"
            if x.dtype!=np.uint8 or x.ndim!=2: raise RuntimeError("Expected grayscale uint8")
            if not a.smoke and array_hash(x)!=ref[name]: raise RuntimeError("Normalized reference mismatch: "+name)
            y=x.copy();y[x.shape[0]//2,x.shape[1]//2]^=np.uint8(1)
            assert np.count_nonzero(x!=y)==1
            nonce=i.to_bytes(16,"big")
            def enc(u,k): return encrypt_image_secure(u,k,session_nonce=nonce,max_workers=a.workers,executor=ex)
            def dec(q,k): return decrypt_image_secure(q["encrypted_image"],q["metadata"],q["authentication_tag"],k,max_workers=a.workers,executor=ex)["decrypted_image"]
            q=enc(x,KEY);r=dec(q,KEY)
            q2=enc(y,KEY);r2=dec(q2,KEY)
            q3=enc(x,KEY2);r3=dec(q3,KEY2)
            recovery=dict(original=bool(np.array_equal(x,r)),modified=bool(np.array_equal(y,r2)),changed_key=bool(np.array_equal(x,r3)))
            if not all(recovery.values()): raise RuntimeError("Exact recovery mismatch")
            arrays=dict(logical_plaintext=x,padded_plaintext=q["stage_padded"],global_permutation=q["stage_global_permutation"],baker_block_diffusion=q["stage_block_diffusion"],final_ciphertext=q["encrypted_image"],recovered_processed_image=r)
            hist_equal=bool(np.array_equal(np.bincount(arrays["padded_plaintext"].ravel(),minlength=256),np.bincount(arrays["global_permutation"].ravel(),minlength=256)))
            if not hist_equal: raise RuntimeError("Permutation histogram mismatch")
            row=dict(name=name,shape=list(x.shape),cipher_shape=list(q["encrypted_image"].shape),logical_bytes=int(x.size),cipher_bytes=int(q["encrypted_image"].size),input_sha256=array_hash(x),nonce=nonce.hex(),recovery=recovery,permutation_histogram_equal=hist_equal,stages={n:dict(shape=list(v.shape),sha256=array_hash(v),stats=stats(v)) for n,v in arrays.items()},plaintext_change=diff(q["encrypted_image"],q2["encrypted_image"]),key_change=diff(q["encrypted_image"],q3["encrypted_image"]))
            row["cipher_stats"]=row["stages"]["final_ciphertext"]["stats"]
            report["rows"].append(row)
            if i==figure_index:
                report["figures"]=dict(name=name,**fig_files(a.out/"figures",[x,arrays["global_permutation"],arrays["baker_block_diffusion"],arrays["final_ciphertext"],r]))
            save();print(f"{name} PASS 3/3 recoveries",flush=True)
    report["summary"]=summarize(report["rows"]);report["completed"]=report["pass"]=True
    save()
    print(f"PASS: {len(jobs)} inputs; {3*len(jobs)} exact recoveries; {len(jobs)} synchronized stage records",flush=True)
if __name__=="__main__": main()
