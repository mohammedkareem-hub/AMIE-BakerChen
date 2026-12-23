"""Verify FINAL-1 output without DICOM files or rerunning encryption."""
import argparse,csv,hashlib,json,math,statistics
from pathlib import Path
import numpy as np
from PIL import Image
ROOT=Path(__file__).resolve().parent
NAMES=("processed_plaintext","global_permutation","baker_block_diffusion","final_ciphertext","recovered_processed_image")
STAGES=("logical_plaintext","padded_plaintext","global_permutation","baker_block_diffusion","final_ciphertext","recovered_processed_image")
def sha(b): return hashlib.sha256(b).hexdigest()
def check(condition,message):
    if not condition: raise ValueError(message)
def equal(a,b,path="summary"):
    if isinstance(a,dict):
        check(isinstance(b,dict) and set(a)==set(b),path+" fields")
        for k in a: equal(a[k],b[k],path+"."+k)
    elif isinstance(a,(int,float)) and not isinstance(a,bool):
        check(isinstance(b,(int,float)) and math.isclose(a,b,rel_tol=1e-12,abs_tol=1e-12),path)
    else: check(a==b,path)
def stats(a):
    h=np.bincount(a.ravel(),minlength=256)
    q=h[h>0]/a.size
    def corr(u,v):
        u=u.astype(float).ravel();v=v.astype(float).ravel()
        if np.std(u)==0 or np.std(v)==0: return 0.
        return float(np.corrcoef(u,v)[0,1])
    co=[corr(a[:,:-1],a[:,1:]),corr(a[:-1,:],a[1:,:]),corr(a[:-1,:-1],a[1:,1:])]
    return dict(entropy=float(-(q*np.log2(q)).sum()),reduced_chi_square=float(((h-a.size/256)**2/(a.size/256)).sum()/255),corr_horizontal=co[0],corr_vertical=co[1],corr_diagonal=co[2],mean_abs_corr=sum(abs(c) for c in co)/3)
def main():
    ap=argparse.ArgumentParser();ap.add_argument("output",type=Path);a=ap.parse_args()
    r=json.loads((a.output/"Final1_Report.json").read_text())
    check(r["algorithm"]=="AMIE-BakerChen-Q64-v3" and r["completed"] is True and r["pass"] is True,"Completion")
    expected=json.loads((ROOT/"frozen_source_sha256.json").read_text())
    check(len(expected)==36 and r["source_sha256"]==expected,"Reported source hashes")
    for n,v in expected.items(): check(sha((ROOT/"source"/n).read_bytes())==v,"Actual source "+n)
    check(r["harness_sha256"]==sha((ROOT/"run_final_results.py").read_bytes()),"Harness")
    check(r["reference_hashes_sha256"]==sha((ROOT/"normalized_reference_hashes.json").read_bytes()),"Reference hashes")
    ref=json.loads((ROOT/"normalized_reference_hashes.json").read_text())
    synthetic=r["scope"]=="synthetic"
    check(synthetic or r["scope"]=="100 normalized MR images","Scope")
    count=2 if synthetic else 100; rows=r["rows"]
    check(len(rows)==count and {x["name"] for x in rows}=={f"image_{i:03d}" for i in range(1,count+1)},"Input coverage")
    check(len({x["nonce"] for x in rows})==count,"Nonce uniqueness across cases")
    for x in rows:
        name=x["name"]; b=x["cipher_bytes"]; h,w=x["shape"]; H,W=x["cipher_shape"]
        check(h*w==x["logical_bytes"] and H*W==b and H==((h+63)//64)*64 and W==((w+63)//64)*64,"Dimensions "+name)
        check(x["nonce"]==int(name[-3:]).to_bytes(16,"big").hex(),"Nonce assignment")
        check(x["recovery"]==dict(original=True,modified=True,changed_key=True) and x["permutation_histogram_equal"] is True,"Recovery/Histogram "+name)
        check(set(x["stages"])==set(STAGES),"Stage names")
        check(x["input_sha256"]==x["stages"]["logical_plaintext"]["sha256"]==x["stages"]["recovered_processed_image"]["sha256"],"Recovered hash")
        if not synthetic: check(x["input_sha256"]==ref[name],"Normalized input "+name)
        for n,s in x["stages"].items():
            check(s["shape"]==([h,w] if n in ("logical_plaintext","recovered_processed_image") else [H,W]),"Stage shape")
            t=s["stats"]
            check(0<=t["entropy"]<=8+1e-12 and t["reduced_chi_square"]>=0 and all(-1-1e-12<=t[k]<=1+1e-12 for k in ("corr_horizontal","corr_vertical","corr_diagonal")),"Metric bounds")
            equal(t["mean_abs_corr"],sum(abs(t[k]) for k in ("corr_horizontal","corr_vertical","corr_diagonal"))/3)
        for k in ("entropy","reduced_chi_square"):
            equal(x["stages"]["padded_plaintext"]["stats"][k],x["stages"]["global_permutation"]["stats"][k])
        equal(x["cipher_stats"],x["stages"]["final_ciphertext"]["stats"])
        for label in ("plaintext_change","key_change"):
            d=x[label];c=d["changed_bytes"];s=d["absolute_difference_sum"];bits=d["changed_bits"]
            check(0<=c<=b and c<=s<=255*c and c<=bits<=8*c,"Difference counts")
            equal(d["npcr_percent"],100*c/b)
            equal(d["uaci_percent"],100*s/(255*b))
            equal(d["bit_hd_percent"],100*bits/(8*b))
    def agg(values): return dict(mean=statistics.mean(values),sd=statistics.stdev(values))
    metric_names=list(rows[0]["cipher_stats"])
    summary=dict(cipher={k:agg([x["cipher_stats"][k] for x in rows]) for k in metric_names},
      differential={label:{k:agg([x[label][k] for x in rows]) for k in ("npcr_percent","uaci_percent","bit_hd_percent")} for label in ("plaintext_change","key_change")},
      stage={n:{k:agg([x["stages"][n]["stats"][k] for x in rows]) for k in metric_names} for n in STAGES},
      final_vs_block={},exact_recoveries=count*3,permutation_histogram_matches=count)
    for k in ("entropy","mean_abs_corr"):
        dif=[x["stages"]["final_ciphertext"]["stats"][k]-x["stages"]["baker_block_diffusion"]["stats"][k] for x in rows]
        summary["final_vs_block"][k]={"increased":sum(v>0 for v in dif),"decreased":sum(v<0 for v in dif),"equal":sum(v==0 for v in dif)}
    equal(summary,r["summary"])
    fig=r["figures"]; folder=a.output/"figures"
    check(fig["name"]==("image_001" if synthetic else "image_021"),"Representative")
    for n,v in fig["files_sha256"].items(): check(sha((folder/n).read_bytes())==v,"Figure file "+n)
    arrays=[]
    for i,n in enumerate(NAMES):
        with Image.open(folder/f"stage{i}_{n}.png") as im:
            check(im.mode=="L","Grayscale")
            arrays.append(np.array(im))
    x=next(row for row in rows if row["name"]==fig["name"])
    h,w=fig["shape"];m,g=fig["panel_margin"],fig["panel_gap"]
    with Image.open(folder/"Fig2_Q64.png") as panel:
        for i,(n,v,sn) in enumerate(zip(NAMES,arrays,("logical_plaintext","global_permutation","baker_block_diffusion","final_ciphertext","recovered_processed_image"))):
            check(v.shape==(h,w) and v.dtype==np.uint8,"Figure array shape")
            check(sha(v.tobytes())==fig["array_sha256"][n]==x["stages"][sn]["sha256"],"Figure data "+n)
            equal(stats(v),x["stages"][sn]["stats"])
            left=m+i*(w+g);check(np.array_equal(np.asarray(panel.crop((left,m,left+w,m+h))),v),"Fig2 lossless crop")
    with (folder/"histogram_counts.csv").open(newline="") as f:
        rr=list(csv.reader(f))
    check(rr[0]==["intensity",*NAMES] and len(rr)==257,"Histogram schema")
    observed=np.array(rr[1:],dtype=int)
    check(np.array_equal(observed[:,0],np.arange(256)),"Histogram bins")
    for i,v in enumerate(arrays): check(np.array_equal(observed[:,i+1],np.bincount(v.ravel(),minlength=256)),"Histogram counts")
    check(np.array_equal(arrays[0],arrays[-1]) and np.array_equal(observed[:,1],observed[:,2]),"Figure recovery/Permutation")
    if not synthetic:
        local=json.loads((ROOT/"Representative_Local_Report.json").read_text())
        check(local["frozen_source_sha256"]==expected,"Local representative source")
        check(local["array_sha256"]==fig["array_sha256"],"Linux/Windows representative array mismatch")
        print("PASS: all five representative array hashes agree with Linux.")
    print(f"PASS: {count} input records; {3*count} reported exact recoveries; all summaries, differential arithmetic, source hashes and representative lossless figures verified.")
if __name__=="__main__": main()
