"""Audit the archived R1-6 report; does not rerun medical encryption.
Usage: python verify_baseline.py --report Windows_R16_Baseline_Report.json
       [--baseline-archive R1-6_Baseline_Reproducibility.zip]
       [--prior-report Windows_R15_Performance.json]
       [--original-baselines baseline-repro.zip]
       [--medical-archive "Medical_Image_Encryption(4).zip"] --out audit_output
"""
import argparse, collections, csv, hashlib, io, json, math, statistics, zipfile
from pathlib import Path
M=("AMIE-Q64","Kamal2021","Afzal2025","Liu2026-adapted")
P=("current_baseline","stream_K_only","dna_K_only","raw_u64_index_only","equation_fibonacci_only","method_equation_profile","rom_example_profile")
N={f"image_{i:03d}" for i in range(1,101)}
S={f"image_{i:03d}" for i in (1,21,50,75,100)}
K=("encrypt_s","decrypt_s","npcr_percent","uaci_percent","entropy_pooled","entropy_channel_mean","reduced_chi_square_channel_mean","mean_abs_corr","mean_abs_channel_direction_corr","corr_horizontal","corr_vertical","corr_diagonal")
C=K[-3:]
sha=lambda b:hashlib.sha256(b).hexdigest()
mean=statistics.mean
def require(ok,msg):
    if not ok: raise ValueError(msg)
def near(a,b): return math.isclose(a,b,rel_tol=1e-11,abs_tol=1e-12)
def writecsv(path,records):
    with path.open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=list(records[0]));w.writeheader();w.writerows(records)
def main():
    ap=argparse.ArgumentParser()
    for key in ("report","out"): ap.add_argument("--"+key,required=True,type=Path)
    for key in ("baseline-archive","prior-report","original-baselines","medical-archive"): ap.add_argument("--"+key,type=Path)
    a=ap.parse_args(); d=json.loads(a.report.read_text(encoding="utf-8")); rows=d["rows"]
    require(d["algorithm"]=="AMIE-BakerChen-Q64-v3" and d["completed"] is True and d["pass"] is True and d["repeats"]==3 and d["workers"]==8,"Unexpected experiment profile")
    expected={(n,m,"main",r) for n in N for m in M for r in (1,2,3)}|{(n,"Afzal2025",p,1) for n in S for p in P}
    keys=[(r["name"],r["method"],r["profile"],r["repeat"]) for r in rows]
    require(len(keys)==len(set(keys))==len(expected)==1235 and set(keys)==expected,"Coverage or duplicate error")
    by=collections.defaultdict(list); inputs=collections.defaultdict(set); chan_rows=[]; af_deltas=[]
    for r in rows:
        n,m,p=r["name"],r["method"],r["profile"];by[m,p,n].append(r)
        require(r["exact"] is True,"Recovery flag failure")
        inputs[n].add((r["input_sha256"],tuple(r["shape"]),r["logical_bytes"]))
        h,w=r["shape"]; logical=h*w; cshape=r["cipher_shape"]; cb=math.prod(cshape)
        require(logical==r["logical_bytes"] and cb==r["cipher_bytes"] and min(h,w)>0,"Shape/byte mismatch")
        if m=="AMIE-Q64": expected_shape=[((h+63)//64)*64,((w+63)//64)*64]
        elif m=="Liu2026-adapted":
            side=((max(h,w)+3)//4)*4;expected_shape=[side,side,3]
        else: expected_shape=[h,w]
        require(cshape==expected_shape,"Unexpected ciphertext dimensions")
        require(r["adapted_input_changed_bytes"]==(3 if m=="Liu2026-adapted" else 1),"Perturbation count mismatch")
        for k in K: require(math.isfinite(r[k]),"Nonfinite metric")
        require(r["encrypt_s"]>0 and r["decrypt_s"]>0,"Nonpositive time")
        changed=r["cipher_changed_bytes"]
        require(isinstance(changed,int) and 0<=changed<=cb and near(r["npcr_percent"],100*changed/cb),"NPCR mismatch")
        diff=r["uaci_percent"]*255*cb/100
        require(abs(diff-round(diff))<1e-5 and changed<=round(diff)<=255*changed,"UACI inconsistent with integer differences")
        cc=r["channels"];nc=len(cc)
        require([c["channel"] for c in cc]==(["R","G","B"] if m=="Liu2026-adapted" else ["gray"]),"Channel layout mismatch")
        require(0<=r["entropy_pooled"]<=8+1e-12 and r["entropy_pooled"]+1e-12>=r["entropy_channel_mean"],"Entropy range/concavity")
        for q in cc:
            require(0<=q["entropy"]<=8+1e-12 and q["reduced_chi_square"]>=0 and all(-1<=q[k]<=1 for k in C),"Channel range")
        for k,j in (("entropy_channel_mean","entropy"),("reduced_chi_square_channel_mean","reduced_chi_square"),("npcr_percent","npcr_percent"),("uaci_percent","uaci_percent"),*((k,k) for k in C)):
            require(near(r[k],mean(q[j] for q in cc)),"Channel aggregate mismatch "+k)
        require(near(r["mean_abs_corr"],mean(abs(r[k]) for k in C)) and near(r["mean_abs_channel_direction_corr"],mean(abs(q[k]) for q in cc for k in C)),"Correlation aggregate mismatch")
        if nc==1: require(near(r["entropy_pooled"],cc[0]["entropy"]),"Gray entropy mismatch")
        if m=="Afzal2025":
            require(changed==1 and near(r["npcr_percent"],100/logical) and round(diff) in (1,4,16,64),"Afzal local-byte/one-bit rotation invariant")
            af_deltas.append(round(diff))
    require(all(len(v)==1 for v in inputs.values()) and len({next(iter(v))[0] for v in inputs.values()})==100,"Input hash/shape agreement mismatch")
    summary=[]; channel_summary=[]; deterministic={}
    for m,p in sorted({(m,p) for m,p,n in by}):
        cases=[by[m,p,n] for n in sorted(N if p=="main" else S)]
        per=[{k:mean(r[k] for r in rr) for k in ("logical_bytes","cipher_bytes",*K)} for rr in cases]
        o=dict(method=m,profile=p,images=len(cases),executions=sum(map(len,cases)),exact=sum(r["exact"] for rr in cases for r in rr),logical_bytes=sum(x["logical_bytes"] for x in per),cipher_bytes=sum(x["cipher_bytes"] for x in per))
        for k in K:
            v=[x[k] for x in per];o[k+"_mean"]=mean(v);o[k+"_sd"]=statistics.stdev(v)
        for k in ("encrypt_s","decrypt_s"):
            for label in ("logical","cipher"): o[k+"_"+label+"_weighted_MB_s"]=o[label+"_bytes"]/sum(x[k] for x in per)/1e6
        summary.append(o)
        if p=="main":
            deterministic[m]=sum(len({tuple(r[k] for k in K[2:]) for r in rr})==1 for rr in cases)
            for c in range(len(cases[0][0]["channels"])):
                ch=dict(method=m,channel=cases[0][0]["channels"][c]["channel"],images=len(cases))
                for k in ("entropy","reduced_chi_square","npcr_percent","uaci_percent",*C):
                    v=[mean(r["channels"][c][k] for r in rr) for rr in cases];ch[k+"_mean"]=mean(v);ch[k+"_sd"]=statistics.stdev(v)
                channel_summary.append(ch)
    orig={(r["method"],r["profile"]):r for r in d["summary"]}
    require(len(orig)==len(summary)==11,"Summary group mismatch")
    checks=0
    for r in summary:
        o=orig[r["method"],r["profile"]];require(set(o)==set(r),"Summary fields differ")
        for k,v in r.items():
            require((near(v,o[k]) if isinstance(v,(int,float)) else v==o[k]),"Summary discrepancy "+k);checks+=1
    require(all(deterministic[m]==100 for m in M[1:]),"Fixed baseline metric repeat mismatch")
    padding={}
    for m in M:
        rr=[by[m,"main",n][0] for n in sorted(N)]
        padding[m]={"logical_bytes":sum(r["logical_bytes"] for r in rr),"cipher_bytes":sum(r["cipher_bytes"] for r in rr),"padded_images":sum(r["cipher_bytes"]!=r["logical_bytes"]*(3 if m.startswith("Liu") else 1) for r in rr)}
        padding[m]["cipher_to_logical_ratio"]=padding[m]["cipher_bytes"]/padding[m]["logical_bytes"]
    audit=dict(report_sha256=sha(a.report.read_bytes()),rows=len(rows),main_rows=1200,interpretation_rows=35,exact_flags=sum(r["exact"] for r in rows),unique_input_hashes=len(inputs),npcr_count_checks=len(rows),summary_groups=len(summary),summary_field_checks=checks,afzal_invariant_rows=len(af_deltas),afzal_absolute_byte_differences=dict(collections.Counter(af_deltas)),afzal_theoretical_mean_npcr=mean(100/next(iter(v))[2] for v in inputs.values()),identical_statistical_repeats_by_method=deterministic,padding=padding,checks_scope="Report consistency, not independent medical rerun or proof of confidentiality.")
    if a.baseline_archive:
        with zipfile.ZipFile(a.baseline_archive) as z:
            require(z.testzip() is None,"Archive CRC")
            actual={n.removeprefix("source/"):sha(z.read(n)) for n in z.namelist() if n.startswith("source/") and not n.endswith("/")}
            require(actual==d["source_sha256"]==json.loads(z.read("source_hashes.json")),"Source digest mismatch")
            require(sha(z.read("run_baseline_comparison.py"))==d["harness_sha256"],"Harness digest mismatch")
        audit["source_hash_matches"]=len(actual);audit["harness_hash_match"]=True
    if a.prior_report:
        prior=json.loads(a.prior_report.read_text(encoding="utf-8"))["source_sha256"]
        require(all(d["source_sha256"].get(k)==v for k,v in prior.items()),"R1-5 source mismatch")
        audit["prior_source_hash_matches"]=len(prior)
    if a.original_baselines:
        with zipfile.ZipFile(a.original_baselines) as z:
            original={n.rsplit("/",1)[-1]:sha(z.read(n)) for n in z.namelist() if n.endswith(("afzal_p21.py","kamal2021_repro.py","liu2026_repro.py"))}
        require(len(original)==3 and all(d["source_sha256"].get(k)==v for k,v in original.items()),"Original baseline mismatch")
        audit["original_baseline_hash_matches"]=len(original)
    if a.medical_archive:
        with zipfile.ZipFile(a.medical_archive) as z:
            mn=next(n for n in z.namelist() if n.endswith("/selected/selected_images.csv"))
            manifest=list(csv.DictReader(io.StringIO(z.read(mn).decode("utf-8-sig"))))
            require(len(manifest)==100 and {r["destination_name"] for r in manifest}=={n+".dcm" for n in N},"Archive manifest coverage")
            for r in manifest:
                b=z.read(mn.rsplit("/",1)[0]+"/"+r["destination_name"])
                require(sha(b)==r["sha256"] and len(b)==int(r["source_size_bytes"]),"Archived DICOM hash mismatch")
        audit["archived_raw_dicom_manifest_matches"]=100
        audit["normalized_input_hashes_independently_recomputed"]=False
    audit["pass"]=True
    a.out.mkdir(parents=True,exist_ok=True)
    writecsv(a.out/"Recomputed_Baselines.csv",summary);writecsv(a.out/"Recomputed_Channel_Metrics.csv",channel_summary)
    (a.out/"R1-6_5_Audit.json").write_text(json.dumps(audit,indent=2),encoding="utf-8")
    print("PASS:",len(rows),"rows;",len(summary),"summaries;",checks,"summary fields")
if __name__=="__main__": main()
