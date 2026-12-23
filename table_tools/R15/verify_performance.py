"""Recompute performance statistics independently from R1-5 measured rows."""
import json, math, statistics as st, hashlib, csv, sys
from collections import defaultdict
from pathlib import Path
from itertools import product
from zipfile import ZipFile
ROOT=Path(__file__).resolve().parent
def sha(b): return hashlib.sha256(b).hexdigest()
def main():
    p=ROOT/"Windows_R15_Performance.json"
    d=json.loads(p.read_text())
    assert d["algorithm"]=="AMIE-BakerChen-Q64-v3" and d["completed"] and d["pass_"]
    assert d["manifest_verified"] and d["preflight_count"]==200 and d["workers"]==8 and d["repeats"]==3
    groups=defaultdict(list)
    for r in d["rows"]:
        assert r["exact"] is True and 0<r["logical_bytes"]<=r["padded_bytes"] and r["padded_bytes"]%4096==0
        for k,v in r.items():
            if k.endswith("_s"): assert math.isfinite(v) and v>0,(k,v)
        if r["scope"]=="native_pixel_data":
            assert r["original_dicom_bytes"]>=r["logical_bytes"]
            assert r["binary_package_bytes"]>=r["padded_bytes"]
            for a,b,c in [("sender_api_plus_serialization_s","encryption_s","serialization_s"),("receiver_api_plus_deserialization_s","decryption_s","deserialization_s")]:
                assert math.isclose(r[a],r[b]+r[c],rel_tol=1e-12)
        groups[r["scope"],r["modality"],r["mode"]].append(r)
    expected_groups={("normalized_uint8","MR","workers_1"),("normalized_uint8","MR","workers_8"),("native_pixel_data","MR","workers_8"),("native_pixel_data","CT","workers_8")}
    assert set(groups)==expected_groups and len(d["rows"])==d["measured_roundtrips"]==1200
    fields=("encryption_s","decryption_s","sender_api_plus_serialization_s","receiver_api_plus_deserialization_s","inner_verify_only_s","outer_verify_with_key_derivation_s","serialization_s","deserialization_s")
    rows=[]; checks=[]; storage=[]
    for key,rr in sorted(groups.items()):
        scope,mod,mode=key
        by=defaultdict(list)
        for r in rr: by[r["name"]].append(r)
        expected={("image" if mod=="MR" else "ct")+f"_{i:03d}.dcm" for i in range(1,101)}
        assert set(by)==expected and len(rr)==300
        for name,r in by.items():
            assert sorted(x["repeat"] for x in r)==[1,2,3]
            for field in ["logical_bytes","padded_bytes"]+ (["original_dicom_bytes","binary_package_bytes"] if scope=="native_pixel_data" else []):
                assert len({x[field] for x in r})==1
        for field in fields:
            if field not in rr[0]: continue
            B=[by[n][0]["logical_bytes"] for n in sorted(by)]
            P=[by[n][0]["padded_bytes"] for n in sorted(by)]
            t=[sum(r[field] for r in by[n])/3 for n in sorted(by)]
            m=dict(scope=scope,modality=mod,mode=mode,operation=field,images=100,executions=300,logical_bytes=sum(B),padded_bytes=sum(P),mean_image_s=st.mean(t),sd_image_s=st.stdev(t),median_image_s=st.median(t),logical_weighted_MB_s=sum(B)/(1e6*sum(t)),logical_mean_image_MB_s=st.mean(b/(1e6*v) for b,v in zip(B,t)),padded_mean_image_MB_s=st.mean(b/(1e6*v) for b,v in zip(P,t)))
            rows.append(m)
        checks.append(dict(scope=scope,modality=mod,mode=mode,images=100,repeats_each=3,exact_roundtrips=300))
        if scope=="native_pixel_data":
            a=sum(v[0]["original_dicom_bytes"] for v in by.values()); b=sum(v[0]["binary_package_bytes"] for v in by.values())
            storage.append(dict(modality=mod,original_dicom_bytes=a,binary_package_bytes=b,overhead_bytes=b-a,overhead_percent=(b/a-1)*100))
    for name in sorted({r["name"] for r in groups["normalized_uint8","MR","workers_1"]}):
        sizes=[{(r["logical_bytes"],r["padded_bytes"]) for r in groups["normalized_uint8","MR",mode] if r["name"]==name} for mode in ("workers_1","workers_8")]
        assert sizes[0]==sizes[1]
        native={r["logical_bytes"] for r in groups["native_pixel_data","MR","workers_8"] if r["name"]==name}
        assert native=={2*next(iter(sizes[0]))[0]}
    lookup=lambda r: tuple(r[k] for k in ("scope","modality","mode","operation"))
    old={lookup(r):r for r in d["summary"]}
    assert len(old)==len(d["summary"])==len(rows)==22
    max_diff=0
    for r in rows:
        o=old[lookup(r)]
        assert set(r)==set(o)
        for k,v in r.items():
            if isinstance(v,float):
                assert math.isclose(v,o[k],rel_tol=1e-12,abs_tol=1e-12)
                max_diff=max(max_diff,abs(v-o[k]))
            else: assert v==o[k]
    index={lookup(r):r for r in rows}
    speedup={op:index["normalized_uint8","MR","workers_1",op]["mean_image_s"]/index["normalized_uint8","MR","workers_8",op]["mean_image_s"] for op in ("encryption_s","decryption_s")}
    with (ROOT/"Recomputed_Performance.csv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    ref=json.loads((ROOT/"Windows_R14_Report.json").read_text())
    assert d["source_sha256"]==ref["source_sha256"] and len(d["source_sha256"])==35
    audit=dict(report_sha256=sha(p.read_bytes()),algorithm=d["algorithm"],completed=True,roundtrips=1200,main_api_calls=2400,exact_roundtrips=1200,failed_roundtrips=0,group_checks=checks,summary_records_matched=22,max_summary_absolute_difference=max_diff,source_hashes_matching_R14=35,speedup=speedup,storage=storage,manifest_status="reported verified by Windows harness; clinical inputs not reread by this verifier")
    if len(sys.argv)>1:
        with ZipFile(sys.argv[1]) as z:
            expected=json.loads(z.read("frozen_source_sha256.json"))
            assert expected==d["source_sha256"]
            assert all(sha(z.read("source/"+n))==v for n,v in expected.items())
            assert sha(z.read("run_q64_performance.py"))==d["harness_sha256"]
        audit.update(actual_archived_source_files_matched=35,actual_archived_harness_matched=True)
    (ROOT/"R1-5_4_Audit.json").write_text(json.dumps(audit,indent=2)+"\n")
    print("PASS: 1200/1200 exact roundtrips; 22/22 summaries; 35/35 R14 source hashes.")
if __name__=="__main__":main()
