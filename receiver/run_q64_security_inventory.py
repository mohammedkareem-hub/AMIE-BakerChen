#!/usr/bin/env python3
"""Q64-v3 synthetic receiver mutation/replay audit; PUBLIC research fixture only."""
import argparse, collections, hashlib, importlib.util, json, os, pathlib, platform, random, subprocess, sys, tempfile, time
ROOT=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/"security-fuzz"))
sys.path.insert(0,str(ROOT/"replay-receiver"))
from run_security_fuzz import produce_cases, parse_offsets, MAX_BYTES
from real_go_receiver_with_replay import receive_with_persistent_replay_protection, ReceiverVerificationError
from hardened_replay_cache import HardenedReplayCache, ReplayDetectedError
def sha(b): return hashlib.sha256(b).hexdigest()
def classify(err):
    if "outer HMAC authentication failed" in err: return "outer_hmac"
    if "inner HMAC authentication failed" in err: return "inner_hmac"
    if "recovered plaintext context mismatch" in err: return "post_inverse_context"
    if err.startswith("FAIL:"): return "other_receiver_rejection"
    return "unclassified"
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--report",type=pathlib.Path,default=ROOT/"Q64_Security_Report.json")
    ap.add_argument("--bitflips",type=int,default=750)
    ap.add_argument("--replay-count",type=int,default=80)
    args=ap.parse_args()
    if args.bitflips<args.replay_count or args.replay_count<1: ap.error("bitflips must be >= replay-count >=1")
    fixture=ROOT/"synthetic-public-vector"
    v=json.loads((fixture/"synthetic_128x128_test_vector.json").read_text())
    raw=(fixture/"synthetic_128x128.amiedcm").read_bytes()
    orig=(fixture/"synthetic_128x128_original.dcm").read_bytes()
    assert v["validation_key_is_public_test_vector_only"] is True and v["synthetic_only"] is True
    key=bytes.fromhex(v["validation_master_key_hex"])
    assert sha(raw)==v["expected_hashes"]["serialized_package_sha256"]
    assert sha(orig)==v["expected_hashes"]["original_dicom_sha256"]
    cases=[]; replay_inputs=[]; skipped=0; seen=set()
    report=dict(algorithm=v["algorithm_version"],platform=platform.platform(),python=sys.version,
        go=subprocess.check_output(["go","version"],text=True).strip(),fixture_sha256=sha(raw),
        seed=20261104,scope="single public synthetic fixture; bounded mutation and replay-state robustness; not a confidentiality proof",
        source_sha256={str(x.relative_to(ROOT)):sha(x.read_bytes()) for x in sorted(ROOT.rglob("*")) if x.is_file() and x.suffix in {".go",".py"} and "__pycache__" not in str(x)},
        mutation_cases=cases, replay_cases=[], completed=False)
    t=time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="amie-q64-security-") as d:
        tmp=pathlib.Path(d); binary=tmp/("receiver.exe" if os.name=="nt" else "receiver")
        subprocess.run(["go","build","-o",str(binary),"."],cwd=ROOT/"go-receiver",check=True)
        inp=tmp/"input.amiedcm"; out=tmp/"recovered.dcm"; inp.write_bytes(raw)
        def call(blob,signed):
            inp.write_bytes(blob)
            if out.exists():out.unlink()
            cmd=[str(binary),"-package",str(inp),"-key-hex",key.hex(),"-max-bytes",str(MAX_BYTES)]
            cmd+=["-out-dicom",str(out)] if signed else ["-auth-only"]
            try:
                cp=subprocess.run(cmd,capture_output=True,text=True,timeout=30)
                err=cp.stderr.strip()
                if cp.returncode==0: status="accepted"
                elif cp.returncode!=1 or "panic:" in err or "fatal error:" in err or not err.startswith("FAIL:"):status="unexpected_process_failure"
                else:status="rejected"
                return status,err,cp.returncode,out.exists()
            except subprocess.TimeoutExpired:return "timeout","timeout",None,out.exists()
        status,err,rc,has=call(raw,True)
        report["valid_reference_exact"]=status=="accepted" and has and out.read_bytes()==orig
        if not report["valid_reference_exact"]:raise RuntimeError("valid reference failed: "+err)
        for cat,detail,blob,_,signed in produce_cases(raw,parse_offsets(raw),random.Random(20261104),key,args.bitflips):
            if blob==raw:
                skipped+=1;continue
            digest=sha(blob)
            if cat=="bit_flip" and len(replay_inputs)<args.replay_count:replay_inputs.append((digest,blob))
            status,err,rc,has=call(blob,signed)
            cases.append(dict(case_id=f"M{len(cases)+1:04}",category=cat,detail=detail,sha256=digest,duplicate_input=digest in seen,
               signed_by_public_test_key=signed,mode="full_receiver" if signed else "auth_only",status=status,
               rejection_path=classify(err) if status=="rejected" else None,stderr=err,returncode=rc,recovered_file_exists=has,
               passed=status=="rejected" and not has))
            seen.add(digest)
        cache=HardenedReplayCache.provision(tmp/"replay.sqlite",receiver_id="r1-3-q64")
        try:
            for digest,blob in replay_inputs:
                status="unexpected_accept";err=""
                try:
                    receive_with_persistent_replay_protection(raw_package=blob,public_validation_key=key,go_receiver_binary=binary,cache=cache,expected_original_sha256=sha(orig))
                except ReceiverVerificationError as e:
                    err=str(e)
                    status="rejected" if err.startswith("Go receiver rejected: FAIL:") and "panic:" not in err and "fatal error:" not in err else "unexpected_error"
                except Exception as e:status="unexpected_error";err=f"{type(e).__name__}: {e}"
                entries=cache.count_entries()
                report["replay_cases"].append(dict(case_id=f"R{len(report['replay_cases'])+1:03}",sha256=digest,overlap_mutation_suite=digest in seen,
                    status=status,error=err,cache_entries=entries,passed=status=="rejected" and entries==0))
            rec=receive_with_persistent_replay_protection(raw_package=raw,public_validation_key=key,go_receiver_binary=binary,cache=cache,expected_original_sha256=sha(orig))
            report["replay_valid_delivery_exact"]=rec.recovered_dicom==orig and cache.count_entries()==1
            try:
                receive_with_persistent_replay_protection(raw_package=raw,public_validation_key=key,go_receiver_binary=binary,cache=cache,expected_original_sha256=sha(orig))
            except ReplayDetectedError: report["replay_duplicate_rejected"]=True
            else:report["replay_duplicate_rejected"]=False
        finally:cache.close()
    report.update(mutation_attempts=len(cases),mutation_unique_inputs=len(seen),mutation_passed=sum(x["passed"] for x in cases),
        skipped_unchanged_inputs=skipped,category_counts=dict(collections.Counter(x["category"] for x in cases)),
        rejection_paths=dict(collections.Counter(x["rejection_path"] or "not_rejected" for x in cases)),
        replay_attempts=len(report["replay_cases"]),replay_passed=sum(x["passed"] for x in report["replay_cases"]),
        replay_unique_inputs=len(set(x["sha256"] for x in report["replay_cases"])),
        replay_overlap_with_mutations=sum(x["overlap_mutation_suite"] for x in report["replay_cases"]),
        completed=True,wall_seconds=time.perf_counter()-t)
    report["pass"]=report["mutation_passed"]==len(cases) and report["replay_passed"]==args.replay_count and report["replay_valid_delivery_exact"] and report["replay_duplicate_rejected"]
    args.report.parent.mkdir(parents=True,exist_ok=True)
    args.report.write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(json.dumps({k:report[k] for k in ("mutation_attempts","mutation_unique_inputs","mutation_passed","rejection_paths","replay_attempts","replay_passed","replay_overlap_with_mutations","pass")},indent=2))
    return 0 if report["pass"] else 1
if __name__=="__main__":sys.exit(main())
