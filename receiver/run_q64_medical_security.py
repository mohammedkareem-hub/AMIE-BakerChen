"""R1-3.4: native DICOM negative receiver and persistent replay tests.
Public research keys only. Never use production credentials or publish clinical files.
"""
import argparse, collections, hashlib, hmac, importlib.util, json, os, platform
import pathlib, subprocess, sys, tempfile, time, types, zipfile
from concurrent.futures import ProcessPoolExecutor

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "replay-receiver"))
from hardened_replay_cache import HardenedReplayCache, ReplayDetectedError
from real_go_receiver_with_replay import receive_with_persistent_replay_protection, ReceiverVerificationError

PINNED = {'baker_map.py': 'b6ab8750e05ba2cbbe0d73bb96e529bed85db585c0b8d9af6afc8b34cffe6553',
 'block_utils.py': 'bb315cc0de71e4be6da88694c4e44e5b8020678f8ec3feb90dadc3c36725fb67',
 'chaotic_generator.py': '6f97c492b03c284100903119fdf8b14514353305627306acd399c42751a2490f',
 'dicom_loader.py': 'bdb2af543573dbd353cc4e2c22ffa0a223c6fff74bc40a1ca644acdeb5cc3f48',
 'dicom_native_adapter.py': 'dea5990f31ee4fdd0f9e5302df5a26de4072971b9d7b7fc75d1567da6c9ba0f1',
 'dicom_native_io.py': '4573f5d796d12f466b2a84596bea08d2bb8326b3d881c7678c70145a9b571189',
 'go-receiver/chen.go': '8f7492dbf0d942125c89afdb519bda129d0eb8a4a697991009d55a89181dfafd',
 'go-receiver/chen_test.go': '35374d1ac0d6c8d36031e65b52db3aa819bc18fe9a0dc7d8d7a912a4c8176c67',
 'go-receiver/decrypt.go': '936ca9bdf3d230aa34e9ac89a2ea62e9d090d8936b75de2d67b795999f0a9c35',
 'go-receiver/fuzz_security_test.go': 'eb1cdce071ac9673ab66ca292e29079f67876de6e8bc2ce4431f1c82bf8d7f9c',
 'go-receiver/main.go': '1cae17b7016c70984d468bc56622d006927a7caf86ac0087301b9a6a7d93952e',
 'go-receiver/main_test.go': '5a05a877d6fc28f7629dece622d87ac4d0563932a58861affacffbed44ef066e',
 'go-receiver/native_test.go': '417dfea3285be45d76416eef6350caf798ccb7d7bcc9c3d0c5ad8b1f35de01b0',
 'go-receiver/protocol_validation.go': 'ec7a408fa462955b2167dee08dd1fbe370127d29e28f8bfb4cb6747c1cb5a3d3',
 'go-receiver/protocol_validation_test.go': 'b0f0a4340fc42d09942a4e1ea6589f5b6263d80295c8001b12f34df433b4ab72',
 'go-receiver/shake256.go': 'a765c1aac05dab380dffb5206ac6e5103193cd24b997055614dd730f431236a8',
 'go-receiver/shake256_test.go': '2f1ee80e67c1467499671356e2f25b499319cb4c8f29a2270c988535b0c35a60',
 'key_schedule_v4.py': 'dcfcd9b7cd0d48352b87e0d6842c5fd285770e70d17e324323f6b5e20decc430',
 'metrics.py': '6c06c1a1d1a531558559d76c71391c2e651bd37fda5e2d8e3ff067f3541c4eed',
 'native_dicom_amie_roundtrip.py': '1381f382a9805bf0e51f82df8b730635b30b45325b41275e4350a59cae9e9d0b',
 'native_dicom_authenticated_package_CFP9.py': 'f16a75c2384102cb148595e88a291a8f9c76bf7ed46a3614e727232f7ce13846',
 'native_dicom_package_serialization_CFP9.py': '22aff1582a818b37c207935d67281b6ed32d98e20e92fc5d269e60e31b43555e',
 'permutation_utils.py': '97bea62bfe2dc6d3d035f88514f1552c50d6227752444788ee1e9e32733bc081',
 'protocol_validation.py': '6a06a0c0d4af314d0d6885a461097c04d1befbc82aecbcafd7c5ac3418a8dfec',
 'q64_core.py': 'eddcadac773fa62e695b509e05ace92959f79a76eaa3cc1581787bb04578f10a',
 'replay-receiver/hardened_replay_cache.py': 'ca1347bb648a445ec0cb24859f175d004710077dba32dfcd43fdefca327be1f0',
 'replay-receiver/real_go_receiver_with_replay.py': 'e6359bffc363b101e2d73d72eecdd212d9674f02ebd093932019bb41d7ad4648',
 'run_dataset_regression.py': '96a8d35ab3d5f2693ea530a6768750a5642c494197bdd804f4d0d7b4d17a8c26',
 'run_paired_regression.py': 'b63695c7f31c53bb91aa55f8435bf2e44711c3a80dbd47e74f9174498c222655',
 'run_q64_security_inventory.py': 'd3b9c098cbc504de484f4b3f6b36fb445dc72f15d14c36792c9db00ca6e351b6',
 'security-fuzz/run_security_fuzz.py': 'f6a53135de7ccce15549f470fcfd48331ee5970cd36908e5c2b35c0c6a020e78',
 'select_images.py': 'ff79716488b560b05d7d232fabbfd81e6c67c56ac81af96abd6e31de5b3912e9',
 'synthetic-public-vector/generate_public_synthetic_vector.py': 'd61655b8c65a066a5ab58875c43327b9fba530444e655897baae97a2f59deef6',
 'synthetic-public-vector/verify_public_synthetic_vector.py': 'bb767fd5ee3fe51ee814ea1715ddda3398f278c054f048380518a16b8102c0df',
 'v4_secure_pipeline.py': '300b2bf4a3b0656e07f4b683f1be1f5bc3d7d23f02c6e243c17601386acd686c',
 'verify_q64_core.py': '825a8d0cd225062f5e35e5181c8d2de1bd320c2327018b6c41d4d075a283a30e'}
COEFF = "8c77ccefdb33945539c8cbb08a86e8a23bb6c1a5a7f1db86e121de559fce00d6"
PUBLIC_KEY = hashlib.sha256(b"AMIE-BakerChen|Native-DICOM|Validation-Master-Key|v1").digest()
RID = "r1-3-4-medical-q64"
def sha(x): return hashlib.sha256(x).hexdigest()

def verify_sources():
    actual = {name:sha((ROOT/name).read_bytes()) for name in PINNED}
    if actual != PINNED: raise RuntimeError("Source integrity mismatch; use the original R1-3 inventory directory")
    for name in ("coefficients.json","go-receiver/coefficients.json"):
        if sha((ROOT/name).read_bytes()) != COEFF: raise RuntimeError("Coefficient mismatch")
    return actual

def load_native(synthetic):
    if importlib.util.find_spec("pydicom") is None:
        if not synthetic: raise RuntimeError("pydicom required for medical DICOM reading")
        # Only frozen fixture byte recovery, never DICOM reading, in this smoke mode.
        mod=types.ModuleType("pydicom"); ds=types.ModuleType("pydicom.dataset")
        ds.Dataset=type("Dataset",(),{})
        def unavailable(*a,**k): raise RuntimeError("pydicom absent: reader not tested")
        mod.dcmread=unavailable; mod.dataset=ds
        sys.modules["pydicom"]=mod; sys.modules["pydicom.dataset"]=ds
        return True
    return False

def flip(b):
    if not b: raise ValueError("Empty input to flip")
    return bytes([b[0]^1])+b[1:]

def frames(raw, magic, order):
    pos=len(magic)+2
    if not raw.startswith(magic+b"\x00\x07"): raise ValueError("Bad reference magic")
    result={}
    for want in order:
        n=int.from_bytes(raw[pos:pos+2],"big"); pos+=2
        label=raw[pos:pos+n]; pos+=n
        size=int.from_bytes(raw[pos:pos+8],"big"); pos+=8
        if label!=want or pos+size>len(raw): raise ValueError("Invalid reference framing")
        result[label]=raw[pos:pos+size]; pos+=size
    if pos!=len(raw): raise ValueError("Invalid reference size")
    return result

def mutations(raw,key):
    from native_dicom_package_serialization_CFP9 import PACKAGE_MAGIC, FIELD_ORDER, _frame, canonical_json_bytes
    from key_schedule_v4 import derive_bytes
    original=frames(raw,PACKAGE_MAGIC,FIELD_ORDER)
    def build(f): return PACKAGE_MAGIC+b"\x00\x07"+b"".join(_frame(l,f[l]) for l in FIELD_ORDER)
    def one(label,val):
        f=original.copy(); f[label]=val; return build(f)
    def jsonmut(label,name,val):
        d=json.loads(original[label]); d[name]=val
        return one(label,canonical_json_bytes(d))
    meta=json.loads(original[b"amie-metadata"])
    ctx=json.loads(original[b"dicom-context"])
    nonce=bytes.fromhex(meta["session_nonce_hex"])
    yield "wrong_key",raw,flip(key),"outer",False
    for name,label in (("ciphertext",b"amie-ciphertext"),("prefix",b"dicom-prefix"),("suffix",b"dicom-suffix"),("inner_tag",b"amie-inner-tag"),("outer_tag",b"dicom-outer-tag")):
        b=original[label]
        yield name,one(label,flip(b) if b else b"\x00"),key,"outer",False
    yield "dicom_context",jsonmut(b"dicom-context","bits_stored",ctx["bits_stored"]+1),key,"outer",False
    # Valid canonical syntax, not rejected prematurely by strict metadata parser.
    yield "amie_metadata",jsonmut(b"amie-metadata","plaintext_context_hex",flip(bytes.fromhex(meta["plaintext_context_hex"])).hex()),key,"outer",False
    yield "nonce",jsonmut(b"amie-metadata","session_nonce_hex",flip(nonce).hex()),key,"outer",False
    for name,label in (("isolated_inner_tag",b"amie-inner-tag"),("isolated_inner_ciphertext",b"amie-ciphertext")):
        f=original.copy(); f[label]=flip(f[label])
        outer=derive_bytes(key,nonce,"native-dicom-envelope-authentication-key",32)
        f[b"dicom-outer-tag"]=hmac.digest(outer,b"AMIE-Native-DICOM-Envelope-v1|"+b"".join(_frame(l,f[l]) for l in FIELD_ORDER[:6]),"sha256")
        yield name,build(f),key,"inner",True
    yield "unsupported_algorithm",jsonmut(b"amie-metadata","algorithm_version","R1-3-4-unsupported"),key,"protocol",False

def python_call(raw,key,executor,original=None):
    from native_dicom_authenticated_package_CFP9 import decrypt_native_dicom_package, NativeDicomAuthenticationError
    from native_dicom_package_serialization_CFP9 import deserialize_native_dicom_package
    try:
        pkg=deserialize_native_dicom_package(raw)
    except ValueError as e:
        # Only this exact intentional version mutation is counted as protocol rejection.
        status="protocol" if str(e)=="Strict native profile: unsupported algorithm or dtype" else "unexpected_parser_error"
        return dict(status=status,error_type=type(e).__name__,error_sha256=sha(str(e).encode()),recovered=False)
    except Exception as e:
        return dict(status="unexpected_error",error_type=type(e).__name__,recovered=False)
    try:
        rec,ev=decrypt_native_dicom_package(pkg,key,executor=executor)
        return dict(status="accepted",recovered=True,exact=rec==original if original is not None else None,
                    inner_verified=ev["inner_authentication_verified"] is True,outer_verified=ev["outer_authentication_verified"] is True)
    except NativeDicomAuthenticationError:
        return dict(status="outer",recovered=False)
    except ValueError as e:
        status="inner" if str(e)=="Authentication failed: wrong key or modified ciphertext/metadata." else "unexpected_value_error"
        return dict(status=status,error_type=type(e).__name__,error_sha256=sha(str(e).encode()),recovered=False)
    except Exception as e:
        return dict(status="unexpected_error",error_type=type(e).__name__,recovered=False)

def go_call(raw,key,binary,tmp,original=None):
    path=tmp/"package.amiedcm"; out=tmp/"out.dcm"
    out.unlink(missing_ok=True); path.write_bytes(raw)
    try:
        cp=subprocess.run([str(binary),"-package",str(path),"-key-hex",key.hex(),"-out-dicom",str(out)],
                          capture_output=True,timeout=60)
        err=cp.stderr.decode("utf-8","replace").strip()
        if cp.returncode==0:
            try: v=json.loads(cp.stdout)
            except ValueError: return dict(status="invalid_evidence",recovered=out.exists())
            return dict(status="accepted",recovered=out.exists(),exact=out.exists() and out.read_bytes()==original if original is not None else None,
                        inner_verified=v.get("inner_hmac_verified") is True,outer_verified=v.get("outer_hmac_verified") is True)
        pathmap={"FAIL: outer HMAC authentication failed":"outer","FAIL: inner HMAC authentication failed":"inner","FAIL: unsupported algorithm version":"protocol"}
        return dict(status=pathmap.get(err,"unexpected_process_failure") if cp.returncode==1 else "unexpected_process_failure",
                    returncode=cp.returncode,recovered=out.exists(),error_sha256=sha(err.encode()))
    except subprocess.TimeoutExpired: return dict(status="timeout",recovered=out.exists())
    finally: out.unlink(missing_ok=True)

def replay_call(raw,key,binary,cache,expected_hash):
    before=cache.count_entries()
    try:
        rec=receive_with_persistent_replay_protection(raw_package=raw,public_validation_key=key,
              go_receiver_binary=binary,cache=cache,expected_original_sha256=expected_hash)
        status="accepted"; exact=sha(rec.recovered_dicom)==expected_hash
    except ReplayDetectedError: status="duplicate"; exact=False
    except ReceiverVerificationError as e:
        status="outer" if str(e)=="Go receiver rejected: FAIL: outer HMAC authentication failed" else "unexpected_verification_error"
        exact=False
    except Exception as e: status="unexpected_"+type(e).__name__; exact=False
    return dict(status=status,exact=exact,before=before,after=cache.count_entries())

def restart_probe(argv):
    # Actual new OS process, reopens existing durable DB; never provisions it.
    package,binary,db,keyhex,expected=argv
    cache=HardenedReplayCache.open(db,receiver_id=RID)
    try: result=replay_call(pathlib.Path(package).read_bytes(),bytes.fromhex(keyhex),pathlib.Path(binary),cache,expected)
    finally: cache.close()
    print(json.dumps(result)); return 0

def case_run(raw,original,key,binary,tmp,executor,mod,name):
    row=dict(modality=mod,name=name,reference_sha256=sha(raw),negative_cases=[],replay={})
    py=python_call(raw,key,executor,original); go=go_call(raw,key,binary,tmp,original)
    row["valid"]={"python":py,"go":go}
    row["valid_pass"]=all(v["status"]=="accepted" and v["exact"] and v["inner_verified"] and v["outer_verified"] for v in (py,go))
    negative=row["negative_cases"]
    ciphertext_mutation=None
    for cat,blob,casekey,expected,signed in mutations(raw,key):
        if (blob==raw and casekey==key): raise RuntimeError("Unchanged challenge")
        py=python_call(blob,casekey,executor); go=go_call(blob,casekey,binary,tmp)
        negative.append(dict(category=cat,package_sha256=sha(blob),wrong_key=casekey!=key,authorized_outer_retag=signed,
           expected=expected,python=py,go=go,passed=all(v["status"]==expected and not v["recovered"] for v in (py,go))))
        if cat=="ciphertext": ciphertext_mutation=blob
    # Dedicated per-image cache: test initial state, poisoning, delivery, duplicate and durable reopen.
    db=tmp/"replay.sqlite"; cache=HardenedReplayCache.provision(db,receiver_id=RID)
    try:
        r=row["replay"]
        r["malformed"]=replay_call(ciphertext_mutation,key,binary,cache,sha(original))
        r["valid"]=replay_call(raw,key,binary,cache,sha(original))
        r["immediate"]=replay_call(raw,key,binary,cache,sha(original))
    finally: cache.close()
    pkg=tmp/"replay_reference.amiedcm"; pkg.write_bytes(raw)
    try:
        cp=subprocess.run([sys.executable,str(pathlib.Path(__file__).resolve()),"--restart-probe",str(pkg),str(binary),str(db),key.hex(),sha(original)],
                          capture_output=True,timeout=75)
        r["restart"]=json.loads(cp.stdout) if cp.returncode==0 else {"status":"unexpected_process_failure"}
    except (ValueError,subprocess.TimeoutExpired): r["restart"]={"status":"invalid_or_timeout"}
    finally: pkg.unlink(missing_ok=True)
    def check(which,status,before,after,exact=False):
        v=r[which]; return v.get("status")==status and v.get("before")==before and v.get("after")==after and v.get("exact")==exact
    r["malformed_pass"]=check("malformed","outer",0,0)
    r["valid_pass"]=check("valid","accepted",0,1,True)
    r["immediate_pass"]=check("immediate","duplicate",1,1)
    r["restart_pass"]=check("restart","duplicate",1,1)
    row["pass"]=row["valid_pass"] and len(negative)==12 and all(x["passed"] for x in negative) and all(r[k] for k in ("malformed_pass","valid_pass","immediate_pass","restart_pass"))
    return row

def main():
    a=argparse.ArgumentParser()
    g=a.add_mutually_exclusive_group(required=True)
    g.add_argument("--dataset-dir",type=pathlib.Path); g.add_argument("--dataset-zip",type=pathlib.Path)
    g.add_argument("--synthetic-only",action="store_true")
    a.add_argument("--report",type=pathlib.Path,required=True); a.add_argument("--workers",type=int,default=8)
    a.add_argument("--targeted",action="store_true",help="Two medical controls only (one per modality)")
    args=a.parse_args()
    if args.report.exists(): a.error("Choose a new report filename")
    if args.workers<1 or args.workers>32: a.error("workers must be 1..32")
    if args.synthetic_only and args.targeted: a.error("targeted is medical-only")
    actual=verify_sources()
    stub=load_native(args.synthetic_only)
    from run_dataset_regression import DirectoryDataset, readcsv, P
    from native_dicom_authenticated_package_CFP9 import encrypt_native_dicom_package
    from native_dicom_package_serialization_CFP9 import serialize_native_dicom_package
    import numpy
    report=dict(algorithm="AMIE-BakerChen-Q64-v3",scope="single frozen synthetic fixture; no reader" if args.synthetic_only else "native medical DICOM targeted" if args.targeted else "full native medical DICOM",
                platform=platform.platform(),python=sys.version,numpy=numpy.__version__,go=subprocess.check_output(["go","version"],text=True).strip(),
                source_sha256=actual,coefficient_sha256=COEFF,harness_sha256=sha(pathlib.Path(__file__).read_bytes()),
                pydicom_import_stub_synthetic_only=stub,preflight=[],results=[],completed=False)
    def save():
        args.report.parent.mkdir(parents=True,exist_ok=True)
        staging=args.report.with_name(args.report.name+".tmp")
        staging.write_text(json.dumps(report,indent=2),encoding="utf-8")
        staging.replace(args.report)
    start=time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="amie-r134-") as temp:
        tmp=pathlib.Path(temp); binary=tmp/("receiver.exe" if os.name=="nt" else "receiver")
        subprocess.run(["go","build","-o",str(binary),"."],cwd=ROOT/"go-receiver",check=True)
        with ProcessPoolExecutor(max_workers=args.workers) as executor:
            def record(raw,original,key,mod,name):
                try:
                    with tempfile.TemporaryDirectory(dir=tmp) as scratch:
                        row=case_run(raw,original,key,binary,pathlib.Path(scratch),executor,mod,name)
                except Exception as e:
                    row=dict(modality=mod,name=name,pass_=False,error_type=type(e).__name__,**{"pass":False})
                report["results"].append(row); save()
                print(mod,name,row["pass"],flush=True)
            if args.synthetic_only:
                v=ROOT/"synthetic-public-vector"
                fixture=json.loads((v/"synthetic_128x128_test_vector.json").read_text())
                record((v/"synthetic_128x128.amiedcm").read_bytes(),(v/"synthetic_128x128_original.dcm").read_bytes(),
                       bytes.fromhex(fixture["validation_master_key_hex"]),"SYNTHETIC","synthetic_128x128")
            else:
                dataset=DirectoryDataset(args.dataset_dir) if args.dataset_dir else zipfile.ZipFile(args.dataset_zip)
                jobs=[]
                with dataset as z:
                    for mod,folder,manifest in [("MR","data/selected","selected_images.csv"),("CT","data/ct_lidc_selected","selected_ct_images.csv")]:
                        records=readcsv(z,folder+"/"+manifest)
                        if len(records)!=100 or len({r["destination_name"] for r in records})!=100: raise ValueError("Expected 100 distinct names")
                        for rec in records:
                            name=rec["destination_name"]; original=z.read(P+folder+"/"+name)
                            ok=sha(original)==rec["sha256"] and len(original)==int(rec["source_size_bytes"])
                            report["preflight"].append(dict(modality=mod,name=name,manifest_match=ok))
                            jobs.append((mod,folder,name,rec["sha256"]))
                    save()
                    if not all(r["manifest_match"] for r in report["preflight"]): raise RuntimeError("Dataset manifest mismatch")
                    for mod,folder,name,digest in jobs:
                        if args.targeted and name not in {"image_021.dcm","ct_001.dcm"}: continue
                        original=z.read(P+folder+"/"+name)
                        if sha(original)!=digest: raise RuntimeError("Dataset changed after preflight")
                        try:
                            with tempfile.TemporaryDirectory(dir=tmp) as sc:
                                path=pathlib.Path(sc)/"input.dcm"; path.write_bytes(original)
                                nonce=hashlib.sha256(b"R1-3.4-Q64-v3-research-only|"+mod.encode()+b"|"+name.encode()).digest()[:16]
                                pkg,_=encrypt_native_dicom_package(path,PUBLIC_KEY,session_nonce=nonce,executor=executor)
                                raw=serialize_native_dicom_package(pkg)
                            record(raw,original,PUBLIC_KEY,mod,name)
                        except Exception as e:
                            report["results"].append(dict(modality=mod,name=name,error_type=type(e).__name__,**{"pass":False})); save()
                            print(mod,name,"False",type(e).__name__,flush=True)
    rows=report["results"]; neg=[n for r in rows for n in r.get("negative_cases",[])]
    count=1 if args.synthetic_only else 2 if args.targeted else 200
    summary=dict(selected=count,completed_images=len(rows),passed_images=sum(r["pass"] for r in rows),
                 challenge_requests=len(neg),distinct_modified_package_bytes=len({n["package_sha256"] for n in neg if not n["wrong_key"]}),
                 wrong_key_requests=sum(n["wrong_key"] for n in neg),
                 python_negative_attempts=len(neg),go_negative_attempts=len(neg),
                 python_negative_passed=sum(n["python"]["status"]==n["expected"] and not n["python"]["recovered"] for n in neg),
                 go_negative_passed=sum(n["go"]["status"]==n["expected"] and not n["go"]["recovered"] for n in neg),
                 positive_receiver_attempts=sum(len(r.get("valid",{})) for r in rows),
                 positive_receiver_passed=sum(v.get("status")=="accepted" and v.get("exact") is True and v.get("inner_verified") is True and v.get("outer_verified") is True for r in rows for v in r.get("valid",{}).values()),
                 replay_negative_attempts=sum(sum(k in r.get("replay",{}) for k in ("malformed","immediate","restart")) for r in rows),
                 replay_negative_passed=sum(sum(r.get("replay",{}).get(k,False) for k in ("malformed_pass","immediate_pass","restart_pass")) for r in rows),
                 replay_valid_passed=sum(r.get("replay",{}).get("valid_pass",False) for r in rows),
                 by_modality={m:dict(images=sum(r["modality"]==m for r in rows),passed=sum(r["modality"]==m and r["pass"] for r in rows)) for m in sorted({r["modality"] for r in rows})},
                 replay_categories={k:dict(attempts=sum(k in r.get("replay",{}) for r in rows),passed=sum(r.get("replay",{}).get(k+"_pass",False) for r in rows)) for k in ("malformed","valid","immediate","restart")},
                 per_category={c:dict(attempts=sum(n["category"]==c for n in neg),paired_passed=sum(n["category"]==c and n["passed"] for n in neg)) for c in sorted({n["category"] for n in neg})})
    report.update(summary=summary,completed=True,wall_seconds=time.perf_counter()-start)
    report["pass"]=len(rows)==count and summary["passed_images"]==count and len(neg)==12*count and summary["replay_negative_passed"]==3*count
    save(); print(json.dumps({**summary,"pass":report["pass"]},indent=2),flush=True)
    return 0 if report["pass"] else 1

if __name__=="__main__":
    if len(sys.argv)>1 and sys.argv[1]=="--restart-probe": sys.exit(restart_probe(sys.argv[2:]))
    sys.exit(main())
