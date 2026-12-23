"""Paired regression on public fixture; no real patient data."""
import sys, importlib.util, types, pathlib, tempfile, subprocess, json, hashlib, hmac, copy, os
ROOT=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
# Only for byte-recovery tests: no DICOM reading via pydicom is required.
# A missing dependency is NOT emulated for DICOM parsing.
stub=importlib.util.find_spec("pydicom") is None
if stub:
    p=types.ModuleType("pydicom"); d=types.ModuleType("pydicom.dataset")
    d.Dataset=type("Dataset",(),{})
    def unavailable(*a,**k): raise RuntimeError("pydicom absent: DICOM file reading not tested")
    p.dcmread=unavailable; p.dataset=d
    sys.modules["pydicom"]=p;sys.modules["pydicom.dataset"]=d

from native_dicom_package_serialization_CFP9 import deserialize_native_dicom_package, serialize_native_dicom_package, PACKAGE_MAGIC, FIELD_ORDER, _frame, canonical_json_bytes
from native_dicom_authenticated_package_CFP9 import decrypt_native_dicom_package
from key_schedule_v4 import derive_bytes
from concurrent.futures import ProcessPoolExecutor
from protocol_validation import MAX_PACKAGE_BYTES
V=ROOT/"synthetic-public-vector"
vector=json.loads((V/"synthetic_128x128_test_vector.json").read_text())
key=bytes.fromhex(vector["validation_master_key_hex"])
raw=(V/"synthetic_128x128.amiedcm").read_bytes()
original=(V/"synthetic_128x128_original.dcm").read_bytes()
pos=len(PACKAGE_MAGIC)+2; fields={}
for lab in FIELD_ORDER:
    ll=int.from_bytes(raw[pos:pos+2],"big"); pos+=2
    label=raw[pos:pos+ll]; pos+=ll
    size=int.from_bytes(raw[pos:pos+8],"big");pos+=8
    fields[label]=raw[pos:pos+size];pos+=size
def build(f): return PACKAGE_MAGIC+b"\x00\x07"+b"".join(_frame(l,f[l]) for l in FIELD_ORDER)
def remac(f,inner=True):
    n=bytes.fromhex(json.loads(f[b"amie-metadata"])["session_nonce_hex"])
    if inner:
        k=derive_bytes(key,n,"ciphertext-authentication-key",32)
        f[b"amie-inner-tag"]=hmac.digest(k,b"Ciphertext-v1|"+f[b"amie-metadata"]+b"|"+f[b"amie-ciphertext"],"sha256")
    k=derive_bytes(key,n,"native-dicom-envelope-authentication-key",32)
    f[b"dicom-outer-tag"]=hmac.digest(k,b"AMIE-Native-DICOM-Envelope-v1|"+b"".join(_frame(l,f[l]) for l in FIELD_ORDER[:6]),"sha256")
def mutate(name,field,k,value,remove=False):
    f=fields.copy(); obj=json.loads(f[field])
    if remove: del obj[k]
    else: obj[k]=value
    f[field]=canonical_json_bytes(obj);remac(f)
    return name,build(f),False
m=b"amie-metadata";c=b"dicom-context"
cases=[("frozen_valid",raw,True),
       ("truncated",raw[:-1],False),("trailing",raw+b"x",False),("oversize_package",b"\x00"*(MAX_PACKAGE_BYTES+1),False),
       mutate("unknown_metadata",m,"unknown",1),
       mutate("missing_metadata",m,"dtype",None,True),
       mutate("unknown_context",c,"unknown",1),
       mutate("missing_context",c,"high_bit",None,True),
       mutate("float_dimension",m,"original_shape",[128.0,256]),
       mutate("boolean_dimension",m,"original_shape",[True,256]),
       mutate("overflow_dimension",m,"padded_shape",[2**62,4]),
       mutate("oversize_original",m,"original_shape",[2**28,256]),
       mutate("padding_mismatch",m,"original_shape",[64,256]),
       mutate("block_zero",m,"block_size",0),
       mutate("invalid_partition",m,"baker_partition",[64,64]),
       mutate("unsupported_transfer",c,"transfer_syntax_uid","1.2.840.10008.1.2"),
       mutate("invalid_layout",c,"rows",2**62),
       mutate("wrong_offset",c,"pixel_data_value_offset",1),
       mutate("wrong_container_policy",c,"container_confidentiality","encrypted"),
       mutate("invalid_context_hex",m,"plaintext_context_hex","00"),
       mutate("valid_hex_wrong_plaintext_context",m,"plaintext_context_hex","00"*32),
       mutate("uppercase_nonce",m,"session_nonce_hex",json.loads(fields[m])["session_nonce_hex"].upper())]
f=fields.copy();f[m]=f[m].replace(b'"dtype":"uint8"',b'"dtype":"uint8","dtype":"uint8"');remac(f);cases.append(("duplicate_metadata",build(f),False))
f=fields.copy();f[b"amie-inner-tag"]=b"\x00"*32;remac(f,False);cases.append(("bad_inner_valid_outer",build(f),False))
f=fields.copy();f[b"amie-ciphertext"]=bytes([f[b"amie-ciphertext"][0]^1])+f[b"amie-ciphertext"][1:];cases.append(("unauthorized_cipher_mutation",build(f),False))
remac(f);cases.append(("authorized_cipher_mutation_context_check",build(f),False))
f=fields.copy();f[m]=f[m]+b" "*65536;cases.append(("oversize_json",build(f),False))
if __name__ == "__main__":
    # Compile local Go receiver, no external modules required.
    with tempfile.TemporaryDirectory() as tmp:
        tmp=pathlib.Path(tmp)
        binary=tmp/("receiver.exe" if os.name=="nt" else "receiver")
        subprocess.run(["go","build","-o",str(binary),"."],cwd=ROOT/"go-receiver",check=True)
        rows=[]
        with ProcessPoolExecutor(max_workers=2) as ex:
            for name,blob,expect in cases:
                pyerr=""; pyok=False
                try:
                    pkg=deserialize_native_dicom_package(blob)
                    rec,_=decrypt_native_dicom_package(pkg,key,executor=ex)
                    if expect: assert rec==original and serialize_native_dicom_package(pkg)==blob
                    pyok=True
                except Exception as e: pyerr=f"{type(e).__name__}: {e}"
                path=tmp/"input.amiedcm";out=tmp/"recovered.dcm"
                path.write_bytes(blob)
                if out.exists():out.unlink()
                r=subprocess.run([str(binary),"-package",str(path),"-key-hex",key.hex(),"-out-dicom",str(out)],capture_output=True,text=True,timeout=20)
                gook=r.returncode==0
                exact=out.exists() and out.read_bytes()==original
                # A rejected case must not produce any recovered file.
                ok=pyok==gook==expect and (exact if expect else not out.exists())
                rows.append(dict(case=name,expected_accept=expect,python_accept=pyok,go_accept=gook,python_error=pyerr,go_error=r.stderr.strip(),pass_=ok))
        report=dict(pydicom_missing_test_only_import_stub=stub,python=sys.version,go=subprocess.check_output(["go","version"],text=True).strip(),original_sha256=hashlib.sha256(original).hexdigest(),package_sha256=hashlib.sha256(raw).hexdigest(),cases=rows,passed=sum(x["pass_"] for x in rows),total=len(rows))
        (ROOT/"paired_regression.json").write_text(json.dumps(report,indent=2))
        print(json.dumps({"passed":report["passed"],"total":report["total"],"failures":[x for x in rows if not x["pass_"]]},indent=2))
        sys.exit(0 if report["passed"]==report["total"] else 1)
