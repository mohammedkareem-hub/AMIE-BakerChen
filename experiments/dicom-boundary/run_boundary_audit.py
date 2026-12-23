#!/usr/bin/env python3
"""R2-4: read-only, aggregate-only DICOM confidentiality boundary audit."""
import argparse, csv, hashlib, hmac, io, json, sys, zipfile
from collections import Counter
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/"source"))
from dicom_native_io import split_native_dicom_bytes
from key_schedule_v4 import derive_bytes

def sha(b): return hashlib.sha256(b).hexdigest()
def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def read_json(path): return json.loads(path.read_text(encoding="utf-8"))
def frame(label,b):
    return len(label).to_bytes(2,"big")+label+len(b).to_bytes(8,"big")+b
LABELS=[b"dicom-prefix",b"dicom-suffix",b"dicom-context",b"amie-metadata",b"amie-ciphertext",b"amie-inner-tag",b"dicom-outer-tag"]
MAGIC=b"AMIE-NATIVE-DICOM-PACKAGE\x00\x02"
def parse_public_frames(raw):
    # Independent reader for the trusted synthetic fixture only; no key needed.
    require(raw.startswith(MAGIC+b"\x00\x07"),"unexpected package framing")
    pos=len(MAGIC)+2; fields={}
    def take(n):
        nonlocal pos
        require(0<=n<=len(raw)-pos,"truncated synthetic frame")
        b=raw[pos:pos+n];pos+=n;return b
    for label in LABELS:
        got=take(int.from_bytes(take(2),"big"))
        require(got==label,"unexpected label")
        fields[label]=take(int.from_bytes(take(8),"big"))
    require(pos==len(raw),"trailing bytes")
    return fields
def integrity():
    expected=read_json(ROOT/"frozen_source_sha256.json")
    require(all(sha((ROOT/"source"/k).read_bytes())==v for k,v in expected.items()),"frozen source mismatch")
    return len(expected)
def synthetic():
    d=ROOT/"synthetic"
    raw=(d/"synthetic_128x128_original.dcm").read_bytes()
    binary=(d/"synthetic_128x128.amiedcm").read_bytes()
    vector=read_json(d/"synthetic_128x128_test_vector.json")
    require(vector["synthetic_only"] is True,"not a synthetic fixture")
    v=vector["expected_hashes"]
    require(sha(raw)==v["original_dicom_sha256"] and sha(binary)==v["serialized_package_sha256"],"fixture hash mismatch")
    f=parse_public_frames(binary)
    parts=split_native_dicom_bytes(raw)
    require(f[LABELS[0]]==parts.prefix and f[LABELS[1]]==parts.suffix,"clear bytes changed")
    markers={"synthetic_patient_name_clear":b"SYNTHETIC^NO_PATIENT" in f[LABELS[0]],
             "synthetic_patient_id_clear":b"SYNTHETIC_ONLY" in f[LABELS[0]],
             "synthetic_suffix_marker_clear":b"SYNTHETIC_AFTER_PIXEL" in f[LABELS[1]]}
    require(all(markers.values()),"synthetic marker missing")
    ctx=json.loads(f[LABELS[2]]);meta=json.loads(f[LABELS[3]])
    require(ctx["container_confidentiality"]=="not-provided-by-this-profile","wrong policy")
    require(f[LABELS[4]]!=parts.pixel_data,"ciphertext identical")
    # Authentication is checked separately using the PUBLIC fixture key.
    key=bytes.fromhex(vector["validation_master_key_hex"])
    nonce=bytes.fromhex(meta["session_nonce_hex"])
    k=derive_bytes(key,nonce,"native-dicom-envelope-authentication-key",32)
    def valid(fields):
        msg=b"AMIE-Native-DICOM-Envelope-v1|"+b"".join(frame(l,fields[l]) for l in LABELS[:-1])
        return hmac.compare_digest(hmac.new(k,msg,hashlib.sha256).digest(),fields[LABELS[-1]])
    require(valid(f),"outer HMAC mismatch")
    controls={}
    for l in LABELS[:2]:
        changed=dict(f);b=changed[l];changed[l]=bytes([b[0]^1])+b[1:]
        controls[l.decode()+"_tamper_rejected"]=not valid(changed)
    require(all(controls.values()),"modified clear field accepted")
    return {"synthetic_only":True,"clear_prefix_bytes":len(parts.prefix),
            "clear_suffix_bytes":len(parts.suffix),"pixel_value_bytes":len(parts.pixel_data),
            "ciphertext_bytes":len(f[LABELS[4]]),"keyless_marker_checks":markers,
            "outer_hmac_reproduced":True,"independent_hmac_controls":controls,
            "raw_package_sha256":sha(binary)}
# Selected groups are indicators only; no values or per-file results emitted.
TAG_GROUPS={
 "patient_name":{0x00100010},"patient_id":{0x00100020},
 "patient_birth_date":{0x00100030},"patient_sex":{0x00100040},
 "patient_age":{0x00101010},"accession_number":{0x00080050},
 "study_series_instance_uids":{0x0020000d,0x0020000e,0x00080018},
 "institution_identifiers":{0x00080080,0x00080081,0x00081040},
 "physician_or_operator":{0x00080090,0x00081050,0x00081060,0x00081070},
 "study_series_acquisition_dates_times":{0x00080020,0x00080021,0x00080022,0x00080023,0x0008002a,0x00080030,0x00080031,0x00080032,0x00080033},
 "descriptive_text":{0x00081030,0x0008103e,0x00181030,0x00204000},
 "device_identifiers":{0x00081010,0x00181000,0x00181002},
 "deidentification_markers":{0x00120062,0x00120063,0x00120064},
 "burned_in_annotation_indicator":{0x00280301},
 "recognizable_visual_features_indicator":{0x00280302},
 "icon_image_sequence":{0x00880200},
}
CATS=list(TAG_GROUPS)+["private_attributes_excluding_creators","private_creators","overlay_data","graphic_annotation_sequence","nested_pixel_data"]
def audit_metadata(raw,parts):
    import pydicom
    ds=pydicom.dcmread(io.BytesIO(raw),force=False)
    require(str(ds.file_meta.TransferSyntaxUID)=="1.2.840.10008.1.2.1","unexpected transfer syntax")
    require("PixelData" in ds and bytes(ds.PixelData)==parts.pixel_data,"pixel split/parser mismatch")
    present=set(); nonempty=set()
    def visit(dataset,depth):
        for e in dataset:
            t=int(e.tag);g=e.tag.group;el=e.tag.element
            if t==0x7fe00010 and depth==0: continue
            cats=[c for c,ts in TAG_GROUPS.items() if t in ts]
            if e.tag.is_private:
                cats.append("private_creators" if 0x0010<=el<=0x00ff else "private_attributes_excluding_creators")
            if 0x6000<=g<=0x601e and g%2==0 and el==0x3000:cats.append("overlay_data")
            if t==0x00700001:cats.append("graphic_annotation_sequence")
            if t==0x7fe00010 and depth:cats.append("nested_pixel_data")
            if e.VR=="SQ":
                populated=bool(len(e.value))
            elif isinstance(e.value,(str,bytes,bytearray)):
                populated=bool(e.value.strip(b"\x00 " if not isinstance(e.value,str) else "\x00 "))
            else:
                populated=not e.is_empty
            present.update(cats)
            if populated:nonempty.update(cats)
            if e.VR=="SQ":
                for child in e.value:visit(child,depth+1)
    visit(ds,0)
    return present,nonempty
GROUPS=[("MR","selected","selected_images.csv"),("CT","ct_lidc_selected","selected_ct_images.csv")]
def dataset(read,byte_only):
    results={}
    for modality,folder,manifest in GROUPS:
        base=f"data/{folder}/"
        rows=list(csv.DictReader(io.StringIO(read(base+manifest).decode("utf-8-sig"))))
        names=[r["destination_name"] for r in rows]
        require(len(rows)==len(set(names))==100,"unexpected manifest count")
        records=[];total=Counter();present=Counter();nonempty=Counter()
        for r in rows:
            name=r["destination_name"]
            require(Path(name).name==name and name.lower().endswith(".dcm"),"invalid manifest entry")
            raw=read(base+name);digest=sha(raw)
            require(len(raw)==int(r["source_size_bytes"]) and digest==r["sha256"].lower(),"manifest verification failed")
            records.append([name,len(raw),digest])
            parts=split_native_dicom_bytes(raw)
            require(parts.prefix+parts.pixel_data+parts.suffix==raw,"split reconstruction mismatch")
            total.update(dict(files=1,original_bytes=len(raw),prefix_bytes=len(parts.prefix),suffix_bytes=len(parts.suffix),pixel_bytes=len(parts.pixel_data),nonempty_suffix_files=int(bool(parts.suffix))))
            if not byte_only:
                a,b=audit_metadata(raw,parts);present.update(a);nonempty.update(b)
        result=dict(total)
        result["clear_fraction_percent"]=100*(total["prefix_bytes"]+total["suffix_bytes"])/total["original_bytes"]
        result["manifest_selection_digest"]=sha(json.dumps(sorted(records),separators=(",",":")).encode())
        if not byte_only:
            result["selected_attribute_presence_counts"]={c:present[c] for c in CATS}
            result["selected_attribute_nonempty_counts"]={c:nonempty[c] for c in CATS}
        results[modality]=result
        print(modality,"PASS",total["files"],"files")
    return results
def main():
    a=argparse.ArgumentParser()
    g=a.add_mutually_exclusive_group(required=True)
    g.add_argument("--smoke",action="store_true");g.add_argument("--dataset-dir",type=Path);g.add_argument("--archive",type=Path)
    a.add_argument("--byte-only",action="store_true",help="Skip semantic attribute scan (not full audit)")
    a.add_argument("--report",type=Path,required=True)
    args=a.parse_args()
    if not args.byte_only:
        import pydicom
        require(hasattr(pydicom,"dcmread"),"real pydicom required")
    result={"algorithm":"AMIE-BakerChen-Q64-v3","source_files_verified":integrity(),"synthetic":synthetic(),"byte_only":args.byte_only,"smoke":args.smoke}
    if not args.byte_only:
        f=ROOT/"synthetic"/"synthetic_128x128_original.dcm"
        raw=f.read_bytes();a1,b1=audit_metadata(raw,split_native_dicom_bytes(raw))
        require({"patient_name","patient_id"}<=b1,"synthetic patient tag parser control failed")
        result["synthetic"]["semantic_parser_control"]=True
        result["pydicom"]=pydicom.__version__
    if not args.smoke:
        if args.archive:
            with zipfile.ZipFile(args.archive) as z:
                result["dataset"]=dataset(lambda n:z.read("Medical_Image_Encryption/"+n),args.byte_only)
        else:
            result["dataset"]=dataset(lambda n:(args.dataset_dir/n).read_bytes(),args.byte_only)
        reference=ROOT/"Local_R24_Byte_Audit.json"
        if reference.exists():
            old=read_json(reference)["dataset"]
            for mod,d in old.items():
                require(all(result["dataset"][mod].get(k)==v for k,v in d.items()),"local archived byte report mismatch")
            result["matches_archived_byte_audit"]=True
    result["pass"]=True
    result["scope"]="aggregate selected-attribute indicators, not de-identification certification; no raw attribute values, source paths or per-file metadata"
    args.report.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
    print("PASS:", "synthetic boundary checks" if args.smoke else "200 file byte-boundary checks"+(" (byte only)" if args.byte_only else "; selected attribute inventory"))
if __name__=="__main__":main()
