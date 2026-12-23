"""R1-2.3 private regression; no clinical files or identifying manifest rows exported."""
import argparse, csv, hashlib, io, json, os, pathlib, platform, subprocess, sys, tempfile, time, zipfile, importlib.util, types
from concurrent.futures import ProcessPoolExecutor
ROOT=pathlib.Path(__file__).resolve().parent
P="Medical_Image_Encryption/"
def sha(b): return hashlib.sha256(b).hexdigest()
def readcsv(z,n): return list(csv.DictReader(io.StringIO(z.read(P+n).decode("utf-8-sig"))))
class DirectoryDataset:
    """Read the same logical archive paths from the existing project directory."""
    def __init__(self, root):
        self.root = pathlib.Path(root).resolve()
        if not self.root.is_dir():
            raise NotADirectoryError(self.root)
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def read(self, name):
        if not name.startswith(P):
            raise ValueError("Unexpected dataset path")
        path = (self.root / name[len(P):]).resolve()
        if not path.is_relative_to(self.root):
            raise ValueError("Dataset path outside root")
        return path.read_bytes()

def main():
    a=argparse.ArgumentParser()
    source=a.add_mutually_exclusive_group(required=True)
    source.add_argument("--dataset-zip",type=pathlib.Path)
    source.add_argument("--dataset-dir",type=pathlib.Path,help="Existing Medical_Image_Encryption project directory")
    a.add_argument("--report",type=pathlib.Path,default=ROOT/"Q64_Full_Regression_Report.json")
    a.add_argument("--targeted",action="store_true",help="Run the seven old failing cases and two controls")
    a.add_argument("--archived-layout",action="store_true",help="Diagnostic only: use archived technical metadata instead of pydicom")
    a.add_argument("--workers",type=int,default=2)
    a.add_argument("--only-case", choices=["ct_087.dcm"], help="One-case follow-up for interrupted local diagnostic")
    args=a.parse_args()
    if args.only_case and not args.targeted: a.error("--only-case requires --targeted")
    if args.report.exists(): a.error("Choose a new report filename; existing reports are preserved")
    if not args.archived_layout and importlib.util.find_spec("pydicom") is None:
        a.error("Install pydicom before full native reader regression; archived-layout is diagnostic only.")
    if args.archived_layout and importlib.util.find_spec("pydicom") is None:
        p=types.ModuleType("pydicom"); d=types.ModuleType("pydicom.dataset"); d.Dataset=type("Dataset",(),{})
        def unavailable(*a,**k): raise RuntimeError("DICOM parser not installed")
        p.dcmread=unavailable; p.dataset=d; sys.modules["pydicom"]=p; sys.modules["pydicom.dataset"]=d
    import numpy as np
    import native_dicom_authenticated_package_CFP9 as native
    from native_dicom_package_serialization_CFP9 import serialize_native_dicom_package, deserialize_native_dicom_package
    from dicom_native_adapter import NativePixelLayout
    from native_dicom_amie_roundtrip import VALIDATION_MASTER_KEY
    from v4_secure_pipeline import ALGORITHM_VERSION
    rows=[]; preflight=[]; jobs=[]
    report=dict(mode="archived technical layout diagnostic" if args.archived_layout else "native pydicom metadata reader",platform=platform.platform(),python=sys.version,numpy=np.__version__,algorithm=ALGORITHM_VERSION,source_hashes={p.name:sha(p.read_bytes()) for p in ROOT.glob("*.py")},preflight=preflight,results=rows)
    def save(): args.report.write_text(json.dumps(report,indent=2),encoding="utf-8")
    dataset = DirectoryDataset(args.dataset_dir) if args.dataset_dir else zipfile.ZipFile(args.dataset_zip)
    with dataset as z, tempfile.TemporaryDirectory() as td:
        tmp=pathlib.Path(td)
        for mod,folder,manifest in [('MR','data/selected','selected_images.csv'),('CT','data/ct_lidc_selected','selected_ct_images.csv')]:
            records=readcsv(z,folder+'/'+manifest)
            if len(records)!=100 or len({r['destination_name'] for r in records})!=100: raise ValueError("Expected 100 distinct manifest names")
            archived=({r['image_name']+'.dcm':r for r in readcsv(z,'output/dataset_characterization/selected_100_dicom_technical_metadata.csv')} if mod=='MR' else {r['destination_name']:r for r in records})
            for r in records:
                name=r['destination_name']; raw=z.read(P+folder+'/'+name)
                ok=sha(raw)==r['sha256'] and len(raw)==int(r['source_size_bytes'])
                preflight.append(dict(modality=mod,name=name,manifest_match=ok))
                if ok: jobs.append((mod,folder,name,archived[name]))
        save()
        if not all(r['manifest_match'] for r in preflight): raise ValueError("Manifest mismatches")
        receiver=tmp/("receiver.exe" if os.name=="nt" else "receiver")
        subprocess.run(["go","build","-o",str(receiver),"."],cwd=ROOT/"go-receiver",check=True)
        report["go"]=subprocess.check_output(["go","version"],text=True).strip()
        targets={"image_012.dcm","image_045.dcm","image_074.dcm","image_095.dcm","ct_002.dcm","ct_017.dcm","ct_087.dcm","image_021.dcm","ct_001.dcm"}
        chosen=[j for j in jobs if not args.targeted or j[2] in targets]
        if args.only_case: chosen=[j for j in chosen if j[2]==args.only_case]
        if len(chosen)!=(1 if args.only_case else 9 if args.targeted else 200): raise ValueError("Wrong test count")
        report["only_case"]=args.only_case
        report["targeted"]=args.targeted
        report["go_source_hashes"]={p.name:sha(p.read_bytes()) for p in (ROOT/"go-receiver").glob("*.go")}
        report["coefficient_sha256"]=sha((ROOT/"coefficients.json").read_bytes())
        report["go_coefficient_sha256"]=sha((ROOT/"go-receiver"/"coefficients.json").read_bytes())
        report["nonce_policy"]="deterministic research-only Q64-v3 nonces; no historical ciphertext equality expected"
        def layout_from_record(r):
            h,w,ba,bs,hb,pr,nf=map(lambda k:int(r[k]),['rows','columns','bits_allocated','bits_stored','high_bit','pixel_representation','number_of_frames'])
            b=ba//8
            return NativePixelLayout(rows=h,columns=w,samples_per_pixel=1,number_of_frames=nf,bits_allocated=ba,bits_stored=bs,high_bit=hb,pixel_representation=pr,photometric_interpretation=r['photometric_interpretation'],transfer_syntax_uid=r['transfer_syntax_uid'],bytes_per_sample=b,expected_pixel_data_bytes=h*w*b*nf,matrix_rows=h*nf,matrix_columns=w*b)
        with ProcessPoolExecutor(max_workers=args.workers) as ex:
            for mod,folder,name,meta in chosen:
                row=dict(modality=mod,name=name,bits_stored=int(meta['bits_stored']))
                start=time.perf_counter()
                try:
                    original=z.read(P+folder+'/'+name); path=tmp/'input.dcm'; path.write_bytes(original)
                    if args.archived_layout: native.read_native_pixel_layout=lambda path:layout_from_record(meta)
                    nonce=hashlib.sha256(b'R1-2.3-Q64-v3-validation-only|'+mod.encode()+b'|'+name.encode()).digest()[:16]
                    pkg,_=native.encrypt_native_dicom_package(path,VALIDATION_MASTER_KEY,session_nonce=nonce,executor=ex)
                    blob=serialize_native_dicom_package(pkg)
                    decoded=deserialize_native_dicom_package(blob)
                    rec,_=native.decrypt_native_dicom_package(decoded,VALIDATION_MASTER_KEY,executor=ex)
                    row.update(python_exact=rec==original,serialization_exact=serialize_native_dicom_package(decoded)==blob)
                    row.update(package_sha256=sha(blob),ciphertext_sha256=sha(pkg.encrypted_image.tobytes()),
                               inner_tag_hex=pkg.amie_authentication_tag.hex(),outer_tag_hex=pkg.dicom_authentication_tag.hex())
                    p=tmp/'input.amiedcm'; o=tmp/'output.dcm'; p.write_bytes(blob)
                    if o.exists(): o.unlink()
                    proc=subprocess.run([str(receiver),'-package',str(p),'-key-hex',VALIDATION_MASTER_KEY.hex(),'-out-dicom',str(o)],capture_output=True,timeout=60)
                    row["go_returncode"]=proc.returncode
                    row["go_stderr"]=proc.stderr.decode("utf-8",errors="replace").strip().replace(str(tmp),"<temporary-directory>")
                    try: response=json.loads(proc.stdout)
                    except (ValueError,TypeError): response={}
                    row["go_inner_hmac"]=response.get("inner_hmac_verified",False)
                    row["go_outer_hmac"]=response.get("outer_hmac_verified",False)
                    row['go_exact']=proc.returncode==0 and o.exists() and o.read_bytes()==original
                    row['pass']=all(row[k] for k in ['python_exact','serialization_exact','go_exact','go_inner_hmac','go_outer_hmac'])

                except Exception as e:
                    row.update(pass_=False,error=type(e).__name__+': '+str(e),**{'pass':False})
                row['wall_seconds']=time.perf_counter()-start
                rows.append(row); save()
                print(mod,name,row['pass'],round(row['wall_seconds'],3),flush=True)
        report['completed']=True; report['selected_for_run']=len(chosen); report['passed']=sum(r['pass'] for r in rows); save()
    return 0 if report['passed']==report['selected_for_run'] else 1
if __name__=='__main__': sys.exit(main())
