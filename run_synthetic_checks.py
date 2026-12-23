"""Local/CI checks for wholly synthetic fixtures. No medical data is read."""
import argparse, hashlib, importlib.util, json, os, platform, subprocess, sys, time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--out",type=Path,default=ROOT/"runs"/"synthetic")
    ap.add_argument("--allow-layout-shim",action="store_true",help="Restricted environment only; skips real parser and benchmark smoke checks")
    ap.add_argument("--full-security",action="store_true")
    a=ap.parse_args(); out=a.out.resolve()
    if out.exists(): ap.error("Choose a fresh output directory")
    parser=importlib.util.find_spec("pydicom") is not None
    if not parser and not a.allow_layout_shim: ap.error("Install requirements-synthetic.txt; real pydicom required")
    if parser and a.allow_layout_shim: ap.error("Do not enable shim when pydicom is installed")
    out.mkdir(parents=True); env=os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"]="1"
    env.pop("AMIE_SYNTHETIC_IMPORT_SHIM",None)
    if not parser: env["AMIE_SYNTHETIC_IMPORT_SHIM"]="1"
    fixture=ROOT/"receiver"/"synthetic-public-vector"
    env.update(AMIE_TEST_PACKAGE=str(fixture/"synthetic_128x128.amiedcm"),AMIE_TEST_VECTOR=str(fixture/"synthetic_128x128_test_vector.json"))
    records=[]
    def run(label,cmd,cwd):
        t=time.monotonic()
        q=subprocess.run(cmd,cwd=cwd,env=env,capture_output=True,text=True,encoding="utf-8",errors="replace")
        (out/(label+".log")).write_text(q.stdout+"\n"+q.stderr,encoding="utf-8")
        records.append(dict(test=label,returncode=q.returncode,seconds=time.monotonic()-t))
        print(label,"PASS" if q.returncode==0 else "FAIL",flush=True)
        return q.returncode==0
    py=sys.executable
    tasks=[
        ("archive_integrity",[py,"verify_release.py"],ROOT),
        ("go_regression",["go","test","-count=1","./..."],ROOT/"receiver"/"go-receiver"),
        ("q64_public_265",[py,"verify_q64_core.py"],ROOT/"receiver"),
        ("coefficient_regeneration",[py,"verify_coefficients.py"],ROOT/"specification"),
        ("independent_specification",[py,"verify_spec_vector.py","--report",str(out/"spec.json")],ROOT/"specification"),
        ("extended_vectors",[py,"run_extended_interop.py","--out",str(out/"extended"),"--report",str(out/"extended.json")],ROOT/"extended"),
        ("compare_frozen_reference",[py,"compare_platform_reports.py",str(out/"extended.json")],ROOT/"extended"),
        ("paired_protocol",[py,"run_paired_regression.py"],ROOT/"receiver"),
    ]
    if parser:
        tasks.extend([
            ("real_dicom_parser",[py,"-c","import pydicom; from pathlib import Path; d=pydicom.dcmread(Path('synthetic-public-vector/synthetic_128x128_original.dcm')); assert (d.Rows,d.Columns,d.BitsAllocated,d.BitsStored)==(128,128,16,12); assert len(d.PixelData)==32768"],ROOT/"receiver"),
            ("performance_smoke",[py,"run_q64_performance.py","--smoke","--workers","2","--repeats","1","--report",str(out/"performance.json")],ROOT/"performance"),
            ("baseline_smoke",[py,"run_baseline_comparison.py","--smoke","--workers","2","--repeats","1","--report",str(out/"baseline.json")],ROOT/"baselines"),
        ])
    if a.full_security:
        tasks.append(("mutation_and_replay",[py,"run_q64_security_inventory.py","--report",str(out/"security.json")],ROOT/"receiver"))
    for label,cmd,cwd in tasks:
        if not run(label,cmd,cwd): break
    ok=len(records)==len(tasks) and all(x["returncode"]==0 for x in records)
    report=dict(algorithm="AMIE-BakerChen-Q64-v3",scope="synthetic only",platform=platform.platform(),python=sys.version,
        go=subprocess.check_output(["go","version"],text=True).strip(),real_pydicom=parser,
        full_security_requested=a.full_security,checks=records,pass_=ok)
    (out/"R17_Report.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    print(f"{'PASS' if ok else 'FAIL'}: {sum(x['returncode']==0 for x in records)}/{len(tasks)} synthetic checks; report: {out/'R17_Report.json'}")
    return 0 if ok else 1
if __name__=="__main__": sys.exit(main())
