"""Recompute frozen-design report from numeric evidence; no secret key needed."""
import sys,json,math
from pathlib import Path
from run_security_games import GAMES,integrity,summarize,power,sha,ROOT
def main():
    p=Path(sys.argv[1]);r=json.loads(p.read_text()); rows=r["rows"]
    assert r["source_sha256"]==integrity()
    assert r["harness_sha256"]==sha(ROOT/"run_security_games.py")
    nt,nv=(4,8) if r["smoke"] else (80,600)
    assert r["train_per_class"]==nt and r["test_per_game"]==nv
    assert r["algorithm"]=="AMIE-BakerChen-Q64-v3"
    assert r["smoke"] or not r["dicom_stub"]
    assert len(rows)==3*(2*nt+nv)
    assert len({x["nonce"] for x in rows})==len(rows)
    assert r["unique_nonces"]==len(rows)+3
    assert all(len(bytes.fromhex(x["nonce"]))==16 and x["label"] in (0,1) and len(x["features"])==46 and all(math.isfinite(v) for v in x["features"]) for x in rows)
    for g in GAMES:
        for b in (0,1):
            assert sum(x["game"]==g and x["split"]=="train" and x["label"]==b for x in rows)==nt
        assert sum(x["game"]==g and x["split"]=="test" for x in rows)==nv
    new=summarize(rows)
    for a,b in zip(new,r["summary"]):
        assert a.keys()==b.keys()
        for k,v in a.items():
            if isinstance(v,float):assert math.isclose(v,b[k],rel_tol=1e-10,abs_tol=1e-12),k
            elif k in ("ci95","simultaneous_ci95"):assert all(math.isclose(x,y,abs_tol=1e-12) for x,y in zip(v,b[k]))
            else:assert v==b[k],k
    assert {c["game"] for c in r["controls"]}==set(GAMES)
    assert len(r["controls"])==3 and all(c["exact"] and c["tamper_rejected"] for c in r["controls"])
    assert r["pass_"]
    assert all(math.isclose(v,power(nv,.05/3,float(k)),abs_tol=1e-12) for k,v in r["power_bonferroni"].items())
    print(f"PASS: {len(rows)} records; all three summaries, Holm adjustment, intervals and controls verified.")
if __name__=="__main__":main()
