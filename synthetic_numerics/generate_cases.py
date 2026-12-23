"""Generate entirely public, independent numeric test inputs and expected outputs."""
import hashlib,json
from pathlib import Path
from reference_candidate import load,run_case
ROOT=Path(__file__).resolve().parent
def main():
    cases=[dict(name=f"public-r17-{i:03d}",
        initial_material_hex=hashlib.sha256(b"R17-public-synthetic-initial|"+i.to_bytes(4,"big")).hexdigest(),
        salt_hex=hashlib.shake_256(b"R17-public-synthetic-salt|"+i.to_bytes(4,"big")).hexdigest(i%65))
        for i in range(265)]
    expected=[run_case(c,load()) for c in cases]
    for root in (ROOT.parent/"receiver",ROOT.parent/"extended"/"source"):
        out=root/"q64-test-vectors";out.mkdir(parents=True,exist_ok=True)
        for n,v in (("cases.json",cases),("expected_outputs.json",expected)):
            (out/n).write_text(json.dumps(v,indent=2)+"\n",encoding="utf-8",newline="\n")
    print("Generated 265 independent-reference, wholly synthetic numeric cases.")
if __name__=="__main__":main()
