"""Check the integrated Python core and actual 64-byte interface against frozen vectors."""
import hashlib,json
from pathlib import Path
from q64_core import run_case,load
from chaotic_generator import generate_chaotic_byte_sequence
root=Path(__file__).resolve().parent/"q64-test-vectors"
cases=json.loads((root/"cases.json").read_text())
ref=json.loads((root/"expected_outputs.json").read_text())
if len(cases)!=265 or len(ref)!=265: raise RuntimeError("Unexpected test count")
for case, expected in zip(cases,ref):
    if run_case(case,load())!=expected: raise RuntimeError("Core mismatch: "+case["name"])
    seed=generate_chaotic_byte_sequence(64,{"initial_material":bytes.fromhex(case["initial_material_hex"])},bytes.fromhex(case["salt_hex"]))
    if hashlib.sha256(seed.tobytes()).hexdigest()!=expected["stream_sha256"]: raise RuntimeError("API mismatch: "+case["name"])
print("Q64 Python integrated core and seed API: 265/265 exact")
