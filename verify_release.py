"""Verify packaged files; ignores newly generated outputs."""
import hashlib
from pathlib import Path
root=Path(__file__).resolve().parent
lines=(root/"SHA256SUMS.txt").read_text(encoding="utf-8").splitlines()
for line in lines:
    digest,name=line.split("  ",1)
    path=root/name
    if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest()!=digest:
        raise SystemExit("Integrity failure: "+name)
print(f"PASS: {len(lines)}/{len(lines)} frozen files")
