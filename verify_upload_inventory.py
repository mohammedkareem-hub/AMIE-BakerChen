"""Fail closed on unexpected/missing files or altered bytes before staging/pushing."""
import argparse
import hashlib
import subprocess
from pathlib import Path, PurePosixPath

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--staged',action='store_true',help='also compare exact staged file inventory and blobs')
    args=ap.parse_args()
    root=Path(__file__).resolve().parent
    def digest(b): return hashlib.sha256(b).hexdigest()
    expected={}
    for line in (root/'SHA256SUMS.txt').read_text(encoding='utf-8').splitlines():
        h,n=line.split('  ',1)
        q=PurePosixPath(n)
        if q.is_absolute() or '..' in q.parts or n in expected:
            raise SystemExit('Invalid manifest entry')
        expected[n]=h
    expected['SHA256SUMS.txt']=digest((root/'SHA256SUMS.txt').read_bytes())
    actual={q.relative_to(root).as_posix() for q in root.rglob('*')
            if (q.is_file() or q.is_symlink()) and '.git' not in q.relative_to(root).parts}
    if actual!=set(expected):
        raise SystemExit('Unexpected files: '+str(sorted(actual-set(expected)))+
                         '\nMissing files: '+str(sorted(set(expected)-actual)))
    for n,h in expected.items():
        q=root/n
        if q.is_symlink() or digest(q.read_bytes())!=h:
            raise SystemExit('File mismatch: '+n)
    if args.staged:
        def git(*a): return subprocess.check_output(['git',*a],cwd=root)
        tracked=set(git('ls-files','-z').decode('utf-8').strip('\0').split('\0'))
        if tracked!=set(expected): raise SystemExit('Staged inventory mismatch')
        for n,h in expected.items():
            if digest(git('show',':'+n))!=h: raise SystemExit('Staged byte mismatch: '+n)
    print(f'PASS: {len(expected)} exact files; staged={args.staged}')

if __name__=='__main__': main()
