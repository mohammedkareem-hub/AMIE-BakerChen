"""Synthetic, fixed-design empirical distinguishers; not an IND-CPA proof."""
import argparse, hashlib, json, math, secrets, sys, platform, types
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import numpy as np
ROOT=Path(__file__).resolve().parent
GAMES=("constant", "spatial", "related")
ALPHA=.05

def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def integrity():
    expected=json.loads((ROOT/"frozen_source_sha256.json").read_text())
    assert len(expected)==36
    assert all(sha(ROOT/"source"/k)==v for k,v in expected.items())
    return expected
def load_cipher(allow=False):
    sys.path.insert(0,str(ROOT/"source"))
    try: import pydicom
    except ModuleNotFoundError:
        if not allow: raise
        # Only for synthetic-array smoke; any DICOM read must fail.
        p=types.ModuleType("pydicom"); ds=types.ModuleType("pydicom.dataset")
        ds.Dataset=type("UnavailableDataset",(),{})
        def fail(*a,**kw): raise RuntimeError("DICOM I/O unavailable")
        p.dcmread=fail; p.dataset=ds
        sys.modules["pydicom"]=p;sys.modules["pydicom.dataset"]=ds
    import v4_secure_pipeline as pipe
    return pipe
def pair(game):
    y,x=np.indices((64,64))
    if game=="constant": return np.zeros((64,64),np.uint8),np.full((64,64),255,np.uint8)
    if game=="spatial": return ((x%2)*255).astype(np.uint8),(((x+y)%2)*255).astype(np.uint8)
    a=((3*x+5*y)%256).astype(np.uint8); b=a.copy();b[32,32]^=1
    return a,b
def corr(a,b):
    a=a.astype(float).ravel();b=b.astype(float).ravel()
    a-=a.mean();b-=b.mean()
    d=np.linalg.norm(a)*np.linalg.norm(b)
    return float(a@b/d) if d else 0.
def features(pkg):
    c=pkg["encrypted_image"]; a=c.ravel(); h=np.bincount(a,minlength=256)/a.size
    entropy=-np.sum(h[h>0]*np.log2(h[h>0]))
    v=[a.mean()/255,a.std()/255,entropy/8,corr(c[:,:-1],c[:,1:]),
       corr(c[:-1,:],c[1:,:]),corr(c[:-1,:-1],c[1:,1:])]
    v+=list(h.reshape(8,32).sum(1))
    # Include all 8 bit-plane frequencies for ciphertext, nonce, context, tag.
    for data in (a.tobytes(),bytes.fromhex(pkg["metadata"]["session_nonce_hex"]),
                 bytes.fromhex(pkg["metadata"]["plaintext_context_hex"]),pkg["authentication_tag"]):
        v+=list(np.unpackbits(np.frombuffer(data,np.uint8)).reshape(-1,8).mean(0))
    return [float(k) for k in v]
def classify(x,y,test):
    x=np.asarray(x,float);y=np.asarray(y);test=np.asarray(test,float)
    m=x.mean(0);s=x.std(0);s[s==0]=1
    a=(x-m)/s;b=(test-m)/s
    c0=a[y==0].mean(0);c1=a[y==1].mean(0)
    return (np.sum((b-c1)**2,1)<np.sum((b-c0)**2,1)).astype(int)
def binom_p(k,n):
    return min(1.,2*sum(math.comb(n,i) for i in range(min(k,n-k)+1))/2**n)
def cdf(k,n,p):
    if k<0:return 0.
    if k>=n:return 1.
    return math.fsum(math.comb(n,i)*p**i*(1-p)**(n-i) for i in range(k+1))
def cp(k,n,alpha):
    # Equal-tailed exact interval; invert binomial CDF.
    def inv(k,target):
        lo,hi=0.,1.
        for _ in range(54):
            m=(lo+hi)/2
            if cdf(k,n,m)>target:lo=m
            else:hi=m
        return (lo+hi)/2
    return [0. if k==0 else inv(k-1,1-alpha/2),1. if k==n else inv(k,alpha/2)]
def power(n,alpha,p):
    valid=[k for k in range(n//2+1) if binom_p(k,n)<=alpha]
    if not valid:return 0.
    lo=max(valid);hi=n-lo
    return cdf(lo,n,p)+cdf(lo,n,1-p)
def summarize(rows):
    res=[]
    for g in GAMES:
        tr=[r for r in rows if r["game"]==g and r["split"]=="train"]
        te=[r for r in rows if r["game"]==g and r["split"]=="test"]
        pred=classify([r["features"] for r in tr],[r["label"] for r in tr],[r["features"] for r in te])
        k=int(np.sum(pred==[r["label"] for r in te]));n=len(te)
        res.append(dict(game=g,training=len(tr),trials=n,correct=k,accuracy=k/n,
            signed_advantage=k/n-.5,p_value=binom_p(k,n),ci95=cp(k,n,.05),
            simultaneous_ci95=cp(k,n,.05/len(GAMES)),predictions=pred.tolist()))
    running=0.
    for i,r in enumerate(sorted(res,key=lambda v:v["p_value"])):
        running=max(running,min(1.,(len(res)-i)*r["p_value"]))
        r["holm_p"]=running;r["reject_at_05"]=running<=.05
    return res
def worker(task):
    game,split,label,nonce,key,allow=task
    pipe=load_cipher(allow)
    im=pair(game)[label]
    pkg=pipe.encrypt_image_secure(im,key,session_nonce=nonce,max_workers=1)
    return dict(game=game,split=split,label=label,nonce=nonce.hex(),features=features(pkg))
def main():
    a=argparse.ArgumentParser();a.add_argument("--smoke",action="store_true")
    a.add_argument("--workers",type=int,default=8);a.add_argument("--allow-no-dicom",action="store_true")
    a.add_argument("--report",type=Path,required=True);args=a.parse_args()
    hashes=integrity()
    if args.allow_no_dicom and not args.smoke: raise ValueError("stub allowed in smoke only")
    pipe=load_cipher(args.allow_no_dicom)
    key=secrets.token_bytes(32); used=set()
    def nonce():
        n=secrets.token_bytes(16)
        while n in used:n=secrets.token_bytes(16)
        used.add(n);return n
    nt,nv=(4,8) if args.smoke else (80,600)
    tasks=[]
    for g in GAMES:
        for b in (0,1):
            for _ in range(nt):tasks.append((g,"train",b,nonce(),key,args.allow_no_dicom))
        for _ in range(nv):tasks.append((g,"test",secrets.randbelow(2),nonce(),key,args.allow_no_dicom))
    rows=[]
    if args.workers==1:
        for task in tasks:
            rows.append(worker(task))
    else:
        with ProcessPoolExecutor(max_workers=args.workers) as ex:
            for i,row in enumerate(ex.map(worker,tasks,chunksize=2),1):
                rows.append(row)
                if i%100==0:print(f"{i}/{len(tasks)}",flush=True)
    controls=[]
    for g in GAMES:
        im=pair(g)[0]
        pkg=pipe.encrypt_image_secure(im,key,session_nonce=nonce(),max_workers=1)
        dec=pipe.decrypt_image_secure(pkg["encrypted_image"],pkg["metadata"],pkg["authentication_tag"],key,max_workers=1)
        exact=bool(np.array_equal(im,dec["decrypted_image"]))
        bad=pkg["encrypted_image"].copy();bad[0,0]^=1
        rejected=False
        try:pipe.decrypt_image_secure(bad,pkg["metadata"],pkg["authentication_tag"],key,max_workers=1)
        except ValueError as exc:rejected="Authentication failed" in str(exc)
        controls.append(dict(game=g,exact=exact,tamper_rejected=rejected))
    res=summarize(rows)
    report=dict(algorithm=pipe.ALGORITHM_VERSION,scope="normalized synthetic inner packages only",
      smoke=args.smoke,platform=platform.platform(),python=sys.version,numpy=np.__version__,
      dicom_stub=bool(args.allow_no_dicom),source_sha256=hashes,harness_sha256=sha(Path(__file__)),
      train_per_class=nt,test_per_game=nv,features_count=46,unique_nonces=len(used),
      rows=rows,controls=controls,summary=res,
      power_bonferroni={str(p):power(nv,.05/3,p) for p in (.52,.55,.56,.57,.58,.60)},
      pass_=all(c["exact"] and c["tamper_rejected"] for c in controls))
    args.report.write_text(json.dumps(report,indent=2),encoding="utf-8")
    for r in res:print(r["game"],r["correct"],"/",r["trials"],"Holm p=",r["holm_p"])
    print(f'{"PASS" if report["pass_"] else "FAIL"}: {len(rows)} classifier samples; {len(controls)} recovery/tamper controls')
    if not report["pass_"]:raise SystemExit(1)
if __name__=="__main__":main()
