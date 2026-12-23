"""Frozen Q64 numerical core, research integration candidate."""
import json, hashlib, pathlib
from functools import lru_cache
ROOT=pathlib.Path(__file__).resolve().parent
S=1<<64
PROFILE="Q64-ABM102-candidate-v1"
def H(b): return hashlib.sha256(b).digest()
def rd(n,d):
    a,r=divmod(abs(n),d)
    if 2*r>d or (2*r==d and a&1): a+=1
    return -a if n<0 else a
def mul(x,y): return rd(x*y,S)
def initial(raw,salt):
    if len(raw)!=32: raise ValueError("initial material must be 32 bytes")
    sh=H(b"FractionalChen4D-Salt-v1|"+salt)
    # Round the exact rational sum once. Base=3/10, key amplitude=1e-6, salt amplitude=1e-8.
    # Q64 times the key term = (u-S/2)/10^6.
    # Q64 times the salt term = S*(2*v-(S-1))/(2*(S-1)*10^8).
    denom=2*(S-1)*10**8
    return tuple(rd((3*S)*(denom//10)+(int.from_bytes(raw[i:i+8],"big")-S//2)*(denom//10**6)+S*(2*int.from_bytes(sh[i:i+8],"big")-(S-1)),denom) for i in range(0,32,8))
def f(s):
    x,y,z,u=s
    return (35*(y-x)+u,28*x-mul(x,z)+12*y,mul(x,y)-3*z,mul(y,z)+rd(u,2))
@lru_cache(maxsize=1)
def load():
    b=(ROOT/"coefficients.json").read_bytes()
    if H(b).hex() != "8c77ccefdb33945539c8cbb08a86e8a23bb6c1a5a7f1db86e121de559fce00d6":
        raise ValueError("Q64 coefficient table hash mismatch")
    t=json.loads(b)
    if t["profile"]!=PROFILE or t["steps"]!=101 or t["fraction_bits"]!=64:
        raise ValueError("Q64 coefficient table profile mismatch")
    return int(t["predictor_scale"]),int(t["corrector_scale"]),*[list(map(int,t[k])) for k in ("predictor","corrector_first","corrector_lag")]
def states(raw,salt,table):
    ps,cs,p,w,c=table
    ini=initial(raw,salt); hist=[f(ini)]; result=[ini]
    for n in range(101):
        sump=[rd(sum(p[n-j]*hist[j][k] for j in range(n+1)),S) for k in range(4)]
        predicted=tuple(ini[k]+mul(ps,sump[k]) for k in range(4))
        fd=f(predicted)
        sumc=[rd(w[n]*hist[0][k]+sum(c[n-j]*hist[j][k] for j in range(1,n+1)),S) for k in range(4)]
        corrected=tuple(ini[k]+mul(cs,fd[k]+sumc[k]) for k in range(4))
        if any(abs(x)>10**12*S for x in corrected): raise ValueError("divergence limit")
        result.append(corrected); hist.append(f(corrected))
    return result[-2:]
def canon(s):
    def fmt(x):
        q=rd(x*10**9,S)
        return ("-" if q<0 else "")+str(abs(q)//10**9)+"."+str(abs(q)%10**9).zfill(9)
    return ("ChenState-"+PROFILE+"|"+"|".join(map(fmt,s))).encode("ascii")
def stream(raw,salt,table):
    s=states(raw,salt,table)
    context=H(b"ChenKey-Q64-ABM102-candidate-v1|"+raw+len(salt).to_bytes(8,"big")+salt)
    return b"".join(H(context+i.to_bytes(8,"big")+canon(v)) for i,v in enumerate(s))

def run_case(c,table):
    raw,salt=map(bytes.fromhex,(c["initial_material_hex"],c["salt_hex"]))
    s=states(raw,salt,table)
    context=H(b"ChenKey-Q64-ABM102-candidate-v1|"+raw+len(salt).to_bytes(8,"big")+salt)
    canonical=[canon(x) for x in s]
    stream=b"".join(H(context+i.to_bytes(8,"big")+v) for i,v in enumerate(canonical))
    return dict(name=c["name"],states=[[str(x) for x in row] for row in s],canonical=[v.decode() for v in canonical],stream_sha256=H(stream).hex())
