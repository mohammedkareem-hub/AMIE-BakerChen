"""Research-only controls; never use as production encryption. Process-local patching."""
from contextlib import contextmanager
import hashlib,hmac
from pathlib import Path
import sys
import numpy as np
sys.path.insert(0,str(Path(__file__).resolve().parent/'source'))
import v4_secure_pipeline as p
import baker_map as b
import permutation_utils as u
import chaotic_generator as cg

FACTORS=('C','B','F','G','X')
CELLS=tuple(f'{i:05b}' for i in range(32))
FULL='11111'
KEY=hashlib.sha256(b'AMIE R2-2 public experiment only v1').digest()

def replacement_seed(length,chaos_params=None,salt=0,discard=100):
    if type(length) is not int or length!=64 or discard!=100: raise ValueError('seed profile')
    raw=chaos_params['initial_material']
    s=salt if isinstance(salt,bytes) else str(salt).encode('utf8')
    return np.frombuffer(hmac.digest(raw,b'R2-2|NoChen|v1|'+len(s).to_bytes(8,'big')+s,'sha512'),dtype=np.uint8).copy()

def constant_context(digest,key):
    return hmac.digest(key,b'R2-2|NoPlaintextDependence|v1','sha256')

def additive(a,k,sign=1):
    return ((a.astype(np.int16)+sign*k.reshape(a.shape).astype(np.int16))%256).astype(np.uint8)

def global_mask(a,f,r): return additive(additive(a,f),r)
def inverse_global_mask(a,f,r): return additive(additive(a,r,-1),f,-1)

@contextmanager
def variant(cell):
    if cell not in CELLS: raise ValueError('unknown cell')
    if cell==FULL:
        yield
        return
    C,B,F,G,X=map(int,cell)
    restore=[]
    def set_(m,n,v):
        restore.append((m,n,getattr(m,n)));setattr(m,n,v)
    def enc(args):
        block,params,salt,part=args
        a=b.discrete_baker_permutation(block,part) if B else block
        k=b.generate_baker_diffusion_key(a.size,params,salt)
        return b.cumulative_feedback_diffusion(a,k) if F else additive(a,k)
    def dec(args):
        a,params,salt,part=args
        k=b.generate_baker_diffusion_key(a.size,params,salt)
        a=b.inverse_cumulative_feedback_diffusion(a,k) if F else additive(a,k,-1)
        return b.inverse_discrete_baker_permutation(a,part) if B else a
    try:
        # Experimental metadata identifies the cell and is authenticated.
        set_(p,'ALGORITHM_VERSION','RESEARCH-ONLY-R2-2-'+cell)
        if not C:
            for m in (p,b,u,cg): set_(m,'generate_chaotic_byte_sequence',replacement_seed)
        if not B or not F:
            set_(p,'_encrypt_block_worker',enc);set_(p,'_decrypt_block_worker',dec)
        if not G:
            set_(p,'global_bidirectional_diffusion',global_mask)
            set_(p,'inverse_global_bidirectional_diffusion',inverse_global_mask)
        if not X: set_(p,'derive_protected_plaintext_context',constant_context)
        yield
    finally:
        for m,n,v in reversed(restore): setattr(m,n,v)

def encrypt(x,nonce): return p.encrypt_image_secure(x,KEY,session_nonce=nonce,max_workers=1)
def decrypt(q): return p.decrypt_image_secure(q['encrypted_image'],q['metadata'],q['authentication_tag'],KEY,max_workers=1)['decrypted_image']
