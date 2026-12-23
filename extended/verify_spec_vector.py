"""Independent valid-public-fixture verifier, Python standard library only.
Not a general parser or production crypto implementation. No original AMIE imports."""
import hashlib as h, hmac, json, pathlib, argparse
from fractions import Fraction
ROOT=pathlib.Path(__file__).resolve().parent
S=2**64
H=lambda b:h.sha256(b).digest()
M=lambda k,b:hmac.digest(k,b,'sha256')
U=lambda n:n.to_bytes(8,'big')
D=lambda n:str(n).encode('ascii')
J=lambda x:json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
X=lambda b,n:h.shake_256(b).digest(n)
def check(condition, label):
    if not condition: raise ValueError(label)
def q(a,b=1): return round(Fraction(a,b))
def mul(a,b):return q(a*b,S)
def field(v):
    x,y,z,u=v
    return 35*(y-x)+u,28*x-mul(x,z)+12*y,mul(x,y)-3*z,mul(y,z)+q(u,2)
def fmt(v):
    t=q(v*10**9,S)
    return ('-' if t<0 else '')+str(abs(t)//10**9)+'.'+f'{abs(t)%10**9:09d}'
def seed(raw,salt,table,trace):
    v=H(b'FractionalChen4D-Salt-v1|'+salt)
    ini=[]
    for i in range(0,32,8):
        a,b=int.from_bytes(raw[i:i+8],'big'),int.from_bytes(v[i:i+8],'big')
        ini.append(round(S*(Fraction(3,10)+(Fraction(a,S)-Fraction(1,2))/10**6+
                              (Fraction(b,S-1)-Fraction(1,2))/10**8)))
    states=[tuple(ini)]; hist=[field(ini)]; predictors=[]
    ps,cs=map(int,(table['predictor_scale'],table['corrector_scale']))
    p,w,c=([int(i) for i in table[k]] for k in ['predictor','corrector_first','corrector_lag'])
    for n in range(101):
        y=tuple(ini[k]+mul(ps,q(sum(p[n-j]*hist[j][k] for j in range(n+1)),S)) for k in range(4))
        predictors.append(y); fy=field(y)
        s=tuple(ini[k]+mul(cs,fy[k]+q(w[n]*hist[0][k]+sum(c[n-j]*hist[j][k] for j in range(1,n+1)),S)) for k in range(4))
        check(all(abs(x)<=10**12*S for x in s),'divergence guard')
        states.append(s);hist.append(field(s))
    canon=[('ChenState-Q64-ABM102-candidate-v1|'+'|'.join(map(fmt,s))).encode() for s in states[100:102]]
    ctx=H(b'ChenKey-Q64-ABM102-candidate-v1|'+raw+U(len(salt))+salt)
    result=b''.join(H(ctx+U(i)+c) for i,c in enumerate(canon))
    trace.append({'salt_hex':salt.hex(),'initial_q64':list(map(str,ini)),
                  'all_corrected_q64':[list(map(str,x)) for x in states], 'all_predictor_q64':[list(map(str,x)) for x in predictors], 'state_indices':[100,101],'states_q64':[list(map(str,s)) for s in states[100:102]],
                  'canonical_ascii':[c.decode() for c in canon],'context_hex':ctx.hex(),'seed_hex':result.hex()})
    return result
def randstream(t):
    i=0
    while True:
        yield from X(b'PermutationSHAKE256-v1|'+U(i)+t,64);i+=1
def permutation(l,t):
    rng=randstream(t); p=list(range(l))
    for i in range(l-1,0,-1):
        m=i+1; n=(m.bit_length()+7)//8; space=256**n; lim=space-space%m
        while True:
            v=int.from_bytes(bytes(next(rng) for _ in range(n)),'big')
            if v<lim: break
        j=v%m;p[i],p[j]=p[j],p[i]
    return p
def frame(label,b):
    label=label.encode();return len(label).to_bytes(2,'big')+label+U(len(b))+b
LABELS=['dicom-prefix','dicom-suffix','dicom-context','amie-metadata','amie-ciphertext','amie-inner-tag','dicom-outer-tag']
MAGIC=b'AMIE-NATIVE-DICOM-PACKAGE\x00\x02\x00\x07'
def parse_known(raw):
    check(raw.startswith(MAGIC),'magic');i=len(MAGIC);fields={}
    for name in LABELS:
        n=int.from_bytes(raw[i:i+2],'big');i+=2
        check(raw[i:i+n]==name.encode(),'label');i+=n
        l=int.from_bytes(raw[i:i+8],'big');i+=8
        check(l<=len(raw)-i,'length');fields[name]=raw[i:i+l];i+=l
    check(i==len(raw),'trailing bytes')
    return fields
def cumulative(data,key):
    o=bytearray();v=0
    for a,b in zip(data,key):
        v=(a+b+v)%256;o.append(v)
    return bytes(o)
def uncumulative(data,key):
    return bytes((v-key[i]-(data[i-1] if i else 0))%256 for i,v in enumerate(data))
def expand(domain,t,n):
    return b''.join(H(domain+U(i)+t) for i in range((n+31)//32))[:n]
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--report',type=pathlib.Path,default=ROOT/'spec_vector_evidence.json')
    parser.add_argument('--fixture-dir',type=pathlib.Path,default=ROOT)
    args=parser.parse_args()
    table_bytes=(ROOT/'coefficients.json').read_bytes()
    check(H(table_bytes).hex()=='8c77ccefdb33945539c8cbb08a86e8a23bb6c1a5a7f1db86e121de559fce00d6','coefficients')
    table=json.loads(table_bytes);trace=[]
    vec=json.loads((args.fixture_dir/'synthetic_128x128_test_vector.json').read_text())
    raw=(args.fixture_dir/'synthetic_128x128.amiedcm').read_bytes()
    original=(args.fixture_dir/'synthetic_128x128_original.dcm').read_bytes()
    fields=parse_known(raw); a,b=fields[LABELS[0]],fields[LABELS[1]]
    ctx=json.loads(fields[LABELS[2]]);meta=json.loads(fields[LABELS[3]])
    check(J(ctx)==fields[LABELS[2]] and J(meta)==fields[LABELS[3]],'canonical JSON')
    K,N=bytes.fromhex(vec['validation_master_key_hex']),bytes.fromhex(vec['validation_session_nonce_hex'])
    labels={'R':('chaotic-initial-conditions',32),'sP':('global-permutation-salt',8),
            'sB':('parallel-baker-salt',8),'sG':('global-diffusion-salt',8),'kQ':('plaintext-context-key',32),
            'kI':('ciphertext-authentication-key',32),'kO':('native-dicom-envelope-authentication-key',32)}
    prk=M(N,K);keys={k:M(prk,b'MedicalImageEncryption-Q64-v3|'+l.encode()+b'\x01')[:n] for k,(l,n) in labels.items()}
    sp,sb,sg=(int.from_bytes(keys[k],'big') for k in ('sP','sB','sG'))
    h0,w0=meta['original_shape'];height,width=meta['padded_shape'];B=meta['block_size'];l=height*width
    check(original[:len(a)]==a and original[len(a)+h0*w0:]==b,'original container')
    pix=original[len(a):len(a)+h0*w0]
    padded=bytes(pix[min(r,h0-1)*w0+min(c,w0-1)] for r in range(height) for c in range(width))
    qval=M(keys['kQ'],b'PlaintextContext-v1|'+H(b'MedicalImagePlaintext-v1|'+U(height)+U(width)+padded))
    check(qval.hex()==meta['plaintext_context_hex'],'Q')
    ps=seed(keys['R'],b'permutation-chaos|'+D(sp),table,trace)
    perm=permutation(l,H(b'GlobalPermutationSeed-v2|'+ps+b'|'+U(height)+U(width)+b'|'+D(sp)))
    u=bytes(padded[i] for i in perm)
    part=meta['baker_partition'] or ([B//8]*8 if B%8==0 else [1]*B)
    reloc=[]
    t=0
    for n in part:
        d=B//n
        for r in range(t,t+n):
            for c in range(B):
                reloc.append((r*B+c,(d*(r-t)+c%d)*B+c//d+t))
        t+=n
    z=bytearray(l);blocks=[]
    for j,(r,c) in enumerate((r,c) for r in range(0,height,B) for c in range(0,width,B)):
        block=b''.join(u[(r+i)*width+c:(r+i)*width+c+B] for i in range(B))
        v=bytearray(B*B)
        for src,dst in reloc:v[dst]=block[src]
        salt=D(sb+j)
        bs=seed(keys['R'],b'baker-diffusion|'+salt,table,trace)
        key=X(b'AMIE-BakerChen|BakerKeyExpand-v1|'+U(B*B)+b'|'+salt+b'|'+bs,B*B)
        enc=cumulative(v,key);blocks.append((r,c,key))
        for i in range(B):z[(r+i)*width+c:(r+i)*width+c+B]=enc[i*B:(i+1)*B]
    gs=seed(keys['R'],b'global-diffusion-seed|'+D(sg)+b'|'+qval,table,trace)
    t=gs+U(height)+U(width)+b'|'+D(sg)+b'|'+qval
    kf,kb=(expand(d,t,l) for d in [b'GlobalForwardDiffusion-v2|',b'GlobalBackwardDiffusion-v2|'])
    f=cumulative(z,kf);cipher=cumulative(f[::-1],kb[::-1])[::-1]
    check(cipher==fields[LABELS[4]],'full ciphertext bytes')
    inner=M(keys['kI'],b'Ciphertext-v1|'+J(meta)+b'|'+cipher)
    check(inner==fields[LABELS[5]],'inner HMAC')
    payloads=[a,b,J(ctx),J(meta),cipher,inner]
    first=b''.join(frame(n,v) for n,v in zip(LABELS,payloads))
    outer=M(keys['kO'],b'AMIE-Native-DICOM-Envelope-v1|'+first)
    check(outer==fields[LABELS[6]],'outer HMAC')
    check(MAGIC+first+frame(LABELS[6],outer)==raw,'full package bytes')
    recovered_z=uncumulative(uncumulative(cipher[::-1],kb[::-1])[::-1],kf)
    recovered_u=bytearray(l)
    for r,c,key in blocks:
        enc=b''.join(recovered_z[(r+i)*width+c:(r+i)*width+c+B] for i in range(B))
        v=uncumulative(enc,key);block=bytearray(B*B)
        for src,dst in reloc:block[src]=v[dst]
        for i in range(B):recovered_u[(r+i)*width+c:(r+i)*width+c+B]=block[i*B:(i+1)*B]
    recovered_padded=bytearray(l)
    for i,j in enumerate(perm):recovered_padded[j]=recovered_u[i]
    check(recovered_padded==padded,'inverse padded bytes')
    check(M(keys['kQ'],b'PlaintextContext-v1|'+H(b'MedicalImagePlaintext-v1|'+U(height)+U(width)+recovered_padded))==qval,'recovered Q')
    reconstructed=a+b''.join(recovered_padded[i*width:i*width+w0] for i in range(h0))+b
    check(reconstructed==original,'exact DICOM recovery')
    hash_map={'serialized_package_sha256':raw,'original_dicom_sha256':original,'recovered_dicom_sha256':reconstructed,
              'amie_ciphertext_sha256':cipher,'amie_metadata_canonical_json_sha256':J(meta),
              'dicom_context_canonical_json_sha256':J(ctx),'dicom_prefix_sha256':a,'dicom_suffix_sha256':b}
    check(all(H(v).hex()==vec['expected_hashes'][k] for k,v in hash_map.items()),'published hashes')
    check(inner.hex()==vec['expected_tags']['amie_inner_hmac_sha256_hex'] and outer.hex()==vec['expected_tags']['dicom_outer_hmac_sha256_hex'],'published tags')
    evidence={'scope':'single valid fabricated fixture; no patient data; test key only','status':'PASS',
      'key_hex':K.hex(),'nonce_hex':N.hex(),'hkdf_prk_hex':prk.hex(),
      'derived_keys_and_salts_hex':{k:v.hex() for k,v in keys.items()},
      'protected_context_hex':qval.hex(),'canonical_metadata_ascii':J(meta).decode(),
      'canonical_dicom_context_ascii':J(ctx).decode(),
      'wire_fields':[{'label':n,'payload_length':len(fields[n]),'sha256':H(fields[n]).hex()} for n in LABELS],
      'seed_traces':trace,'stage_sha256':{k:H(v).hex() for k,v in [('padded',padded),('permuted',u),('baker',z),('global_forward',f),('ciphertext',cipher)]},
      'expected_hashes_verified':{k:H(v).hex() for k,v in hash_map.items()},
      'inner_hmac_hex':inner.hex(),'outer_hmac_hex':outer.hex(),
      'ciphertext_byte_exact':True,'package_byte_exact':True,'recovery_byte_exact':True}
    args.report.write_text(json.dumps(evidence,indent=2)+'\n',encoding='utf-8',newline='\n')
    print(f'PASS: independent full ciphertext, package, both HMACs and DICOM recovery; {len(trace)} Chen seeds.')
if __name__=='__main__': main()
