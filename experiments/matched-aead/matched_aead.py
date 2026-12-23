"""Research reference envelope. AES-256-GCM protects native Pixel Data; AAD binds clear fields."""
import hashlib, json, struct, re
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
MAGIC=b'AES-GCM-NATIVE-DICOM\x00\x01'
VERSION='AES-256-GCM-Native-v1'
INFO=b'R2-1/AES-256-GCM-Native-v1/key-iv'
LABELS=(b'dicom-prefix',b'dicom-suffix',b'dicom-context',b'aead-metadata',b'aead-sealed')
CAP=32*1024*1024; JSON_CAP=65536

def sha(b): return hashlib.sha256(b).hexdigest()
def canon(x): return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def header(label,n): return struct.pack('>H',len(label))+label+struct.pack('>Q',n)
def frame(label,b): return header(label,len(b))+b

def derive(key,nonce):
    if type(key) is not bytes or len(key)!=32 or type(nonce) is not bytes or len(nonce)!=16: raise ValueError('bad key/nonce')
    material=HKDF(algorithm=hashes.SHA256(),length=44,salt=nonce,info=INFO).derive(key)
    return material[:32],material[32:]

def parse_json(raw):
    if not 0<len(raw)<=JSON_CAP: raise ValueError('JSON cap')
    x=json.loads(raw)
    if type(x) is not dict or canon(x)!=raw: raise ValueError('noncanonical JSON')
    return x

def validate_context(c,prefix,suffix,n):
    # Same technical profile and semantic constraints, without AMIE-specific wire metadata.
    from protocol_validation import context_checks
    h=c.get('native_matrix_rows'); w=c.get('native_matrix_columns')
    # Internal adapter to the frozen validator only; these fields are not transmitted.
    m=dict(algorithm_version='AMIE-BakerChen-Q64-v3',dtype='uint8',session_nonce_hex='00'*16,plaintext_context_hex='00'*32,original_shape=[h,w],padded_shape=[h,w],block_size=1,baker_partition=None)
    context_checks(c,m,prefix,suffix,n)

def seal_parts(prefix,suffix,context,pixels,key,nonce):
    validate_context(context,prefix,suffix,len(pixels))
    c=canon(context); m=canon(dict(algorithm_version=VERSION,session_nonce_hex=nonce.hex()))
    if max(len(c),len(m))>JSON_CAP: raise ValueError('JSON cap')
    aad=MAGIC+struct.pack('>H',len(LABELS))+b''.join(frame(l,v) for l,v in zip(LABELS,(prefix,suffix,c,m)))+header(LABELS[-1],len(pixels)+16)
    if len(aad)+len(pixels)+16>CAP: raise ValueError('package cap')
    k,iv=derive(key,nonce)
    return aad+AESGCM(k).encrypt(iv,pixels,aad)

def send(path,key,nonce):
    import native_dicom_authenticated_package_CFP9 as native
    raw=path.read_bytes(); p=native.split_native_dicom_bytes(raw); l=native.read_native_pixel_layout(path)
    mat=native.pixel_data_to_uint8_matrix(p.pixel_data,l)
    c=native.build_dicom_context(parts=p,layout=l,native_matrix=mat)
    return seal_parts(p.prefix,p.suffix,c,p.pixel_data,key,nonce),len(p.pixel_data)

def parse(raw):
    if type(raw) is not bytes or len(raw)>CAP or not raw.startswith(MAGIC+struct.pack('>H',len(LABELS))): raise ValueError('header/cap')
    off=len(MAGIC)+2; values=[]; aad_end=None
    def take(n):
        nonlocal off
        if n>len(raw)-off: raise ValueError('truncated')
        b=raw[off:off+n];off+=n;return b
    for label in LABELS:
        ln=struct.unpack('>H',take(2))[0]
        if ln!=len(label) or take(ln)!=label: raise ValueError('field label/order')
        n=struct.unpack('>Q',take(8))[0]
        if label in (b'dicom-context',b'aead-metadata') and n>JSON_CAP: raise ValueError('JSON cap')
        if label==LABELS[-1]: aad_end=off
        values.append(take(n))
    if off!=len(raw) or len(values[-1])<=16: raise ValueError('trailing/empty payload')
    prefix,suffix,c,m,sealed=values; meta=parse_json(m)
    if set(meta)!={'algorithm_version','session_nonce_hex'} or meta['algorithm_version']!=VERSION or type(meta['session_nonce_hex']) is not str or not re.fullmatch('[0-9a-f]{32}',meta['session_nonce_hex']): raise ValueError('metadata')
    return prefix,suffix,c,bytes.fromhex(meta['session_nonce_hex']),raw[:aad_end],sealed

def open_package(raw,key):
    prefix,suffix,c,nonce,aad,sealed=parse(raw)
    k,iv=derive(key,nonce)
    pixels=AESGCM(k).decrypt(iv,sealed,aad)
    validate_context(parse_json(c),prefix,suffix,len(pixels))
    return prefix+pixels+suffix,nonce
