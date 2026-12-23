# AMIE-BakerChen-Q64-v3 — interoperable protocol specification

Revision: R1-2.4 / 2026-12-21. Normative implementation snapshot:
`R1-2_3_Q64_Integration.zip`. Research profile, not a clinical standard.
The document describes the frozen candidate, not CFP9-v2. No claim of
cryptographic confidentiality proof or clinical readiness is made.

## 1. Conventions and versioning

`||` denotes byte concatenation; quoted strings are literal ASCII bytes
(including any terminal `|`). H(x)=SHA-256(x); MAC(k,x)=HMAC-SHA256(k,x);
XOF(x,n)=SHAKE256(x) with n output bytes. U16 and U64 denote unsigned
big-endian encodings of exactly 2 and 8 bytes. `dec(x)` is the ASCII decimal
representation of a nonnegative integer with no leading zeros (zero is `0`).
Hex fields use lowercase ASCII with no prefix. Matrix serialization is row-major
(C order), each element one byte. All array indices are zero-based.
All byte diffusion additions and subtractions are modulo 256.

Algorithm identifier: `AMIE-BakerChen-Q64-v3`.
Native DICOM profile: `AMIE-Native-DICOM-Q64-v1`.
Numerical profile: `Q64-ABM102-candidate-v1` (the literal historical candidate
identifier is retained in the seed domain). Wire magic is the ASCII string
`AMIE-NATIVE-DICOM-PACKAGE` followed by 0x00, 0x02.
Reject legacy CFP9-v2 packages; this is not wire-compatible with CFP9.
Historical CFP9 names in source filenames do not define the new wire version.

## 2. Key schedule

Input K: exactly 32 secret bytes from a CSPRNG; N: exactly 16 public bytes.
Use fresh, never-reused N for each encryption under the same K. Deterministic
nonces and keys in the public fixtures are research-only. No persistent replay
state is part of this wire format; replay operating policy must be specified
separately (R2-5).

PRK = MAC(N,K).
For each label L below, derive D(L,l) as the first l bytes of
MAC(PRK, "MedicalImageEncryption-Q64-v3|" || L || 0x01).
This is the first block of HKDF-Expand-SHA256; all requested lengths <=32.

| Label | Bytes | Interpretation |
|---|---:|---|
| chaotic-initial-conditions | 32 | raw R |
| global-permutation-salt | 8 | unsigned big-endian sP |
| parallel-baker-salt | 8 | unsigned big-endian sB |
| global-diffusion-salt | 8 | unsigned big-endian sG |
| plaintext-context-key | 32 | kQ |
| ciphertext-authentication-key | 32 | kI |
| native-dicom-envelope-authentication-key | 32 | kO |

Labels are literal, distinct and case-sensitive. The inner and outer HMAC keys
are separately derived; no key is transmitted.

## 3. Deterministic fractional Chen seed

Continuous vector field f(x,y,z,u) =
(35(y-x)+u, 28x-xz+12y, xy-3z, yz+u/2), with fractional order alpha=97/100
and time increment h=1/1000. The discrete implementation below is normative.

Let S=2^64. Represent each real by a signed arbitrary-precision integer scaled
by S (not a machine-sized int64). Define RND(a,b), b>0, as nearest integer to
a/b, ties to even. Compute quotient q and remainder r from |a|; increment q if
2r>b or if 2r=b and q is odd, and restore the sign of a. Define
M(a,b)=RND(a*b,S). No machine overflow or floating-point evaluation is allowed.

Given 32-byte material R and byte salt s, compute V=H("FractionalChen4D-Salt-v1|"||s).
For j=0..3, let U_j and V_j be consecutive 8-byte unsigned big-endian words
of R and V. The initial Q64 integer is obtained by rounding S times the exact
rational expression
  3/10 + (U_j/S - 1/2)/10^6 + (V_j/(S-1) - 1/2)/10^8
once, not term-by-term.

Q64 vector field on integer tuple (x,y,z,u):
  F=(35*(y-x)+u, 28*x-M(x,z)+12*y, M(x,y)-3*z, M(y,z)+RND(u,2)).

Coefficient generation (offline only): quantize each expression independently
by multiplying by S and rounding nearest, ties-to-even. The table is frozen;
the actual decimal integers in `coefficients.json` are normative.

* ps=Q(h^alpha/Gamma(1+alpha)); cs=Q(h^alpha/Gamma(2+alpha)).
* p[k]=Q((k+1)^alpha-k^alpha), k=0..100.
* w[n]=Q(n^(alpha+1)-(n-alpha)*(n+1)^alpha), n=0..100.
* c[k]=Q((k+2)^(alpha+1)+k^(alpha+1)-2*(k+1)^(alpha+1)), k=0..99.

Q(t)=RND(S*t) in mathematical notation. The frozen table SHA-256 is
`8c77ccefdb33945539c8cbb08a86e8a23bb6c1a5a7f1db86e121de559fce00d6`.
Its ps=22977420461722291 and cs=11663665208996087. Reject coefficient
mismatch. Python loads a checked table; Go embeds the same file.

Let X0 be the initial tuple and F_j=F(X_j). For n=0..100, componentwise:
  A=RND(sum_{j=0..n} p[n-j]*F_j,S)
  Y=X0+M(ps,A)
  B=RND(w[n]*F_0+sum_{j=1..n} c[n-j]*F_j,S)
  X_(n+1)=X0+M(cs,F(Y)+B)
where M and RND are applied separately to each component. All sums are exact
integer sums, with a single rounding after each sum. An empty sum is zero.
Reject any corrected state whose absolute component exceeds 10^12*S.
Integer arithmetic eliminates NaN and infinity; this is a divergence guard,
not a proof of global boundedness. Exactly 101 steps are taken; use X100 and
X101. There is no arbitrary-length or arbitrary-parameter seed interface.

For each integer x in a retained state compute t=RND(x*10^9,S); format as
optional '-' only if t<0, decimal integer part floor(|t|/10^9), '.', and
exactly nine zero-padded fractional digits. No negative zero.
Canonical state C(X) is ASCII:
  "ChenState-Q64-ABM102-candidate-v1|" || fmt(x)||"|"||fmt(y)||"|"||fmt(z)||"|"||fmt(u).
Context J=H("ChenKey-Q64-ABM102-candidate-v1|"||R||U64(len(s))||s).
Seed(s)=H(J||U64(0)||C(X100)) || H(J||U64(1)||C(X101)).
Exactly 64 bytes are produced for each call. Stage-specific expansion is
specified below. No decimal library or binary64 arithmetic is involved at runtime.

## 4. Inner reversible transform

Input matrix P is nonempty uint8 of shape (h0,w0). Research sender uses B=64;
native parser supports 1..1024 with valid partition and dimensions.
Set H=B*ceil(h0/B), W=B*ceil(w0/B), L=H*W. Pad only bottom/right by
replicating the last row/column, so padded P*[r,c]=P[min(r,h0-1),min(c,w0-1)].

### 4.1 Protected plaintext context
D=H_hash("MedicalImagePlaintext-v1|"||U64(H)||U64(W)||bytes(P*)),
where H_hash is SHA-256, distinct from height H.
Q=MAC(kQ,"PlaintextContext-v1|"||D).
Q is authenticated public metadata, not a raw plaintext digest.

### 4.2 Global permutation
A=Seed("permutation-chaos|"||dec(sP)).
T=H_hash("GlobalPermutationSeed-v2|"||A||"|"||U64(H)||U64(W)||"|"||dec(sP)).
Build a continuous byte stream by concatenating
XOF("PermutationSHAKE256-v1|"||U64(i)||T,64), i=0,1,... .
Initialize p=[0,1,...,L-1]. For i=L-1 down to 1, let m=i+1 and
b=max(1,ceil(bit_length(m)/8)); consume b bytes, interpreting big-endian
value v. Reject v>=256^b-(256^b mod m) and read fresh b bytes; else
j=v mod m. Swap p[i],p[j]. Permuted data U[i]=P*[p[i]].
Inverse: P*[p[i]]=U[i]. Do not replace bit_length(m) with bit_length(m-1).

### 4.3 Baker and cumulative feedback
Partition the matrix into B-by-B nonoverlapping blocks in row-major block
order; block index j starts at zero. If metadata partition is null, use
eight strips each B/8 when B divisible by 8, otherwise B strips each 1.
Explicit strip widths n_i must be positive divisors of B and sum to B.

For a source coordinate (r,c) in strip with starting row t and width n_i,
let d=B/n_i. Set
  r'=d*(r-t)+(c mod d); c'=floor(c/d)+t.
Move source[r,c] to destination[r',c']. The inverse reads that destination
back into source[r,c].

Set salt_j=dec(sB+j), with exact integer addition (no uint64 wraparound).
A_j=Seed("baker-diffusion|"||salt_j).
K_j=XOF("AMIE-BakerChen|BakerKeyExpand-v1|"||U64(B^2)||"|"||salt_j||"|"||A_j,B^2).
Flatten each Baker-permuted block V in row-major order.
  Z_i=(V_i+K_j[i]+Z_(i-1)) mod 256, with Z_-1=0.
Inverse subtracts K_j[i] and Z_(i-1) from Z_i before inverse Baker relocation.
Merge blocks in their original positions, yielding matrix Z.

### 4.4 Global bidirectional diffusion
A_G=Seed("global-diffusion-seed|"||dec(sG)||"|"||Q).
T_G=A_G||U64(H)||U64(W)||"|"||dec(sG)||"|"||Q.
Forward/backward byte streams are the first L bytes of concatenated
SHA256(domain||U64(i)||T_G), i=0,1,..., with domains respectively
"GlobalForwardDiffusion-v2|" and "GlobalBackwardDiffusion-v2|".
Flatten Z. F_i=(Z_i+kF[i]+F_(i-1)) mod 256, F_-1=0.
C_i=(F_i+kB[i]+C_(i+1)) mod 256, C_L=0, computed backwards.
Inverse F_i=C_i-kB[i]-C_(i+1); Z_i=F_i-kF[i]-F_(i-1) modulo 256.
Reshape C into (H,W); this is the final ciphertext, not a rescaled image.

### 4.5 Inner metadata and authentication
Exact field set (no additional fields):
| Field | Value/type |
|---|---|
| algorithm_version | "AMIE-BakerChen-Q64-v3" |
| baker_partition | null or array of integer strip widths |
| block_size | integer 1..1024 |
| dtype | "uint8" |
| original_shape | [h0,w0] |
| padded_shape | [H,W] |
| plaintext_context_hex | 64 lowercase hex characters |
| session_nonce_hex | 32 lowercase hex characters |

J(M) denotes canonical JSON as defined below.
T_I=MAC(kI,"Ciphertext-v1|"||J(M)||"|"||bytes(C)).
On reception verify T_I before running inverse transforms. Reverse global
diffusion, inverse each Baker block, inverse global permutation. Recompute Q
from the entire recovered padded matrix; reject mismatch. Only then crop
top-left (h0,w0) and release recovered bytes. Authentication-only mode is
diagnostic and not successful decryption.

## 5. Native DICOM mapping and confidentiality boundary

Native sender supports uncompressed Explicit VR Little Endian
(UID 1.2.840.10008.1.2.1), one frame, one sample per pixel, MONOCHROME1 or
MONOCHROME2, BitsAllocated 8 or 16, 1<=BitsStored<=BitsAllocated,
HighBit=BitsStored-1, PixelRepresentation in {0,1}.
Pixel Data is an OB or OW element with a defined value length. No extra pad
byte inside its value is allowed by this adapter. Raw stored bytes are
reshaped to (Rows, Columns*BitsAllocated/8), with no windowing, normalization,
byte swapping, sign conversion or loss of unused stored bits.
The sender's current splitter scans for the little-endian Pixel Data tag
bytes e0 7f 10 00, valid OB/OW long-VR header, two zero reserved bytes,
defined uint32 little-endian length within file; it rejects no match or
multiple valid candidates. The sender also checks layout against pydicom.
This is a restricted adapter, not a general DICOM parser.

Prefix A includes all bytes through the 12-byte Pixel Data element header;
suffix B includes all bytes after the value. Original file = A||P||B.
A and B are preserved and authenticated, NOT encrypted. They may contain
patient identifiers, overlays or other sensitive information. No de-identification
or full-container confidentiality is supplied. A separately protected storage/
transport boundary or full-container encryption is necessary for metadata secrecy.
The receiver validates authenticated context and reconstructs bytes; it does
not claim to independently validate every DICOM attribute or IOD requirement.

### 5.1 Exact DICOM context object
Required nonnegative integer fields (each <=33,554,432):
`bits_allocated`, `bits_stored`, `bytes_per_sample`, `columns`,
`dicom_prefix_length_bytes`, `dicom_suffix_length_bytes`, `high_bit`,
`native_matrix_columns`, `native_matrix_rows`, `number_of_frames`,
`pixel_data_length_bytes`, `pixel_data_tag_offset`, `pixel_data_value_offset`,
`pixel_representation`, `rows`, `samples_per_pixel`.

Required string fields:
| Field | Value |
|---|---|
| container_confidentiality | not-provided-by-this-profile |
| container_policy | retained-byte-exact-and-authenticated |
| dicom_prefix_sha256 | lowercase hex SHA256(A) |
| dicom_suffix_sha256 | lowercase hex SHA256(B) |
| native_matrix_dtype | uint8 |
| photometric_interpretation | MONOCHROME1 or MONOCHROME2 |
| pixel_data_policy | encrypted-and-authenticated |
| pixel_data_vr | OB or OW |
| profile | AMIE-Native-DICOM-Q64-v1 |
| transfer_syntax_uid | 1.2.840.10008.1.2.1 |

Rows, columns >0; samples_per_pixel=number_of_frames=1;
bytes_per_sample=bits_allocated/8; native_matrix_rows=rows=h0;
native_matrix_columns=columns*bytes_per_sample=w0;
pixel_data_length_bytes=h0*w0; prefix/suffix lengths and hashes must match
the actual frames. pixel_data_value_offset=len(A);
pixel_data_tag_offset+12=len(A). Check limits in Section 7.

## 6. Wire encoding and outer authentication

Canonical JSON J: UTF-8 with ASCII escaping; sorted object keys in lexical
order; no whitespace between tokens; separators ',' and ':'; lowercase
JSON literals. Equivalent to Python json.dumps(sort_keys=True,
separators=(',',':'), ensure_ascii=True) for the allowed schema.
Reject duplicate keys, invalid UTF-8/JSON, floating/exponential numbers,
NaN/Infinity, non-object roots and any noncanonical byte representation.
Numeric fields must be integers (not bool); null is allowed only for the
partition. Exact field sets above exclude unknown or missing fields.

Frame(label,payload)=U16(len(label))||label||U64(len(payload))||payload.
Header=ASCII("AMIE-NATIVE-DICOM-PACKAGE")||0x00||0x02||U16(7).
The field order and payload encodings are exactly:

| Order | ASCII label | Payload |
|---:|---|---|
| 1 | dicom-prefix | A raw bytes |
| 2 | dicom-suffix | B raw bytes, possibly empty |
| 3 | dicom-context | J(context) |
| 4 | amie-metadata | J(M) |
| 5 | amie-ciphertext | C row-major, H*W bytes |
| 6 | amie-inner-tag | T_I, 32 raw bytes |
| 7 | dicom-outer-tag | T_O, 32 raw bytes |

T_O=MAC(kO,"AMIE-Native-DICOM-Envelope-v1|"||frame1||...||frame6).
Full package = Header||frame1||...||frame7. Neither outer tag itself nor
header is in T_O; the header is strictly validated, while authenticated
metadata includes version/profile and frame labels/lengths are authenticated.
No padding or trailing bytes in the package. Authentication tags are raw bytes,
not their hexadecimal textual representations.

## 7. Receiver order, caps and rejection

Default complete package cap 32 MiB =33,554,432 bytes, including framing and
tags. Individual frames cannot exceed the cap or remaining input. JSON
payloads each <=64 KiB =65,536 bytes. Go allows a smaller caller-selected
package cap and bounds the read; Python deserializer accepts an already
materialized bytes object and checks its length before parsing (caller must
bound file/network reads). No arbitrary memory bound for all temporary
allocations or CPU bound for all allowed sizes is claimed.
Before inverse transform: validate header, exactly seven ordered labels and
lengths, no trailing bytes, canonical JSON and supported identifiers, metadata
field set and types, nonce/context hex lengths, both 32-byte tags, shape and
partition. Dimensions positive; each <=32 MiB; check product <=32 MiB using
division before multiplication where bounded integers are used. Ciphertext
length must equal padded product; padded dimensions must equal the minimum
block multiples; partition length 1..block_size when explicit.
Verify outer tag, then validate full native context (Section 5.1), including
reconstructed total length len(A)+h0*w0+len(B)<=32 MiB, then verify inner tag.
Go and Python native paths both verify protected Q after inverse transform
and release no reconstructed DICOM on that mismatch. Parse-only success is
not authentication. Direct in-memory image API is not the untrusted wire
parser; use the complete native path for received packages.
The implementation does not provide a general defense against CPU/memory
exhaustion, does not implement replay storage within this snapshot, and
should not be used as a clinical deployment.

## 8. Public input-to-output fixture and evidence

The attached fabricated DICOM is 128x128, 16 allocated/12 stored, single-frame
unsigned MONOCHROME2. Its byte matrix is 128x256 and no padding is needed.
`synthetic_128x128_test_vector.json` supplies the public key, nonce, expected
hashes, full two HMAC tags, and field encoding information.
`synthetic_128x128_original.dcm` and `synthetic_128x128.amiedcm` contain exact
input and output bytes. `verify_spec_vector.py` is a separate standard-library
reference for this valid fixture (not a hardened general receiver).
`spec_vector_evidence.json` includes actual canonical JSON bytes, derived
subkeys, Q64 retained states and seed bytes for all stages/blocks of the
public fixture, exact field lengths and hashes, HMACs, and the reconstruction
check. `coefficients.json` contains all frozen numerical coefficients.

## 9. Scope of the major revision

Windows Q64 full native-reader regression: 200/200 (100 MR and 100 CT).
The full run checks Python and Go byte-exact recovery and both HMACs.
Targeted Linux evidence covers nine archived-layout inputs, not the entire
dataset. macOS Q64 regression is not established. Coefficient high-precision
agreement is a reproducibility test, not a certified discretization error
bound. Fixed-point determinism is not a security proof. New statistical and
adversarial tests, performance, replay lifecycle, baseline comparisons,
additional numerical vectors and revised figures remain separately tracked.
Do not reuse CFP9-v2 ciphertext metrics as Q64-v3 results. Preserve the prior
release, its results, and version-separated keys/nonces.

## Appendix A. Observed public fixture encoding

| Frame | Payload bytes |
|---|---:|
| dicom-prefix | 698 |
| dicom-suffix | 30 |
| dicom-context | 893 |
| amie-metadata | 298 |
| amie-ciphertext | 32768 |
| amie-inner-tag | 32 |
| dicom-outer-tag | 32 |

Complete package: 34944 bytes. Original DICOM: 33496 bytes.

Public test key: `5a875f530bdca9245953f4c1ceff38108714651501d98b3cdf4a6134f5babfb2`

Public nonce: `cd1c8a38a3411dfcc8768cd8da2800ea`

Expected inner tag: `cd37b9614584a50bc01fb60fdfaaa912b403d987e24adbc64c45a27b75264f74`

Expected outer tag: `2248d9034c5cf25af07098c2a23cfc532efec56f23c7c5d3349a011ee790598a`

The standalone verifier reproduced all ciphertext bytes, both tags and complete wire bytes; its inverse recovered the original DICOM exactly. The existing Go receiver independently recovered the same DICOM in a local rerun.
