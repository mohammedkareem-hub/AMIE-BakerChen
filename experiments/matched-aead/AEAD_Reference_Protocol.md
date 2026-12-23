# Reference protocol AES-256-GCM-Native-v1 (research benchmark)

## Scope

Standard AEAD encrypts exact native Pixel Data value bytes. The exact bytes before the value (including its DICOM element header), the exact suffix, and the identical canonical technical context used by the frozen AMIE native profile remain clear but authenticated. This is a custom benchmark envelope, not a DICOM security profile or a claim of whole-record confidentiality. Same restricted single-frame monochrome explicit-VR little-endian native layout (8 or 16 allocated bits), 32 MiB serialized cap and 64 KiB cap per JSON field. No image normalization or color conversion. The technical `profile` field retains the AMIE layout identifier for equality of AAD context, not to identify the AEAD wire scheme. The outer magic and authenticated algorithm-version field identify the actual protocol.

## Derivation and wire encoding

Input 32-byte master key K and fresh 16-byte session nonce N. HKDF-SHA256 extract with salt N, IKM K; expand with ASCII info `R2-1/AES-256-GCM-Native-v1/key-iv` and L=44 bytes. First 32 bytes form AES-256 key, final 12 bytes are GCM IV. GCM uses a full 128-bit tag. A single encryption per master-key/session-nonce pair is required, including across restarts; domain separation from AMIE is explicit. Fresh ephemeral benchmark key plus random 8-byte prefix and monotonically increasing 8-byte big-endian counter (one global counter per run) provide unique session inputs in this bounded experiment. No sender persistence across restarts is claimed. The test keys and recovered files must not be used for operational protection.

Header is ASCII `AES-GCM-NATIVE-DICOM` followed by bytes 00 01, followed by uint16 BE field count 5. Each field is uint16 BE length of label, ASCII label, uint64 BE length of payload, then payload. Exact field order:

1. `dicom-prefix`: original clear bytes.
2. `dicom-suffix`: original clear bytes (possibly empty).
3. `dicom-context`: canonical JSON identical to AMIE technical context.
4. `aead-metadata`: canonical JSON with exactly `algorithm_version` = `AES-256-GCM-Native-v1` and `session_nonce_hex` = 32 lower-case hex digits.
5. `aead-sealed`: ciphertext of raw Pixel Data followed by 16-byte GCM tag.

Canonical JSON: ASCII-compatible UTF-8, sorted keys, no insignificant whitespace, no duplicate/unknown fields, integer context quantities and specified strings. The accepted context schema and constraints are identical to the frozen AMIE `protocol_validation.py` (Python adapter internally supplies unpadded shape to shared validator, not wire fields). The Go baseline has a separate context validator. The AAD is the complete serialized header plus the first four full frames plus the fifth frame's label/length header. Ciphertext and tag are the fifth frame's payload; the bound length equals raw pixel bytes + 16. No unbound trailer. Parse with caps and exact field order, verify canonical metadata needed for key derivation, authenticate before trusting context/reconstructing. Reconstruct prefix || recovered Pixel Data || suffix. No raw pixel bytes are returned on failed GCM authentication. The Go authentication-only invocation opens the sealed payload internally, validates the context and reports evidence but writes no plaintext output.

## Replay policy and interpretation

Use the same frozen hardened SQLite cache for both methods, with separate databases representing independent receivers. Primary path: authenticate immutable snapshot -> reserve authenticated nonce/key namespace -> reauthenticate and reconstruct -> commit -> return. A failed post-reservation operation leaves pending state. Duplicate/reopen rejections are tested. The secondary AES single-Open timing path authenticates and produces temporary output before reserve, holds delivery until durable commit, and is identified separately. Both are local test workflows; they do not resolve backup rollback, multi-receiver coordination, legitimate retries after failure or protected key transport.

Under conventional AEAD security assumptions (secure AES, correct GCM implementation, unique effective key/IV pairs, secure HKDF and secret master key), standard GCM supplies payload confidentiality and authenticity of ciphertext/AAD with the usual length/leakage and forgery bounds. The 128-bit tag is not a 256-bit tag; no blanket equal-security-level claim follows. AMIE's HMAC verification evidence is a different integrity construction, not a proof of confidentiality of the custom transform. DICOM header/suffix confidentiality is absent in both modes. Empirical NPCR/UACI cannot establish superiority over standard AEAD; direct fixed-IV differential tests of GCM are not a legitimate security comparison with a nonce-respecting AEAD.
