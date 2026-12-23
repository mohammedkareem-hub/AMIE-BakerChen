from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import Any


# =========================================================
# CONSTANTS
# =========================================================

MASTER_KEY_SIZE = 32          # 256-bit master key
SESSION_NONCE_SIZE = 16       # 128-bit public nonce
HKDF_HASH_LENGTH = 32         # SHA-256 output size


# =========================================================
# DATA STRUCTURE
# =========================================================

@dataclass(frozen=True)
class DerivedKeyMaterial:
    """
    Key material derived from one 256-bit master key and one
    public session nonce.
    """

    chaos_params: dict[str, bytes]
    permutation_salt: int
    baker_salt: int
    global_diffusion_salt: int
    plaintext_context_key: bytes
    authentication_key: bytes
    session_nonce: bytes


# =========================================================
# MASTER-KEY HANDLING
# =========================================================

def generate_master_key() -> bytes:
    """
    Generate a cryptographically secure random 256-bit master key.
    """
    return secrets.token_bytes(MASTER_KEY_SIZE)


def master_key_to_hex(master_key: bytes) -> str:
    """
    Convert a 32-byte master key to a 64-character hexadecimal string.
    """
    key = _validate_master_key(master_key)
    return key.hex()


def master_key_from_hex(master_key_hex: str) -> bytes:
    """
    Convert a 64-character hexadecimal string into a 32-byte key.
    """
    if not isinstance(master_key_hex, str):
        raise TypeError("master_key_hex must be a string.")

    cleaned = master_key_hex.strip()

    if len(cleaned) != MASTER_KEY_SIZE * 2:
        raise ValueError(
            "The master key must contain exactly 64 hexadecimal characters."
        )

    try:
        key = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(
            "The master key contains invalid hexadecimal characters."
        ) from exc

    return _validate_master_key(key)


def _validate_master_key(master_key: bytes) -> bytes:
    """
    Validate that the supplied master key is exactly 256 bits.
    """
    if not isinstance(master_key, bytes):
        raise TypeError("master_key must be bytes.")

    if len(master_key) != MASTER_KEY_SIZE:
        raise ValueError(
            f"master_key must be exactly {MASTER_KEY_SIZE} bytes "
            f"({MASTER_KEY_SIZE * 8} bits)."
        )

    return master_key


def generate_session_nonce() -> bytes:
    """
    Generate a public random nonce for one encryption session.

    The nonce is not secret and must be stored with the ciphertext.
    """
    return secrets.token_bytes(SESSION_NONCE_SIZE)


# =========================================================
# HKDF-SHA256
# =========================================================

def _hkdf_extract(
    salt: bytes,
    input_key_material: bytes,
) -> bytes:
    """
    HKDF-Extract using HMAC-SHA256.
    """
    if not salt:
        salt = bytes(HKDF_HASH_LENGTH)

    return hmac.new(
        salt,
        input_key_material,
        hashlib.sha256,
    ).digest()


def _hkdf_expand(
    pseudorandom_key: bytes,
    info: bytes,
    length: int,
) -> bytes:
    """
    HKDF-Expand using HMAC-SHA256.
    """
    if length <= 0:
        raise ValueError("length must be greater than zero.")

    if length > 255 * HKDF_HASH_LENGTH:
        raise ValueError("Requested HKDF output is too long.")

    output = bytearray()
    previous = b""
    counter = 1

    while len(output) < length:
        previous = hmac.new(
            pseudorandom_key,
            previous + info + bytes([counter]),
            hashlib.sha256,
        ).digest()

        output.extend(previous)
        counter += 1

    return bytes(output[:length])


def derive_bytes(
    master_key: bytes,
    session_nonce: bytes,
    context: str,
    length: int,
) -> bytes:
    """
    Derive context-separated bytes from the master key.

    Different context strings produce independent subkeys.
    """
    key = _validate_master_key(master_key)

    if not isinstance(session_nonce, bytes):
        raise TypeError("session_nonce must be bytes.")

    if len(session_nonce) != SESSION_NONCE_SIZE:
        raise ValueError(
            f"session_nonce must be exactly {SESSION_NONCE_SIZE} bytes."
        )

    if not isinstance(context, str) or not context:
        raise ValueError("context must be a non-empty string.")

    pseudorandom_key = _hkdf_extract(
        salt=session_nonce,
        input_key_material=key,
    )

    return _hkdf_expand(
        pseudorandom_key=pseudorandom_key,
        info=(
            b"MedicalImageEncryption-Q64-v3|"
            + context.encode("utf-8")
        ),
        length=length,
    )


# =========================================================
# STAGE-SPECIFIC DERIVATION
# =========================================================

def derive_chaos_params(master_key, session_nonce, base_params):
    """Return raw key material for the fixed Q64 numerical profile."""
    from chaotic_generator import CHAOS_PARAMS
    if base_params != CHAOS_PARAMS:
        raise ValueError("Q64 requires the fixed published base parameters")
    return {"initial_material": derive_bytes(master_key, session_nonce,
            "chaotic-initial-conditions", 32)}


def _derive_uint64(
    master_key: bytes,
    session_nonce: bytes,
    context: str,
) -> int:
    """
    Derive one unsigned 64-bit integer.
    """
    raw = derive_bytes(
        master_key=master_key,
        session_nonce=session_nonce,
        context=context,
        length=8,
    )

    return int.from_bytes(
        raw,
        byteorder="big",
        signed=False,
    )


def derive_key_material(
    master_key: bytes,
    session_nonce: bytes,
    base_chaos_params: dict[str, Any],
) -> DerivedKeyMaterial:
    """
    Derive all stage-specific key material from one master key.
    """
    chaos_params = derive_chaos_params(
        master_key=master_key,
        session_nonce=session_nonce,
        base_params=base_chaos_params,
    )

    permutation_salt = _derive_uint64(
        master_key,
        session_nonce,
        "global-permutation-salt",
    )

    baker_salt = _derive_uint64(
        master_key,
        session_nonce,
        "parallel-baker-salt",
    )

    global_diffusion_salt = _derive_uint64(
        master_key,
        session_nonce,
        "global-diffusion-salt",
    )

    plaintext_context_key = derive_bytes(
        master_key=master_key,
        session_nonce=session_nonce,
        context="plaintext-context-key",
        length=32,
    )

    authentication_key = derive_bytes(
        master_key=master_key,
        session_nonce=session_nonce,
        context="ciphertext-authentication-key",
        length=32,
    )

    return DerivedKeyMaterial(
        chaos_params=chaos_params,
        permutation_salt=permutation_salt,
        baker_salt=baker_salt,
        global_diffusion_salt=global_diffusion_salt,
        plaintext_context_key=plaintext_context_key,
        authentication_key=authentication_key,
        session_nonce=session_nonce,
    )


