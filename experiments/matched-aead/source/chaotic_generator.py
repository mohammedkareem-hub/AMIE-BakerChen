"""Q64-ABM102 deterministic Chen seed interface, fixed published parameters."""
import numpy as np
from q64_core import PROFILE, load, stream

CHAOS_PARAMS = {"x0":0.3,"y0":0.3,"z0":0.3,"u0":0.3,"a":35.0,"b":3.0,
                "c":12.0,"gamma":28.0,"d":0.5,"alpha":0.97,"h":0.001}
CANONICAL_STATE_PROFILE = PROFILE
CANONICAL_STATE_DECIMALS = 9

def generate_chaotic_byte_sequence(length, chaos_params=None, salt=0, discard=100):
    if type(length) is not int or length != 64 or discard != 100:
        raise ValueError("Q64 profile supports exactly 64 bytes and discard=100")
    if not isinstance(chaos_params, dict) or set(chaos_params) != {"initial_material"}:
        raise ValueError("Q64 profile requires raw 32-byte HKDF initial material")
    raw = chaos_params["initial_material"]
    if not isinstance(raw, bytes) or len(raw) != 32:
        raise ValueError("invalid Q64 initial material")
    if isinstance(salt, bytes):
        salt_bytes = salt
    elif isinstance(salt, str) or type(salt) is int:
        salt_bytes = str(salt).encode("utf-8")
    else:
        raise TypeError("invalid Q64 salt")
    return np.frombuffer(stream(raw, salt_bytes, load()), dtype=np.uint8).copy()
