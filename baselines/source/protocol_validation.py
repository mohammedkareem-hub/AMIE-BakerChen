"""Strict native Q64-v3 receiver profile; wire encoding unchanged."""
import re
import hashlib

MAX_PACKAGE_BYTES = 32 * 1024 * 1024
MAX_JSON_BYTES = 64 * 1024
MAX_BLOCK_SIZE = 1024
META_FIELDS = frozenset(('algorithm_version', 'baker_partition', 'block_size', 'dtype', 'original_shape', 'padded_shape', 'plaintext_context_hex', 'session_nonce_hex'))
CTX_INT_FIELDS = frozenset(('bits_allocated', 'bits_stored', 'bytes_per_sample', 'columns', 'dicom_prefix_length_bytes', 'dicom_suffix_length_bytes', 'high_bit', 'native_matrix_columns', 'native_matrix_rows', 'number_of_frames', 'pixel_data_length_bytes', 'pixel_data_tag_offset', 'pixel_data_value_offset', 'pixel_representation', 'rows', 'samples_per_pixel'))
CTX_STR_FIELDS = frozenset(('container_confidentiality', 'container_policy', 'dicom_prefix_sha256', 'dicom_suffix_sha256', 'native_matrix_dtype', 'photometric_interpretation', 'pixel_data_policy', 'pixel_data_vr', 'profile', 'transfer_syntax_uid'))

def require(condition, message):
    if not condition:
        raise ValueError("Strict native profile: " + message)

def integer(x, low=0, high=MAX_PACKAGE_BYTES):
    require(type(x) is int and low <= x <= high, "invalid integer")
    return x

def hex_field(x, n):
    require(type(x) is str and re.fullmatch("[0-9a-f]{%d}" % (2*n), x) is not None, "invalid hex")

def shape(x):
    require(type(x) is list and len(x) == 2, "invalid shape")
    a, b = (integer(v, 1) for v in x)
    require(a <= MAX_PACKAGE_BYTES // b, "shape exceeds cap")
    return a, b

def metadata_checks(m, cipher_len):
    require(type(m) is dict and m.keys() == META_FIELDS, "unknown or missing metadata field")
    require(m["algorithm_version"] == "AMIE-BakerChen-Q64-v3" and m["dtype"] == "uint8", "unsupported algorithm or dtype")
    hex_field(m["session_nonce_hex"],16)
    hex_field(m["plaintext_context_hex"],32)
    h,w = shape(m["original_shape"])
    ph,pw = shape(m["padded_shape"])
    b = integer(m["block_size"],1,MAX_BLOCK_SIZE)
    require(ph*pw == cipher_len, "ciphertext length mismatch")
    require(ph == ((h+b-1)//b)*b and pw == ((w+b-1)//b)*b, "nonminimal or invalid padding")
    part = m["baker_partition"]
    if part is not None:
        require(type(part) is list and 1 <= len(part) <= b, "invalid partition")
        require(all(b % integer(v,1,b) == 0 for v in part) and sum(part)==b, "invalid partition")
    return h,w,ph,pw

def context_checks(c,m,prefix,suffix,cipher_len):
    require(type(c) is dict and c.keys() == CTX_INT_FIELDS | CTX_STR_FIELDS, "unknown or missing DICOM context field")
    for k in CTX_INT_FIELDS: integer(c[k])
    for k in CTX_STR_FIELDS: require(type(c[k]) is str,"invalid string")
    h,w,_,_ = metadata_checks(m,cipher_len)
    require(c["profile"] == "AMIE-Native-DICOM-Q64-v1" and c["pixel_data_policy"] == "encrypted-and-authenticated" and c["container_policy"] == "retained-byte-exact-and-authenticated" and c["container_confidentiality"] == "not-provided-by-this-profile", "invalid profile/policy")
    require(c["transfer_syntax_uid"] == "1.2.840.10008.1.2.1" and c["photometric_interpretation"] in ("MONOCHROME1","MONOCHROME2") and c["pixel_data_vr"] in ("OB","OW") and c["native_matrix_dtype"] == "uint8", "unsupported native format")
    require(c["samples_per_pixel"] == c["number_of_frames"] == 1 and c["bits_allocated"] in (8,16) and 1 <= c["bits_stored"] <= c["bits_allocated"] and c["high_bit"] == c["bits_stored"]-1 and c["pixel_representation"] in (0,1), "invalid pixel layout")
    require(c["bytes_per_sample"] == c["bits_allocated"]//8 and c["rows"] == c["native_matrix_rows"] == h and c["columns"]*c["bytes_per_sample"] == c["native_matrix_columns"] == w and c["pixel_data_length_bytes"] == h*w, "inconsistent native layout")
    require(c["dicom_prefix_length_bytes"] == len(prefix) and c["dicom_suffix_length_bytes"] == len(suffix), "container length mismatch")
    require(c["pixel_data_value_offset"] == len(prefix) and c["pixel_data_tag_offset"]+12 == len(prefix), "invalid Pixel Data offsets")
    require(c["dicom_prefix_sha256"] == hashlib.sha256(prefix).hexdigest() and c["dicom_suffix_sha256"] == hashlib.sha256(suffix).hexdigest(), "container hash mismatch")
    require(len(prefix)+h*w+len(suffix) <= MAX_PACKAGE_BYTES, "reconstructed container exceeds cap")
