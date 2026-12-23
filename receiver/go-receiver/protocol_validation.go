package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const maxJSONBytes = 64 << 10

func strictInt(v any, lo, hi int64) (int64, error) {
	n, e := asInt(v)
	if e != nil || n < lo || n > hi {
		return 0, errors.New("integer outside strict profile")
	}
	return n, nil
}
func strictHex(v any, n int) bool {
	s, ok := v.(string)
	if !ok || len(s) != 2*n || strings.ToLower(s) != s {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil
}
func strictShape(v any) (int64, int64, error) {
	s, ok := v.([]any)
	if !ok || len(s) != 2 {
		return 0, 0, errors.New("invalid shape")
	}
	h, e := strictInt(s[0], 1, defaultMaxPackageBytes)
	w, f := strictInt(s[1], 1, defaultMaxPackageBytes)
	if e != nil || f != nil || h > defaultMaxPackageBytes/w {
		return 0, 0, errors.New("shape exceeds cap")
	}
	return h, w, nil
}
func exactFields(m map[string]any, keys []string) error {
	if len(m) != len(keys) {
		return errors.New("unknown or missing field")
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return fmt.Errorf("missing %s", k)
		}
	}
	return nil
}
func strictMetadata(m map[string]any, n int) error {
	if e := exactFields(m, []string{"algorithm_version", "baker_partition", "block_size", "dtype", "original_shape", "padded_shape", "plaintext_context_hex", "session_nonce_hex"}); e != nil {
		return e
	}
	if m["algorithm_version"] != algorithmVersion || m["dtype"] != "uint8" || !strictHex(m["session_nonce_hex"], 16) || !strictHex(m["plaintext_context_hex"], 32) {
		return errors.New("invalid metadata version, dtype or hex")
	}
	h, w, e := strictShape(m["original_shape"])
	if e != nil {
		return e
	}
	ph, pw, e := strictShape(m["padded_shape"])
	if e != nil {
		return e
	}
	b, e := strictInt(m["block_size"], 1, 1024)
	if e != nil {
		return e
	}
	if ph*pw != int64(n) || ph != ((h+b-1)/b)*b || pw != ((w+b-1)/b)*b {
		return errors.New("ciphertext length or padding mismatch")
	}
	if m["baker_partition"] != nil {
		part, ok := m["baker_partition"].([]any)
		if !ok || len(part) == 0 || int64(len(part)) > b {
			return errors.New("invalid partition")
		}
		sum := int64(0)
		for _, v := range part {
			n, e := strictInt(v, 1, b)
			if e != nil || b%n != 0 {
				return errors.New("invalid partition strip")
			}
			sum += n
		}
		if sum != b {
			return errors.New("invalid partition sum")
		}
	}
	return nil
}
func strictContext(p *packageData) error {
	c := p.dicomContext
	ints := []string{"bits_allocated", "bits_stored", "bytes_per_sample", "columns", "dicom_prefix_length_bytes", "dicom_suffix_length_bytes", "high_bit", "native_matrix_columns", "native_matrix_rows", "number_of_frames", "pixel_data_length_bytes", "pixel_data_tag_offset", "pixel_data_value_offset", "pixel_representation", "rows", "samples_per_pixel"}
	strs := []string{"container_confidentiality", "container_policy", "dicom_prefix_sha256", "dicom_suffix_sha256", "native_matrix_dtype", "photometric_interpretation", "pixel_data_policy", "pixel_data_vr", "profile", "transfer_syntax_uid"}
	if e := exactFields(c, append(ints, strs...)); e != nil {
		return e
	}
	vals := map[string]int64{}
	for _, k := range ints {
		n, e := strictInt(c[k], 0, defaultMaxPackageBytes)
		if e != nil {
			return fmt.Errorf("invalid %s", k)
		}
		vals[k] = n
	}
	for _, k := range strs {
		if _, ok := c[k].(string); !ok {
			return fmt.Errorf("invalid %s", k)
		}
	}
	if c["profile"] != dicomProfile || c["container_confidentiality"] != "not-provided-by-this-profile" || c["transfer_syntax_uid"] != "1.2.840.10008.1.2.1" || (c["photometric_interpretation"] != "MONOCHROME1" && c["photometric_interpretation"] != "MONOCHROME2") || (c["pixel_data_vr"] != "OB" && c["pixel_data_vr"] != "OW") {
		return errors.New("unsupported native format")
	}
	bits := vals["bits_allocated"]
	if bits != 8 && bits != 16 {
		return errors.New("unsupported bit allocation")
	}
	h, w, e := strictShape(p.metadata["original_shape"])
	if e != nil {
		return e
	}
	if vals["native_matrix_rows"] != h || vals["native_matrix_columns"] != w || vals["pixel_data_length_bytes"] != h*w {
		return errors.New("native shape mismatch")
	}
	prefixLen := int64(len(p.fields["dicom-prefix"]))
	suffixLen := int64(len(p.fields["dicom-suffix"]))
	if vals["pixel_data_value_offset"] != prefixLen || vals["pixel_data_tag_offset"]+12 != prefixLen || prefixLen+h*w+suffixLen > defaultMaxPackageBytes {
		return errors.New("native offset or container cap mismatch")
	}
	return nil
}
