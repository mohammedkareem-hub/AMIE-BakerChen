// Independent standard-library receiver for the R2-1 research envelope.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
)

const capBytes = 32 * 1024 * 1024
const magic = "AES-GCM-NATIVE-DICOM\x00\x01"
const version = "AES-256-GCM-Native-v1"
const info = "R2-1/AES-256-GCM-Native-v1/key-iv"

var labels = []string{"dicom-prefix", "dicom-suffix", "dicom-context", "aead-metadata", "aead-sealed"}

func sha(b []byte) string    { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func mac(k, b []byte) []byte { h := hmac.New(sha256.New, k); h.Write(b); return h.Sum(nil) }
func fail(s string)          { panic(errors.New(s)) }
func check(ok bool, s string) {
	if !ok {
		fail(s)
	}
}
func dict(b []byte) map[string]any {
	check(len(b) > 0 && len(b) <= 65536, "JSON cap")
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var m map[string]any
	if e := d.Decode(&m); e != nil {
		fail("JSON")
	}
	v, e := json.Marshal(m)
	check(e == nil && bytes.Equal(v, b), "canonical JSON")
	return m
}
func str(m map[string]any, k string) string {
	s, ok := m[k].(string)
	check(ok, "invalid string")
	return s
}
func num(m map[string]any, k string) int64 {
	n, ok := m[k].(json.Number)
	check(ok, "invalid integer")
	i, e := strconv.ParseInt(string(n), 10, 64)
	check(e == nil && i >= 0 && i <= capBytes && strconv.FormatInt(i, 10) == string(n), "integer bound")
	return i
}
func context(c map[string]any, p, s []byte, n int) {
	ints := []string{"bits_allocated", "bits_stored", "bytes_per_sample", "columns", "dicom_prefix_length_bytes", "dicom_suffix_length_bytes", "high_bit", "native_matrix_columns", "native_matrix_rows", "number_of_frames", "pixel_data_length_bytes", "pixel_data_tag_offset", "pixel_data_value_offset", "pixel_representation", "rows", "samples_per_pixel"}
	strs := []string{"container_confidentiality", "container_policy", "dicom_prefix_sha256", "dicom_suffix_sha256", "native_matrix_dtype", "photometric_interpretation", "pixel_data_policy", "pixel_data_vr", "profile", "transfer_syntax_uid"}
	check(len(c) == len(ints)+len(strs), "context fields")
	v := map[string]int64{}
	for _, k := range ints {
		v[k] = num(c, k)
	}
	for _, k := range strs {
		str(c, k)
	}
	check(c["profile"] == "AMIE-Native-DICOM-Q64-v1" && c["container_confidentiality"] == "not-provided-by-this-profile" && c["container_policy"] == "retained-byte-exact-and-authenticated" && c["pixel_data_policy"] == "encrypted-and-authenticated" && c["transfer_syntax_uid"] == "1.2.840.10008.1.2.1" && c["native_matrix_dtype"] == "uint8", "profile")
	check((c["photometric_interpretation"] == "MONOCHROME1" || c["photometric_interpretation"] == "MONOCHROME2") && (c["pixel_data_vr"] == "OB" || c["pixel_data_vr"] == "OW"), "native format")
	bits := v["bits_allocated"]
	h, w := v["rows"], v["columns"]
	b := v["bytes_per_sample"]
	check((bits == 8 || bits == 16) && b == bits/8 && v["bits_stored"] >= 1 && v["bits_stored"] <= bits && v["high_bit"] == v["bits_stored"]-1 && v["pixel_representation"] <= 1 && v["samples_per_pixel"] == 1 && v["number_of_frames"] == 1, "layout")
	check(h > 0 && w > 0 && h == v["native_matrix_rows"] && w*b == v["native_matrix_columns"] && h*w*b == int64(n) && v["pixel_data_length_bytes"] == int64(n), "shape")
	check(v["dicom_prefix_length_bytes"] == int64(len(p)) && v["dicom_suffix_length_bytes"] == int64(len(s)) && v["pixel_data_value_offset"] == int64(len(p)) && v["pixel_data_tag_offset"]+12 == int64(len(p)) && len(p)+n+len(s) <= capBytes, "container lengths")
	check(c["dicom_prefix_sha256"] == sha(p) && c["dicom_suffix_sha256"] == sha(s), "container hashes")
}
func open(raw, key []byte) ([]byte, []byte) {
	check(len(raw) <= capBytes && bytes.HasPrefix(raw, []byte(magic+"\x00\x05")), "header/cap")
	off := len(magic) + 2
	take := func(n uint64) []byte {
		check(n <= uint64(len(raw)-off), "truncated")
		p := raw[off : off+int(n)]
		off += int(n)
		return p
	}
	v := make([][]byte, 5)
	aadEnd := 0
	for i, l := range labels {
		n := binary.BigEndian.Uint16(take(2))
		check(int(n) == len(l) && string(take(uint64(n))) == l, "label/order")
		size := binary.BigEndian.Uint64(take(8))
		if i == 2 || i == 3 {
			check(size <= 65536, "JSON cap")
		}
		if i == 4 {
			aadEnd = off
		}
		v[i] = take(size)
	}
	check(off == len(raw) && len(v[4]) > 16, "trailing/empty")
	m := dict(v[3])
	check(len(m) == 2 && str(m, "algorithm_version") == version, "metadata")
	s := str(m, "session_nonce_hex")
	nonce, e := hex.DecodeString(s)
	check(e == nil && len(nonce) == 16 && hex.EncodeToString(nonce) == s, "nonce")
	prk := mac(nonce, key)
	t1 := mac(prk, append([]byte(info), 1))
	t2 := mac(prk, append(append(append([]byte{}, t1...), []byte(info)...), 2))
	block, e := aes.NewCipher(t1)
	check(e == nil, "AES")
	g, e := cipher.NewGCM(block)
	check(e == nil, "GCM")
	pix, e := g.Open(nil, t2[:12], v[4], raw[:aadEnd])
	check(e == nil, "GCM authentication failed")
	context(dict(v[2]), v[0], v[1], len(pix))
	out := make([]byte, 0, len(v[0])+len(pix)+len(v[1]))
	out = append(out, v[0]...)
	out = append(out, pix...)
	out = append(out, v[1]...)
	return out, nonce
}
func main() {
	defer func() {
		if e := recover(); e != nil {
			fmt.Fprintln(os.Stderr, "FAIL:", e)
			os.Exit(1)
		}
	}()
	p := flag.String("package", "", "")
	k := flag.String("key-hex", "", "public test key only")
	a := flag.Bool("auth-only", false, "")
	o := flag.String("out-dicom", "", "")
	flag.Parse()
	key, e := hex.DecodeString(*k)
	check(e == nil && len(key) == 32, "key")
	f, e := os.Open(*p)
	check(e == nil, "open")
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, capBytes+1))
	check(e == nil, "read")
	rec, nonce := open(raw, key)
	res := map[string]any{"pass": true, "aead_verified": true, "serialized_package_sha256": sha(raw), "nonce_hex": hex.EncodeToString(nonce), "native_dicom_decrypted": !*a}
	if !*a {
		res["recovered_dicom_sha256"] = sha(rec)
		if *o != "" {
			check(os.WriteFile(*o, rec, 0600) == nil, "output")
		}
	}
	b, e := json.Marshal(res)
	check(e == nil, "result")
	fmt.Println(string(b))
}
