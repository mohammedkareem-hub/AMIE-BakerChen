package main

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func TestQ64AgainstFrozenReference(t *testing.T) {
	table, err := loadQ64()
	if err != nil {
		t.Fatal(err)
	}
	var cases []q64Case
	var expected []q64Output
	for path, dst := range map[string]any{"../q64-test-vectors/cases.json": &cases, "../q64-test-vectors/expected_outputs.json": &expected} {
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		if e = json.Unmarshal(b, dst); e != nil {
			t.Fatal(e)
		}
	}
	if len(cases) != 265 || len(expected) != len(cases) {
		t.Fatal("wrong count")
	}
	for i, c := range cases {
		got, _ := q64Run(c, table)
		if !reflect.DeepEqual(got, expected[i]) {
			t.Fatalf("mismatch: %s", c.Name)
		}
		var p chenParams
		copy(p.raw[:], q64Unhex(c.Raw))
		seed, e := chenStream(64, p, q64Unhex(c.Salt))
		if e != nil || q64Hx(q64Hash(seed)) != expected[i].Stream {
			t.Fatalf("interface mismatch: %s", c.Name)
		}
	}
}
