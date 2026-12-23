package main

import "testing"

func TestBakerSaltNonWrapping(t *testing.T) {
	if got := bakerSaltDecimal(^uint64(0), 1); got != "18446744073709551616" {
		t.Fatal(got)
	}
	if got := bakerSaltDecimal(123, 4); got != "127" {
		t.Fatal(got)
	}
}
