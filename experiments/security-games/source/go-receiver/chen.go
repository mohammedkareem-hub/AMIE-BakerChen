// Independent Q64 ABM candidate, test only.
package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"sync"
)

type q64I = big.Int

var q64S = new(q64I).Lsh(big.NewInt(1), 64)

func q64Z(n int64) *q64I       { return big.NewInt(n) }
func q64Add(a, b *q64I) *q64I  { return new(q64I).Add(a, b) }
func q64Sub(a, b *q64I) *q64I  { return new(q64I).Sub(a, b) }
func q64Prod(a, b *q64I) *q64I { return new(q64I).Mul(a, b) }
func q64Div(a, b *q64I) *q64I  { return new(q64I).Quo(a, b) }
func q64Rd(n, d *q64I) *q64I {
	a := new(q64I).Abs(n)
	q, r := new(q64I), new(q64I)
	q.QuoRem(a, d, r)
	c := q64Prod(q64Z(2), r).Cmp(d)
	if c > 0 || (c == 0 && q.Bit(0) == 1) {
		q.Add(q, q64Z(1))
	}
	if n.Sign() < 0 {
		q.Neg(q)
	}
	return q
}
func q64Mul(a, b *q64I) *q64I { return q64Rd(q64Prod(a, b), q64S) }
func q64Parse(s string) *q64I {
	v, ok := new(q64I).SetString(s, 10)
	if !ok {
		panic("bad integer")
	}
	return v
}
func q64Ints(ss []string) []*q64I {
	r := make([]*q64I, len(ss))
	for i, s := range ss {
		r[i] = q64Parse(s)
	}
	return r
}
func q64Hash(b []byte) []byte { h := sha256.Sum256(b); return h[:] }
func q64Hx(b []byte) string   { return hex.EncodeToString(b) }
func q64Unhex(s string) []byte {
	b, e := hex.DecodeString(s)
	if e != nil {
		panic(e)
	}
	return b
}

const q64Profile = "Q64-ABM102-candidate-v1"

type q64Vec [4]*q64I
type q64Table struct {
	Profile      string   `json:"profile"`
	Steps        int      `json:"steps"`
	FractionBits int      `json:"fraction_bits"`
	PS           string   `json:"predictor_scale"`
	CS           string   `json:"corrector_scale"`
	P            []string `json:"predictor"`
	W            []string `json:"corrector_first"`
	C            []string `json:"corrector_lag"`
}
type q64Case struct {
	Name string `json:"name"`
	Raw  string `json:"initial_material_hex"`
	Salt string `json:"salt_hex"`
}
type q64Output struct {
	Name      string       `json:"name"`
	States    [2][4]string `json:"states"`
	Canonical [2]string    `json:"canonical"`
	Stream    string       `json:"stream_sha256"`
}

func q64Initial(raw, salt []byte) q64Vec {
	if len(raw) != 32 {
		panic("bad initial material")
	}
	sh := q64Hash(append([]byte("FractionalChen4D-Salt-v1|"), salt...))
	denom := q64Prod(q64Sub(q64S, q64Z(1)), q64Z(200000000))
	base := q64Prod(q64Prod(q64Z(3), q64S), q64Div(denom, q64Z(10)))
	factor := q64Div(denom, q64Z(1000000))
	half := q64Div(q64S, q64Z(2))
	var result q64Vec
	for i := 0; i < 4; i++ {
		u := new(q64I).SetBytes(raw[i*8 : i*8+8])
		v := new(q64I).SetBytes(sh[i*8 : i*8+8])
		result[i] = q64Rd(q64Add(q64Add(base, q64Prod(q64Sub(u, half), factor)), q64Prod(q64S, q64Sub(q64Prod(q64Z(2), v), q64Sub(q64S, q64Z(1))))), denom)
	}
	return result
}
func q64F(s q64Vec) q64Vec {
	x, y, w, u := s[0], s[1], s[2], s[3]
	return q64Vec{q64Add(q64Prod(q64Z(35), q64Sub(y, x)), u), q64Add(q64Sub(q64Prod(q64Z(28), x), q64Mul(x, w)), q64Prod(q64Z(12), y)), q64Sub(q64Mul(x, y), q64Prod(q64Z(3), w)), q64Add(q64Mul(y, w), q64Rd(u, q64Z(2)))}
}
func q64Canon(v q64Vec) string {
	a := make([]string, 4)
	for i, x := range v {
		q := q64Rd(q64Prod(x, q64Z(1000000000)), q64S)
		sign := ""
		if q.Sign() < 0 {
			sign = "-"
		}
		q.Abs(q)
		r := new(q64I)
		q.QuoRem(q, q64Z(1000000000), r)
		a[i] = fmt.Sprintf("%s%s.%09d", sign, q.String(), r.Int64())
	}
	return "ChenState-" + q64Profile + "|" + strings.Join(a, "|")
}
func q64Run(c q64Case, t q64Table) (q64Output, []byte) {
	raw, salt := q64Unhex(c.Raw), q64Unhex(c.Salt)
	ini := q64Initial(raw, salt)
	hist := []q64Vec{q64F(ini)}
	states := []q64Vec{ini}
	ps, cs, p, w, cl := q64Parse(t.PS), q64Parse(t.CS), q64Ints(t.P), q64Ints(t.W), q64Ints(t.C)
	for n := 0; n < 101; n++ {
		var predicted, corrected q64Vec
		for k := 0; k < 4; k++ {
			s := q64Z(0)
			for j := 0; j <= n; j++ {
				s.Add(s, q64Prod(p[n-j], hist[j][k]))
			}
			predicted[k] = q64Add(ini[k], q64Mul(ps, q64Rd(s, q64S)))
		}
		fd := q64F(predicted)
		for k := 0; k < 4; k++ {
			s := q64Prod(w[n], hist[0][k])
			for j := 1; j <= n; j++ {
				s.Add(s, q64Prod(cl[n-j], hist[j][k]))
			}
			corrected[k] = q64Add(ini[k], q64Mul(cs, q64Add(fd[k], q64Rd(s, q64S))))
			if new(q64I).Abs(corrected[k]).Cmp(q64Prod(q64Z(1000000000000), q64S)) > 0 {
				panic("divergence")
			}
		}
		states = append(states, corrected)
		hist = append(hist, q64F(corrected))
	}
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], uint64(len(salt)))
	b := append([]byte("ChenKey-Q64-ABM102-candidate-v1|"), raw...)
	b = append(b, l[:]...)
	b = append(b, salt...)
	context := q64Hash(b)
	var o q64Output
	o.Name = c.Name
	stream := []byte{}
	for i := 0; i < 2; i++ {
		v := states[100+i]
		for j, x := range v {
			o.States[i][j] = x.String()
		}
		o.Canonical[i] = q64Canon(v)
		binary.BigEndian.PutUint64(l[:], uint64(i))
		input := append([]byte{}, context...)
		input = append(input, l[:]...)
		input = append(input, []byte(o.Canonical[i])...)
		stream = append(stream, q64Hash(input)...)
	}
	o.Stream = q64Hx(q64Hash(stream))
	return o, stream
}

//go:embed coefficients.json
var q64Coefficients []byte
var q64Once sync.Once
var q64FrozenTable q64Table
var q64TableErr error

func loadQ64() (q64Table, error) {
	q64Once.Do(func() {
		if fmt.Sprintf("%x", sha256.Sum256(q64Coefficients)) != "8c77ccefdb33945539c8cbb08a86e8a23bb6c1a5a7f1db86e121de559fce00d6" {
			q64TableErr = fmt.Errorf("Q64 coefficient table hash mismatch")
			return
		}
		q64TableErr = json.Unmarshal(q64Coefficients, &q64FrozenTable)
		if q64TableErr == nil && (q64FrozenTable.Profile != q64Profile || q64FrozenTable.Steps != 101 || q64FrozenTable.FractionBits != 64 || len(q64FrozenTable.P) != 101 || len(q64FrozenTable.W) != 101 || len(q64FrozenTable.C) != 100) {
			q64TableErr = fmt.Errorf("invalid Q64 coefficient table")
		}
	})
	return q64FrozenTable, q64TableErr
}

type chenParams struct{ raw [32]byte }

func chenDerived(masterKey, nonce []byte) (chenParams, error) {
	var p chenParams
	raw, err := derivedKey(masterKey, nonce, "chaotic-initial-conditions")
	if err != nil {
		return p, err
	}
	if len(raw) != 32 {
		return p, fmt.Errorf("invalid Q64 initial material")
	}
	copy(p.raw[:], raw)
	return p, nil
}

func chenStream(length int, p chenParams, salt []byte) (stream []byte, err error) {
	if length != 64 {
		return nil, fmt.Errorf("Q64 profile supports exactly 64 bytes")
	}
	t, err := loadQ64()
	if err != nil {
		return nil, err
	}
	// Fail closed if numerical bounds or internal integer validation fail.
	defer func() {
		if recover() != nil {
			stream = nil
			err = fmt.Errorf("Q64 computation failed")
		}
	}()
	_, stream = q64Run(q64Case{Raw: q64Hx(p.raw[:]), Salt: q64Hx(salt)}, t)
	return stream, nil
}
