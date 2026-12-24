// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package field

import (
	"math/rand/v2"
	"testing"
)

func TestInvertDivstep(t *testing.T) {
	inv := uint64(pInv64)
	if inv*19 != 1 {
		t.Fatalf("bad pInv64: 19 * 0x%x = 0x%x != 1", inv, inv*19)
	}

	var cases []Element
	var z Element
	cases = append(cases,
		*z.Zero(),
		*z.One(),
		Element{l0: 2},
		Element{maskLow51Bits - 19, maskLow51Bits, maskLow51Bits, maskLow51Bits, maskLow51Bits}, // p - 1
		Element{maskLow51Bits - 18, maskLow51Bits, maskLow51Bits, maskLow51Bits, maskLow51Bits}, // p
		Element{maskLow51Bits - 17, maskLow51Bits, maskLow51Bits, maskLow51Bits, maskLow51Bits}, // p + 1
		Element{(1 << 52) - 1, (1 << 52) - 1, (1 << 52) - 1, (1 << 52) - 1, (1 << 52) - 1},
	)
	rng := rand.New(rand.NewPCG(42, 99))
	for range 256 {
		cases = append(cases, Element{
			rng.Uint64() & ((1 << 52) - 1),
			rng.Uint64() & ((1 << 52) - 1),
			rng.Uint64() & ((1 << 52) - 1),
			rng.Uint64() & ((1 << 52) - 1),
			rng.Uint64() & ((1 << 52) - 1),
		})
	}

	for i, c := range cases {
		var want, gotDefault, gotPub Element
		want.invertFermat(&c)
		gotDefault.Invert(&c)
		gotPub.InvertPublic(&c)

		for name, el := range map[string]Element{
			"default": gotDefault,
			"public":  gotPub,
		} {
			if el.Equal(&want) != 1 {
				t.Fatalf("case %d: %s mismatch: got %x want %x", i, name, el.Bytes(), want.Bytes())
			}
			if el.l0 >= 1<<52 || el.l1 >= 1<<52 || el.l2 >= 1<<52 || el.l3 >= 1<<52 || el.l4 >= 1<<52 {
				t.Fatalf("case %d: %s limb overflow: %+v", i, name, el)
			}
		}
	}
}

func BenchmarkInvertPublic(b *testing.B) {
	rng := rand.New(rand.NewPCG(42, 99))
	var elems [256]Element
	for i := range elems {
		elems[i] = Element{
			rng.Uint64() & maskLow51Bits,
			rng.Uint64() & maskLow51Bits,
			rng.Uint64() & maskLow51Bits,
			rng.Uint64() & maskLow51Bits,
			rng.Uint64() & maskLow51Bits,
		}
	}
	var out Element
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out.InvertPublic(&elems[i&255])
	}
	_ = out
}
