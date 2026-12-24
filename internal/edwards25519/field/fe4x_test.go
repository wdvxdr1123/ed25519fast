// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package field

import (
	"math/rand/v2"
	"testing"
)

func randFe(rng *rand.Rand) Element {
	return Element{
		l0: rng.Uint64() & maskLow51Bits,
		l1: rng.Uint64() & maskLow51Bits,
		l2: rng.Uint64() & maskLow51Bits,
		l3: rng.Uint64() & maskLow51Bits,
		l4: rng.Uint64() & maskLow51Bits,
	}
}

func TestFe4xOps(t *testing.T) {
	rng := rand.New(rand.NewPCG(1234, 5678))
	for iter := range 200 {
		a0, a1, a2, a3 := randFe(rng), randFe(rng), randFe(rng), randFe(rng)
		b0, b1, b2, b3 := randFe(rng), randFe(rng), randFe(rng), randFe(rng)
		if iter == 0 {
			a0.Zero()
			a1.One()
			a2 = Element{maskLow51Bits - 19, maskLow51Bits, maskLow51Bits, maskLow51Bits, maskLow51Bits}
			a3 = Element{(1 << 51) + (1 << 18), (1 << 51) + (1 << 18), (1 << 51) + (1 << 18), (1 << 51) + (1 << 18), (1 << 51) + (1 << 18)}
			b0, b1, b2, b3 = a2, a3, a2, a3
		}

		var va, vb, vout, ref Fe4x
		va.Pack4(&a0, &a1, &a2, &a3)
		vb.Pack4(&b0, &b1, &b2, &b3)

		check := func(name string, got, want *Fe4x) {
			var g, w [4]Element
			got.Unpack4(&g[0], &g[1], &g[2], &g[3])
			want.Unpack4(&w[0], &w[1], &w[2], &w[3])
			for i := range 4 {
				if g[i].Equal(&w[i]) != 1 {
					t.Fatalf("iter %d: %s lane %d mismatch", iter, name, i)
				}
			}
		}

		vout.Mul(&va, &vb)
		feMul4xGeneric(&ref, &va, &vb)
		check("Mul", &vout, &ref)

		vout.Sqr(&va)
		feSqr4xGeneric(&ref, &va)
		check("Sqr", &vout, &ref)

		vout.Add(&va, &vb)
		feAdd4xGeneric(&ref, &va, &vb)
		check("Add", &vout, &ref)

		vout.Sub(&va, &vb)
		feSub4xGeneric(&ref, &va, &vb)
		check("Sub", &vout, &ref)

		vout, ref = va, va
		PointDoubleN4x(&vout, 5)
		pointDoubleN4xGeneric(&ref, 5)
		check("PointDoubleN4x", &vout, &ref)

		PointAdd4x(&vout, &va, &vb)
		pointAdd4xGeneric(&ref, &va, &vb)
		check("PointAdd4x", &vout, &ref)

		PointSub4x(&vout, &va, &vb)
		pointSub4xGeneric(&ref, &va, &vb)
		check("PointSub4x", &vout, &ref)

		PointToProjCached4x(&vout, &va, &vb)
		pointToProjCached4xGeneric(&ref, &va, &vb)
		check("PointToProjCached4x", &vout, &ref)
	}
}
