// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package field

// SqrtM1 is 2^((p-1)/4), exported for batch decompression in edwards25519.
var SqrtM1 = sqrtM1

// IsZeroPublic reports whether v ≡ 0 (mod p) for public inputs without byte serialization.
func (v *Element) IsZeroPublic() bool {
	t := *v
	t.reduce()
	return (t.l0 | t.l1 | t.l2 | t.l3 | t.l4) == 0
}

// EqualPublic reports whether v ≡ u (mod p) for public inputs without byte serialization.
func (v *Element) EqualPublic(u *Element) bool {
	var diff Element
	diff.Subtract(v, u)
	diff.reduce()
	return (diff.l0 | diff.l1 | diff.l2 | diff.l3 | diff.l4) == 0
}

// IsNegativePublic returns the low bit of canonical v for public inputs without byte serialization.
func (v *Element) IsNegativePublic() int {
	t := *v
	t.reduce()
	return int(t.l0 & 1)
}

// Fe4x holds four independent GF(2^255 - 19) field elements in 4 parallel lanes,
// using radix-2^25.5 representation (10 limbs: 26, 25, 26, 25, 26, 25, 26, 25, 26, 25 bits).
type Fe4x struct {
	L [10][4]uint64
}

const (
	mask26 uint64 = (1 << 26) - 1
	mask25 uint64 = (1 << 25) - 1
)

var fe4xTwoPBias = [10]uint64{
	2 * ((1 << 26) - 19), 2 * ((1 << 25) - 1),
	2 * ((1 << 26) - 1), 2 * ((1 << 25) - 1),
	2 * ((1 << 26) - 1), 2 * ((1 << 25) - 1),
	2 * ((1 << 26) - 1), 2 * ((1 << 25) - 1),
	2 * ((1 << 26) - 1), 2 * ((1 << 25) - 1),
}

// Pack4 converts four 5x51-bit Elements into a 4-lane Fe4x.
func (v *Fe4x) Pack4(e0, e1, e2, e3 *Element) {
	v.SetLane(0, e0)
	v.SetLane(1, e1)
	v.SetLane(2, e2)
	v.SetLane(3, e3)
}

// SetLane sets lane j (0..3) of v from a 5x51-bit Element.
func (v *Fe4x) SetLane(j int, e *Element) {
	l0, l1, l2, l3, l4 := e.l0, e.l1, e.l2, e.l3, e.l4
	c0 := l0 >> 51
	l0 = (l0 & maskLow51Bits) + 19*(l4>>51)
	l4 = (l4 & maskLow51Bits) + (l3 >> 51)
	l3 = (l3 & maskLow51Bits) + (l2 >> 51)
	l2 = (l2 & maskLow51Bits) + (l1 >> 51)
	l1 = (l1 & maskLow51Bits) + c0

	v.L[0][j] = l0 & mask26
	v.L[1][j] = l0 >> 26
	v.L[2][j] = l1 & mask26
	v.L[3][j] = l1 >> 26
	v.L[4][j] = l2 & mask26
	v.L[5][j] = l2 >> 26
	v.L[6][j] = l3 & mask26
	v.L[7][j] = l3 >> 26
	v.L[8][j] = l4 & mask26
	v.L[9][j] = l4 >> 26
}

// GetLane extracts lane j (0..3) of v into a 5x51-bit Element.
func (v *Fe4x) GetLane(j int, out *Element) {
	out.l0 = v.L[0][j] + (v.L[1][j] << 26)
	out.l1 = v.L[2][j] + (v.L[3][j] << 26)
	out.l2 = v.L[4][j] + (v.L[5][j] << 26)
	out.l3 = v.L[6][j] + (v.L[7][j] << 26)
	out.l4 = v.L[8][j] + (v.L[9][j] << 26)
	out.carryPropagate()
}

// Unpack4 extracts all four lanes of v into 5x51-bit Elements.
func (v *Fe4x) Unpack4(e0, e1, e2, e3 *Element) {
	v.GetLane(0, e0)
	v.GetLane(1, e1)
	v.GetLane(2, e2)
	v.GetLane(3, e3)
}

func (v *Fe4x) Mul(a, b *Fe4x)     { feMul4x(v, a, b) }
func (v *Fe4x) Sqr(a *Fe4x)        { feSqr4x(v, a) }
func (v *Fe4x) SqrN(a *Fe4x, n int) { feSqrN4x(v, a, n) }
func (v *Fe4x) Add(a, b *Fe4x)     { feAdd4x(v, a, b) }
func (v *Fe4x) Sub(a, b *Fe4x)     { feSub4x(v, a, b) }

// Pow22523 sets v = x^((p-5)/8) = x^(2^252 - 3) across all 4 lanes in parallel.
func (v *Fe4x) Pow22523(x *Fe4x) {
	var t0, t1, t2 Fe4x

	t0.Sqr(x)
	t1.Mul(x, &t0)
	t0.Sqr(&t1)
	t0.Sqr(&t0)
	t0.Mul(&t1, &t0)
	t0.Sqr(&t0)
	t0.Mul(x, &t0)

	t1.SqrN(&t0, 5)
	t1.Mul(&t1, &t0)

	t2.SqrN(&t1, 5)
	t0.Mul(&t2, &t0)

	t2.SqrN(&t0, 15)
	t2.Mul(&t2, &t0)

	t0.SqrN(&t2, 30)
	t0.Mul(&t0, &t2)

	t2.SqrN(&t0, 60)
	t2.Mul(&t2, &t0)

	t0.SqrN(&t2, 120)
	t0.Mul(&t0, &t2)

	t0.SqrN(&t0, 10)
	t0.Mul(&t0, &t1)

	t0.SqrN(&t0, 2)
	v.Mul(&t0, x)
}

// WeaveAffineTable packs n = numGroups*4 affineCached entries (YpX, YmX, T2d) into
// the transposed byte-plane layout read by ScanAffine4x (VPSHUFB).
func WeaveAffineTable(ypX, ymX, t2d []Element) []uint32 {
	n := len(ypX)
	numGroups := (n + 3) / 4
	planeWords := numGroups * 40
	out := make([]uint32, 3*planeWords)

	packPlane := func(dst []uint32, elems []Element) {
		var tmp Fe4x
		for g := range numGroups {
			for lane := range 4 {
				idx := 4*g + lane
				if idx < n {
					tmp.SetLane(lane, &elems[idx])
				} else {
					var z Element
					tmp.SetLane(lane, &z)
				}
			}
			base := g * 40
			for p := range 5 {
				for lane := range 4 {
					dst[base+p*8+lane] = uint32(tmp.L[2*p][lane])
					dst[base+p*8+4+lane] = uint32(tmp.L[2*p+1][lane])
				}
			}
		}
	}

	packPlane(out[0:planeWords], ypX)
	packPlane(out[planeWords:2*planeWords], ymX)
	packPlane(out[2*planeWords:3*planeWords], t2d)
	return out
}

// Generic portable fallbacks for non-AVX2 / purego builds and testing.

func feCarry4xGeneric(v *Fe4x) {
	for j := range 4 {
		c0 := v.L[0][j] >> 26
		v.L[0][j] &= mask26
		v.L[1][j] += c0
		c1 := v.L[1][j] >> 25
		v.L[1][j] &= mask25
		v.L[2][j] += c1
		c2 := v.L[2][j] >> 26
		v.L[2][j] &= mask26
		v.L[3][j] += c2
		c3 := v.L[3][j] >> 25
		v.L[3][j] &= mask25
		v.L[4][j] += c3
		c4 := v.L[4][j] >> 26
		v.L[4][j] &= mask26
		v.L[5][j] += c4
		c5 := v.L[5][j] >> 25
		v.L[5][j] &= mask25
		v.L[6][j] += c5
		c6 := v.L[6][j] >> 26
		v.L[6][j] &= mask26
		v.L[7][j] += c6
		c7 := v.L[7][j] >> 25
		v.L[7][j] &= mask25
		v.L[8][j] += c7
		c8 := v.L[8][j] >> 26
		v.L[8][j] &= mask26
		v.L[9][j] += c8
		c9 := v.L[9][j] >> 25
		v.L[9][j] &= mask25
		v.L[0][j] += 19 * c9
		c0 = v.L[0][j] >> 26
		v.L[0][j] &= mask26
		v.L[1][j] += c0
	}
}

func feAdd4xGeneric(out, a, b *Fe4x) {
	for k := range 10 {
		for j := range 4 {
			out.L[k][j] = a.L[k][j] + b.L[k][j]
		}
	}
	feCarry4xGeneric(out)
}

func feSub4xGeneric(out, a, b *Fe4x) {
	for k := range 10 {
		for j := range 4 {
			out.L[k][j] = a.L[k][j] + fe4xTwoPBias[k] - b.L[k][j]
		}
	}
	feCarry4xGeneric(out)
}

func feMul4xGeneric(out, a, b *Fe4x) {
	var ea, eb, ec Element
	for j := range 4 {
		a.GetLane(j, &ea)
		b.GetLane(j, &eb)
		ec.Multiply(&ea, &eb)
		out.SetLane(j, &ec)
	}
}

func feSqr4xGeneric(out, a *Fe4x) {
	var ea, ec Element
	for j := range 4 {
		a.GetLane(j, &ea)
		ec.Square(&ea)
		out.SetLane(j, &ec)
	}
}

func feSqrN4xGeneric(out, a *Fe4x, n int) {
	var ea, ec Element
	for j := range 4 {
		a.GetLane(j, &ea)
		ec.SquareN(&ea, n)
		out.SetLane(j, &ec)
	}
}

func pointDoubleN4xGeneric(p *Fe4x, n int) {
	var X, Y, Z, T Element
	p.Unpack4(&X, &Y, &Z, &T)
	for range n {
		var XX, YY, ZZ2, XYsq, E, H, G, F Element
		XX.Square(&X)
		YY.Square(&Y)
		ZZ2.Square(&Z)
		ZZ2.Add(&ZZ2, &ZZ2)
		XYsq.Add(&X, &Y)
		XYsq.Square(&XYsq)
		H.Add(&YY, &XX)
		G.Subtract(&YY, &XX)
		E.Subtract(&XYsq, &H)
		F.Subtract(&ZZ2, &G)
		X.Multiply(&E, &F)
		Y.Multiply(&H, &G)
		Z.Multiply(&G, &F)
		T.Multiply(&E, &H)
	}
	p.Pack4(&X, &Y, &Z, &T)
}

func pointAddSub4xGeneric(out, p, q *Fe4x, sub bool) {
	var X1, Y1, Z1, T1, qYpX, qYmX, qZ2, qT2d Element
	p.Unpack4(&X1, &Y1, &Z1, &T1)
	q.Unpack4(&qYpX, &qYmX, &qZ2, &qT2d)

	var YpX, YmX, PP, MM, ZZ2, TT2d, E, H, G, F, X, Y, Z, T Element
	YpX.Add(&Y1, &X1)
	YmX.Subtract(&Y1, &X1)
	if sub {
		PP.Multiply(&YpX, &qYmX)
		MM.Multiply(&YmX, &qYpX)
	} else {
		PP.Multiply(&YpX, &qYpX)
		MM.Multiply(&YmX, &qYmX)
	}
	ZZ2.Multiply(&Z1, &qZ2)
	TT2d.Multiply(&T1, &qT2d)

	E.Subtract(&PP, &MM)
	H.Add(&PP, &MM)
	if sub {
		G.Subtract(&ZZ2, &TT2d)
		F.Add(&ZZ2, &TT2d)
	} else {
		G.Add(&ZZ2, &TT2d)
		F.Subtract(&ZZ2, &TT2d)
	}
	X.Multiply(&E, &F)
	Y.Multiply(&H, &G)
	Z.Multiply(&G, &F)
	T.Multiply(&E, &H)
	out.Pack4(&X, &Y, &Z, &T)
}

func pointAdd4xGeneric(out, p, q *Fe4x) { pointAddSub4xGeneric(out, p, q, false) }
func pointSub4xGeneric(out, p, q *Fe4x) { pointAddSub4xGeneric(out, p, q, true) }

func pointToProjCached4xGeneric(out, p, mult4 *Fe4x) {
	var X, Y, Z, T, m0, m1, m2, m3, ypX, ymX, z2, t2d Element
	p.Unpack4(&X, &Y, &Z, &T)
	mult4.Unpack4(&m0, &m1, &m2, &m3)
	ypX.Add(&Y, &X)
	ypX.Multiply(&ypX, &m0)
	ymX.Subtract(&Y, &X)
	ymX.Multiply(&ymX, &m1)
	z2.Multiply(&Z, &m2)
	t2d.Multiply(&T, &m3)
	out.Pack4(&ypX, &ymX, &z2, &t2d)
}

func scanAffine4xGeneric(outYpX, outYmX, outT2d *Fe4x, table []uint32, numGroups int, digits *[4]uint16) {
	planeWords := numGroups * 40
	scanPlane := func(out *Fe4x, plane []uint32) {
		*out = Fe4x{}
		for g := range numGroups {
			base := g * 40
			for lane := range 4 {
				idx := int((digits[lane] >> 1) & 63)
				for entry := range 4 {
					diff := uint64(4*g+entry) ^ uint64(idx)
					mask := uint64(int64((diff|-diff)>>63) - 1)
					for p := range 5 {
						out.L[2*p][lane] |= uint64(plane[base+p*8+entry]) & mask
						out.L[2*p+1][lane] |= uint64(plane[base+p*8+4+entry]) & mask
					}
				}
			}
		}
	}
	scanPlane(outYpX, table[0:planeWords])
	scanPlane(outYmX, table[planeWords:2*planeWords])
	scanPlane(outT2d, table[2*planeWords:3*planeWords])

	for lane := range 4 {
		mask := -uint64(digits[lane] & 1)
		for k := range 10 {
			diff := (outYpX.L[k][lane] ^ outYmX.L[k][lane]) & mask
			outYpX.L[k][lane] ^= diff
			outYmX.L[k][lane] ^= diff
			neg := fe4xTwoPBias[k] - outT2d.L[k][lane]
			outT2d.L[k][lane] = (neg & mask) | (outT2d.L[k][lane] &^ mask)
		}
	}
	feCarry4xGeneric(outT2d)
}

func combAddAffine4xGeneric(X, Y, Z, T, qYpX, qYmX, qT2d *Fe4x) {
	var ypX, ymX, pp, mm, tt2d, z2, e, h, g, f Fe4x
	ypX.Add(Y, X)
	ymX.Sub(Y, X)
	pp.Mul(&ypX, qYpX)
	mm.Mul(&ymX, qYmX)
	tt2d.Mul(T, qT2d)
	z2.Add(Z, Z)
	e.Sub(&pp, &mm)
	h.Add(&pp, &mm)
	g.Add(&z2, &tt2d)
	f.Sub(&z2, &tt2d)
	X.Mul(&e, &f)
	Y.Mul(&h, &g)
	Z.Mul(&g, &f)
	T.Mul(&e, &h)
}
