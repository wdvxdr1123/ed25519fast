// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards25519

import (
	"github.com/wdvxdr1123/ed25519fast/internal/edwards25519/field"
	"encoding/binary"
	"math/bits"
	"sync"
)

// Signed odd-digit 4-column multi-comb for constant-time fixed-base scalar
// multiplication (Chapter 5 of anthropics/crypto-notes/000002-fast-p521-p384):
//
//   - Basepoint B is replaced by B/2 = [(l+1)/2]*B so K = 2k - l is always odd.
//   - u = k + (2^253 - 1 - l)/2 fits in 253 bits (0..252), with signs e_i = 2*u_i - 1 ∈ {-1, +1}.
//   - Bits 0..251 are split across 4 columns (one per AVX2 lane) and 9 tables of
//     7 teeth (64 affineCached entries per table, 16 VPSHUFB groups, ~69 KiB total).
//   - Bit 252 is a single precomputed affine point ±[2^252](B/2) added in constant time.

const (
	combTables    = 9
	combTeeth     = 7
	combEntries   = 1 << (combTeeth - 1) // 64
	combGroups    = combEntries / 4      // 16
)

type secretBaseComb struct {
	// Woven byte-plane tables for ScanAffine4x (VPSHUFB).
	tables [combTables][]uint32
	// Precomputed ±[2^252](B/2) as affineCached4x (Y+X, Y-X, 2, 2dXY) for bit 252.
	bit252Pos field.Fe4x
	bit252Neg field.Fe4x
	// Constant 2*d broadcast across all 4 lanes for projCached conversion.
	d2Four field.Fe4x
	// Constant 4 broadcast across all 4 lanes for initial Z.
	fourFour field.Fe4x
}

var baseCombPrecomp struct {
	comb     secretBaseComb
	initOnce sync.Once
}

// halfBasepoint returns B/2 = [(l+1)/2]*B.
func halfBasepoint() *Point {
	// (l + 1) / 2 in little-endian bytes:
	// h0 = 0x2c09318d2e7ae9f7, h1 = 0x0a6f7cef517bce6b, h2 = 0, h3 = 0x0800000000000000
	var b [32]byte
	binary.LittleEndian.PutUint64(b[0:8], 0x2c09318d2e7ae9f7)
	binary.LittleEndian.PutUint64(b[8:16], 0x0a6f7cef517bce6b)
	binary.LittleEndian.PutUint64(b[16:24], 0)
	binary.LittleEndian.PutUint64(b[24:32], 0x0800000000000000)
	var halfS Scalar
	if _, err := halfS.SetCanonicalBytes(b[:]); err != nil {
		panic("edwards25519: internal error: bad half scalar")
	}
	return new(Point).ScalarMult(&halfS, NewGeneratorPoint())
}

// buildAffineCombTable builds the 2^(t-1) affineCached entries for t teeth T[0..t-1]:
// entry[idx] = T[t-1] + sum_{i=0}^{t-2} (2*bit_i(idx) - 1) * T[i].
// Uses Montgomery batch inversion (one Invert for all 2^(t-1) entries!).
func buildAffineCombTable(teeth []Point) (ypX, ymX, t2d []field.Element) {
	t := len(teeth)
	n := 1 << (t - 1)
	pts := make([]Point, n)
	pts[0] = teeth[t-1]
	// Iteratively add/subtract each tooth T[i] for i = 0..t-2.
	for i := range t - 1 {
		step := 1 << i
		for idx := step - 1; idx >= 0; idx-- {
			var pos, neg Point
			pos.Add(&pts[idx], &teeth[i])
			neg.Subtract(&pts[idx], &teeth[i])
			pts[idx+step] = pos
			pts[idx] = neg
		}
	}

	// Batch invert all Z coordinates (Montgomery's trick: 1 Invert + 3n muls).
	prefix := make([]field.Element, n)
	prefix[0] = pts[0].z
	for i := 1; i < n; i++ {
		prefix[i].Multiply(&prefix[i-1], &pts[i].z)
	}
	var invAll field.Element
	invAll.Invert(&prefix[n-1])

	ypX = make([]field.Element, n)
	ymX = make([]field.Element, n)
	t2d = make([]field.Element, n)
	for i := n - 1; i >= 0; i-- {
		var invZ field.Element
		if i > 0 {
			invZ.Multiply(&invAll, &prefix[i-1])
			invAll.Multiply(&invAll, &pts[i].z)
		} else {
			invZ = invAll
		}
		var ax, ay, axy field.Element
		ax.Multiply(&pts[i].x, &invZ)
		ay.Multiply(&pts[i].y, &invZ)
		ypX[i].Add(&ay, &ax)
		ymX[i].Subtract(&ay, &ax)
		axy.Multiply(&ax, &ay)
		t2d[i].Multiply(&axy, d2)
	}
	return ypX, ymX, t2d
}

func getBaseComb() *secretBaseComb {
	baseCombPrecomp.initOnce.Do(func() {
		c := &baseCombPrecomp.comb

		// Generate all 63 teeth [2^(4*v)](B/2) for v = 0..62, plus [2^252](B/2).
		p := halfBasepoint()
		var teeth [combTables * combTeeth]Point
		for v := range len(teeth) {
			teeth[v] = *p
			// Advance by 2^4 = 16 (4 doublings)
			for range 4 {
				p.Add(p, p)
			}
		}
		// Now p == [2^252](B/2)!
		var b252 affineCached
		b252.FromP3(p)
		var feTwo field.Element
		feTwo.Add(feOne, feOne)
		var negT2d field.Element
		negT2d.Negate(&b252.T2d)
		c.bit252Pos.Pack4(&b252.YplusX, &b252.YminusX, &feTwo, &b252.T2d)
		c.bit252Neg.Pack4(&b252.YminusX, &b252.YplusX, &feTwo, &negT2d)

		c.d2Four.Pack4(d2, d2, d2, d2)
		var feFour field.Element
		feFour.Add(&feTwo, &feTwo)
		c.fourFour.Pack4(&feFour, &feFour, &feFour, &feFour)

		for m := range combTables {
			ypX, ymX, t2d := buildAffineCombTable(teeth[m*combTeeth : (m+1)*combTeeth])
			c.tables[m] = field.WeaveAffineTable(ypX, ymX, t2d)
		}
	})
	return &baseCombPrecomp.comb
}

// recodeComb253 computes u = k + (2^253 - 1 - l)/2 in 4 little-endian uint64 words
// and extracts the 9*4 comb digits plus the sign of bit 252 (all in constant time).
func recodeComb253(x *Scalar) (digits [combTables][4]uint16, sign252 uint64) {
	b := x.Bytes()
	k0 := binary.LittleEndian.Uint64(b[0:8])
	k1 := binary.LittleEndian.Uint64(b[8:16])
	k2 := binary.LittleEndian.Uint64(b[16:24])
	k3 := binary.LittleEndian.Uint64(b[24:32])

	// C = (2^253 - 1 - l) / 2
	const (
		c0 = 0xd3f6ce72d1851609
		c1 = 0xf5908310ae843194
		c2 = 0xffffffffffffffff
		c3 = 0x07ffffffffffffff
	)
	var u [4]uint64
	var carry uint64
	u[0], carry = bits.Add64(k0, c0, 0)
	u[1], carry = bits.Add64(k1, c1, carry)
	u[2], carry = bits.Add64(k2, c2, carry)
	u[3], _ = bits.Add64(k3, c3, carry)

	// Extract 7 teeth spaced 4 bits apart for each of the 9 tables and 4 columns.
	// Table m covers bits [28*m .. 28*m + 27] (28 consecutive bits!).
	// Extracting a 28-bit chunk w from u is just one 64-bit shift/OR per table!
	for m := range combTables {
		bitPos := uint(28 * m)
		wordIdx := bitPos / 64
		bitOff := bitPos % 64
		var w uint64
		if bitOff <= 64-28 {
			w = u[wordIdx] >> bitOff
		} else {
			w = (u[wordIdx] >> bitOff) | (u[wordIdx+1] << (64 - bitOff))
		}
		for j := range uint(4) {
			wj := w >> j
			// Gather bits 0, 4, 8, 12, 16, 20, 24 of wj
			b0 := wj & 1
			b1 := (wj >> 4) & 1
			b2 := (wj >> 8) & 1
			b3 := (wj >> 12) & 1
			b4 := (wj >> 16) & 1
			b5 := (wj >> 20) & 1
			b6 := (wj >> 24) & 1

			low6 := b0 | (b1 << 1) | (b2 << 2) | (b3 << 3) | (b4 << 4) | (b5 << 5)
			sign := b6 ^ 1
			idx := low6 ^ (-sign & 63)
			digits[m][j] = uint16((idx << 1) | sign)
		}
	}

	b252 := (u[3] >> 60) & 1
	sign252 = b252 ^ 1
	return digits, sign252
}

// transpose4x4Point transposes 4 vertical Fe4x arrays (v0..v3, each holding
// 4 lanes for 4 points) into 4 horizontal Fe4x points (p0..p3, where p_j holds
// (v0[j], v1[j], v2[j], v3[j])).
func transpose4x4Point(v0, v1, v2, v3 *field.Fe4x, p0, p1, p2, p3 *field.Fe4x) {
	for k := range 10 {
		p0.L[k] = [4]uint64{v0.L[k][0], v1.L[k][0], v2.L[k][0], v3.L[k][0]}
		p1.L[k] = [4]uint64{v0.L[k][1], v1.L[k][1], v2.L[k][1], v3.L[k][1]}
		p2.L[k] = [4]uint64{v0.L[k][2], v1.L[k][2], v2.L[k][2], v3.L[k][2]}
		p3.L[k] = [4]uint64{v0.L[k][3], v1.L[k][3], v2.L[k][3], v3.L[k][3]}
	}
}

// scalarBaseMultComb computes v = x * B in constant time using the 4-column
// signed odd-digit multi-comb and batched VPSHUFB table scans.
func (v *Point) scalarBaseMultComb(x *Scalar) *Point {
	c := getBaseComb()
	digits, sign252 := recodeComb253(x)

	var X, Y, Z, T field.Fe4x
	var qYpX, qYmX, qT2d field.Fe4x

	// Table 0: scan and initialize 4 column accumulators directly in 1 Mul4x:
	//   dx = YpX - YmX = 2x, dy = YpX + YmX = 2y
	//   X = 2*dx = 4x, Y = 2*dy = 4y, Z = 4, T = dx*dy = 4xy
	field.ScanAffine4x(&qYpX, &qYmX, &qT2d, c.tables[0], combGroups, &digits[0])
	var dx, dy field.Fe4x
	dx.Sub(&qYpX, &qYmX)
	dy.Add(&qYpX, &qYmX)
	X.Add(&dx, &dx)
	Y.Add(&dy, &dy)
	Z = c.fourFour
	T.Mul(&dx, &dy)

	// Tables 1..8: batched VPSHUFB scan + 4-lane parallel AddAffine.
	for m := 1; m < combTables; m++ {
		field.ScanAffine4x(&qYpX, &qYmX, &qT2d, c.tables[m], combGroups, &digits[m])
		field.CombAddAffine4x(&X, &Y, &Z, &T, &qYpX, &qYmX, &qT2d)
	}

	// Convert all 4 columns to projCached (Y+X, Y-X, 2Z, 2dT) in parallel (1 Mul4x!),
	// while extracting column 3 as extended point R = (X3, Y3, Z3, T3).
	var cYpX, cYmX, cZ2, cT2d field.Fe4x
	cYpX.Add(&Y, &X)
	cYmX.Sub(&Y, &X)
	cZ2.Add(&Z, &Z)
	cT2d.Mul(&T, &c.d2Four)

	var R, C0, C1, C2 field.Fe4x
	for k := range 10 {
		C0.L[k] = [4]uint64{cYpX.L[k][0], cYmX.L[k][0], cZ2.L[k][0], cT2d.L[k][0]}
		C1.L[k] = [4]uint64{cYpX.L[k][1], cYmX.L[k][1], cZ2.L[k][1], cT2d.L[k][1]}
		C2.L[k] = [4]uint64{cYpX.L[k][2], cYmX.L[k][2], cZ2.L[k][2], cT2d.L[k][2]}
		R.L[k] = [4]uint64{X.L[k][3], Y.L[k][3], Z.L[k][3], T.L[k][3]}
	}

	// Final combination: R = 8*C3 + 4*C2 + 2*C1 + C0 ± [2^252](B/2)
	field.PointDoubleN4x(&R, 1)
	field.PointAdd4x(&R, &R, &C2)
	field.PointDoubleN4x(&R, 1)
	field.PointAdd4x(&R, &R, &C1)
	field.PointDoubleN4x(&R, 1)
	field.PointAdd4x(&R, &R, &C0)

	// Constant-time select ±[2^252](B/2) and add to R.
	var b252 field.Fe4x
	mask := -sign252
	for k := range 10 {
		for l := range 4 {
			b252.L[k][l] = (c.bit252Neg.L[k][l] & mask) | (c.bit252Pos.L[k][l] &^ mask)
		}
	}
	field.PointAdd4x(&R, &R, &b252)

	R.Unpack4(&v.x, &v.y, &v.z, &v.t)
	return v
}
