// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package field

import "math/bits"

// Constant-time field inversion modulo p = 2^255 - 19 using Bernstein-Yang
// divsteps (Chapter 7 of anthropics/crypto-notes/000002-fast-p521-p384):
//   - On amd64 with AVX2+BMI1+BMI2: period-three public-sign divsteps
//     interleaved with 4-lane AVX2 updates on 10 limbs of 30 bits (29 passes * 24 = 696 >= 673 steps).
//   - Portable fallback: Go stdlib Fermat addition-chain inversion.

const (
	// pInv64 = -1/p mod 2^64 = 1/19 mod 2^64 (since p = 2^255 - 19 ≡ -19 mod 2^64).
	pInv64 uint64 = 0x86bca1af286bca1b
	mask30 uint64 = (1 << 30) - 1
)

// division30 holds the 4-lane AVX2 inversion state (f, g, d, e) in 10 limbs of 30 bits.
// Field offsets are fixed and referenced by invert_avx2_amd64.s:
//
//	below:  offset 0   (32 bytes)
//	x:      offset 32  (320 bytes: 9 value limbs + 1 sign limb)
//	m:      offset 352 (320 bytes: p in lanes 2,3; 0 in lanes 0,1)
//	matrix: offset 672 (64 bytes: diagonal (u,r,u,r), across (v,q,v,q), scaled by 64)
//	inv:    offset 736 (32 bytes: (0, 0, pInv64, pInv64))
type division30 struct {
	below  [4]uint64
	x      [10][4]uint64
	m      [10][4]uint64
	matrix [2][4]uint64
	inv    [4]uint64
}

var initialDivision30 = func() division30 {
	var s division30
	pLimbs := [10]uint64{
		(1 << 30) - 19,
		mask30, mask30, mask30, mask30, mask30, mask30, mask30,
		(1 << 15) - 1,
		0,
	}
	for i := range 10 {
		s.x[i][0] = pLimbs[i] // laneF = p
		s.m[i][2] = pLimbs[i] // laneD modulus = p
		s.m[i][3] = pLimbs[i] // laneE modulus = p
	}
	s.x[0][3] = 128
	s.matrix[0] = [4]uint64{1 << 30, 1 << 30, 1 << 30, 1 << 30}
	s.inv = [4]uint64{0, 0, pInv64, pInv64}
	return s
}()

func setLaneG30(s *division30, z *Element) {
	l0, l1, l2, l3, l4 := z.l0, z.l1, z.l2, z.l3, z.l4
	s.x[0][1] = l0 & mask30
	s.x[1][1] = ((l0 >> 30) | (l1 << 21)) & mask30
	s.x[2][1] = (l1 >> 9) & mask30
	s.x[3][1] = ((l1 >> 39) | (l2 << 12)) & mask30
	s.x[4][1] = (l2 >> 18) & mask30
	s.x[5][1] = ((l2 >> 48) | (l3 << 3)) & mask30
	s.x[6][1] = ((l3 >> 27) | (l4 << 24)) & mask30
	s.x[7][1] = (l4 >> 6) & mask30
	s.x[8][1] = (l4 >> 36) & mask30
	s.x[9][1] = 0
}

func extractLaneD30(v *Element, s *division30) {
	d0, d1, d2 := s.x[0][2], s.x[1][2], s.x[2][2]
	d3, d4, d5 := s.x[3][2], s.x[4][2], s.x[5][2]
	d6, d7, d8 := s.x[6][2], s.x[7][2], s.x[8][2]

	top := d8 >> 15
	v.l0 = ((d0 | (d1 << 30)) & maskLow51Bits) + 19*top
	v.l1 = ((d1 >> 21) | (d2 << 9) | (d3 << 39)) & maskLow51Bits
	v.l2 = ((d3 >> 12) | (d4 << 18) | (d5 << 48)) & maskLow51Bits
	v.l3 = ((d5 >> 3) | (d6 << 27)) & maskLow51Bits
	v.l4 = ((d6 >> 24) | (d7 << 6) | (d8 << 36)) & maskLow51Bits
}

// inv2pow64[j] = 2^(-64*j) mod p for j = 0..15, used by feInvertPublicBGCD.
var inv2pow64 = func() [16]Element {
	var tbl [16]Element
	tbl[0].One()
	// 2^-1 mod p = (p + 1) / 2 = 2^254 - 9
	inv2 := Element{
		l0: maskLow51Bits - 9,
		l1: maskLow51Bits,
		l2: maskLow51Bits,
		l3: maskLow51Bits,
		l4: (1 << 50) - 1,
	}
	// inv2pow64[1] = (2^-1)^64 = inv2^(2^6)
	tbl[1] = inv2
	for range 6 {
		tbl[1].Square(&tbl[1])
	}
	for j := 2; j < len(tbl); j++ {
		tbl[j].Multiply(&tbl[j-1], &tbl[1])
	}
	return tbl
}()

// InvertPublic sets v = 1/z mod p for PUBLIC inputs only (variable-time binary
// GCD on amd64). Never call on secret inputs.
func (v *Element) InvertPublic(z *Element) *Element {
	feInvertPublic(v, z)
	return v
}

// finishPublic30 normalizes the signed 30-bit cofactor lane d (|d| < 64*p)
// directly in scalar arithmetic, negating if f < 0 and dividing by 128 mod p.
func finishPublic30(v *Element, s *division30) {
	d0, d1, d2 := s.x[0][2], s.x[1][2], s.x[2][2]
	d3, d4, d5 := s.x[3][2], s.x[4][2], s.x[5][2]
	d6, d7, d8 := s.x[6][2], s.x[7][2], s.x[8][2]
	d9 := s.x[9][2]

	w0 := d0 | (d1 << 30) | (d2 << 60)
	w1 := (d2 >> 4) | (d3 << 26) | (d4 << 56)
	w2 := (d4 >> 8) | (d5 << 22) | (d6 << 52)
	w3 := (d6 >> 12) | (d7 << 18) | (d8 << 48)
	w4 := (d8 >> 16) + (d9 << 14)

	if s.x[0][0]&2 != 0 {
		var b uint64
		w0, b = bits.Sub64(0, w0, 0)
		w1, b = bits.Sub64(0, w1, b)
		w2, b = bits.Sub64(0, w2, b)
		w3, b = bits.Sub64(0, w3, b)
		w4, _ = bits.Sub64(0, w4, b)
	}

	j := ((w0*pInv64 - 64) & 127) + 64
	var c uint64
	w0, c = bits.Sub64(w0, 19*j, 0)
	w1, c = bits.Sub64(w1, 0, c)
	w2, c = bits.Sub64(w2, 0, c)
	w3, c = bits.Sub64(w3, 0, c)
	w4, _ = bits.Sub64(w4, 0, c)

	w3, c = bits.Add64(w3, j<<63, 0)
	w4, _ = bits.Add64(w4, j>>1, c)

	r0 := (w0 >> 7) | (w1 << 57)
	r1 := (w1 >> 7) | (w2 << 57)
	r2 := (w2 >> 7) | (w3 << 57)
	r3 := (w3 >> 7) | (w4 << 57)

	top := r3 >> 63
	v.l0 = (r0 & maskLow51Bits) + 19*top
	v.l1 = ((r0 >> 51) | (r1 << 13)) & maskLow51Bits
	v.l2 = ((r1 >> 38) | (r2 << 26)) & maskLow51Bits
	v.l3 = ((r2 >> 25) | (r3 << 39)) & maskLow51Bits
	v.l4 = (r3 >> 12) & maskLow51Bits
}

// invertFermat is the Go stdlib Fermat addition-chain inversion, used as
// portable fallback on !amd64 / purego builds and as reference in tests.
func (v *Element) invertFermat(z *Element) *Element {
	var z11, t0, t1, t2, t Element

	t1.Square(z)
	t.Square(&t1)
	t.Square(&t)
	t2.Multiply(&t, z)
	z11.Multiply(&t2, &t1)
	t.Square(&z11)
	t0.Multiply(&t, &t2)

	t.SquareN(&t0, 5)
	t2.Multiply(&t, &t0)

	t.SquareN(&t2, 5)
	t0.Multiply(&t, &t0)

	t.SquareN(&t0, 15)
	t1.Multiply(&t, &t0)

	t.SquareN(&t1, 30)
	t0.Multiply(&t, &t1)

	t.SquareN(&t0, 60)
	t1.Multiply(&t, &t0)

	t.SquareN(&t1, 120)
	t.Multiply(&t, &t1)

	t.SquareN(&t, 10)
	t.Multiply(&t, &t2)

	t.SquareN(&t, 5)

	return v.Multiply(&t, &z11)
}
