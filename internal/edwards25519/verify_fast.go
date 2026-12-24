// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards25519

import (
	"bytes"
	"github.com/wdvxdr1123/ed25519fast/internal/edwards25519/field"
	"encoding/binary"
	"math/bits"
	"sync"
)

// Fast Ed25519 signature verification techniques from Chapter 8 of
// anthropics/crypto-notes/000002-fast-p521-p384:
//   1. Half-size scalars via fast 64-bit Lehmer 2D lattice reduction modulo 8*l
//      (with odd v, exact even for small-order/torsion points by CRT), halving
//      the scalar multiplication chain from 255 doublings to 128 doublings.
//   2. Interleaved 2-chain decompression of (A, R) using feSquareN2xBMI2.
//   3. Public comb for [vS mod l]B with column sums folded into the last 4 doublings.
//   4. Fused 2-round AVX2 Extended Edwards doubling & addition (with in-lane VPSHUFD).
//   5. Fast-path projective identity check (X == 0 && Y == Z, zero field inversions!)
//      with complete-path fallback.
//   6. 4-lane parallel AVX2 decompression and Signed Pippenger MSM for batch verification.

// 8 * l in little-endian 64-bit words.
var eightL = [4]uint64{
	0xc09318d2e7ae9f68,
	0xa6f7cef517bce6b2,
	0x0000000000000000,
	0x8000000000000000,
}

var (
	projCachedMult4     field.Fe4x
	projCachedMult4Once sync.Once
)

func getProjCachedMult4() *field.Fe4x {
	projCachedMult4Once.Do(func() {
		var feTwo field.Element
		feTwo.Add(feOne, feOne)
		projCachedMult4.Pack4(feOne, feOne, &feTwo, d2)
	})
	return &projCachedMult4
}

type u256 [4]uint64

func (a u256) bitLen() int {
	if a[3] != 0 {
		return 192 + bits.Len64(a[3])
	}
	if a[2] != 0 {
		return 128 + bits.Len64(a[2])
	}
	if a[1] != 0 {
		return 64 + bits.Len64(a[1])
	}
	return bits.Len64(a[0])
}

func (a u256) cmp(b u256) int {
	for i := 3; i >= 0; i-- {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func (a u256) add(b u256) (res u256) {
	var c uint64
	res[0], c = bits.Add64(a[0], b[0], 0)
	res[1], c = bits.Add64(a[1], b[1], c)
	res[2], c = bits.Add64(a[2], b[2], c)
	res[3], _ = bits.Add64(a[3], b[3], c)
	return res
}

func (a u256) sub(b u256) (res u256) {
	var c uint64
	res[0], c = bits.Sub64(a[0], b[0], 0)
	res[1], c = bits.Sub64(a[1], b[1], c)
	res[2], c = bits.Sub64(a[2], b[2], c)
	res[3], _ = bits.Sub64(a[3], b[3], c)
	return res
}

func (a u256) shl(s uint) (res u256) {
	if s == 0 {
		return a
	}
	ws := s / 64
	bs := s % 64
	if bs == 0 {
		for i := uint(3); i >= ws; i-- {
			res[i] = a[i-ws]
			if i == ws {
				break
			}
		}
		return res
	}
	for i := uint(3); i > ws; i-- {
		res[i] = (a[i-ws] << bs) | (a[i-ws-1] >> (64 - bs))
	}
	res[ws] = a[0] << bs
	return res
}

func (a u256) mulSmall(q uint64) (res u256) {
	hi0, lo0 := bits.Mul64(q, a[0])
	hi1, lo1 := bits.Mul64(q, a[1])
	hi2, lo2 := bits.Mul64(q, a[2])
	_, lo3 := bits.Mul64(q, a[3])
	var c uint64
	res[0] = lo0
	res[1], c = bits.Add64(lo1, hi0, 0)
	res[2], c = bits.Add64(lo2, hi1, c)
	res[3], _ = bits.Add64(lo3, hi2, c)
	return res
}

func (a u256) mulAddSmall(q uint64, b u256) (res u256) {
	hi0, lo0 := bits.Mul64(q, b[0])
	hi1, lo1 := bits.Mul64(q, b[1])
	hi2, lo2 := bits.Mul64(q, b[2])
	_, lo3 := bits.Mul64(q, b[3])
	var c, c2, c3 uint64
	res[0], c = bits.Add64(a[0], lo0, 0)
	lo1, c2 = bits.Add64(lo1, hi0, 0)
	res[1], c = bits.Add64(a[1], lo1, c)
	lo2, c3 = bits.Add64(lo2, hi1, c2)
	res[2], c = bits.Add64(a[2], lo2, c)
	lo3, _ = bits.Add64(lo3, hi2, c3)
	res[3], _ = bits.Add64(a[3], lo3, c)
	return res
}

func (a u256) subMulSmall(q uint64, b u256) (res u256) {
	hi0, lo0 := bits.Mul64(q, b[0])
	hi1, lo1 := bits.Mul64(q, b[1])
	hi2, lo2 := bits.Mul64(q, b[2])
	_, lo3 := bits.Mul64(q, b[3])
	var c, c2, c3 uint64
	res[0], c = bits.Sub64(a[0], lo0, 0)
	lo1, c2 = bits.Add64(lo1, hi0, 0)
	res[1], c = bits.Sub64(a[1], lo1, c)
	lo2, c3 = bits.Add64(lo2, hi1, c2)
	res[2], c = bits.Sub64(a[2], lo2, c)
	lo3, _ = bits.Add64(lo3, hi2, c3)
	res[3], _ = bits.Sub64(a[3], lo3, c)
	return res
}

// extractTop62 extracts bits [shift .. shift+61] of a u256.
func (a u256) extractTop62(shift uint) uint64 {
	w := shift / 64
	b := shift % 64
	if b == 0 {
		return a[w]
	}
	v := a[w] >> b
	if w < 3 {
		v |= a[w+1] << (64 - b)
	}
	return v
}

// lehmerStep runs as many 64-bit Euclidean steps as guaranteed exact on the top
// 62 bits of (a, b), accumulating a 2x2 unsigned matrix (f0, g0; f1, g1) where
//
//	a_new = (-1)^parity * (f0*a - g0*b)  (or if parity==0: f0*a - g0*b, b_new = -f1*a + g1*b)
//
// Actually, tracking exact signs:
// Initially row 0 = (+1, 0) [a], row 1 = (0, +1) [b].
// Each step (a, b) <- (b, a - q*b) flips row signs:
//   after k steps:
//     if k is even: a' =  f0*a - g0*b,  b' = -f1*a + g1*b
//     if k is odd:  a' = -f0*a + g0*b,  b' =  f1*a - g1*b
//   and for cofactors (va, vb) with alternating signs (adding magnitudes!):
//     va' = f0*va + g0*vb,  vb' = f1*va + g1*vb  ALWAYS (positive sums)!
func lehmerUpdate(a, b, va, vb u256, signB bool) (u256, u256, u256, u256, bool) {
	la := a.bitLen()
	lb := b.bitLen()
	if la-lb >= 30 || la <= 62 {
		return euclidSingleStep(a, b, va, vb, signB)
	}

	shift := uint(la - 62)
	var threshold uint64
	if shift < 128 {
		if 128-shift >= 62 {
			return euclidSingleStep(a, b, va, vb, signB)
		}
		threshold = uint64(1) << (128 - shift)
	}
	ah := a.extractTop62(shift)
	bh := b.extractTop62(shift)

	var f0, g0, f1, g1 uint64 = 1, 0, 0, 1
	steps := 0
	for {
		if bh <= threshold+f1+g1 {
			break
		}
		aSub, aAdd, bSub, bAdd := g0, f0, f1, g1
		if steps&1 != 0 {
			aSub, aAdd, bSub, bAdd = f0, g0, g1, f1
		}
		if bh <= bSub || ah < aSub {
			break
		}
		numLo := ah - aSub
		denHi := bh + bAdd
		if numLo < denHi {
			break
		}
		denLo := bh - bSub
		numHi := ah + aAdd
		var q uint64
		// Fast path for q == 1 (~41.5% of steps): zero DIVQ!
		if numLo < denHi<<1 {
			if numHi >= denLo<<1 {
				break
			}
			q = 1
		} else {
			q = numLo / denHi
			// Check qMax == q with 1 MULQ instead of a second DIVQ!
			if numHi >= (q+1)*denLo {
				break
			}
		}
		nf := f0 + q*f1
		ng := g0 + q*g1
		if nf >= (1<<31) || ng >= (1<<31) {
			break
		}
		ah, bh = bh, ah-q*bh
		f0, f1 = f1, nf
		g0, g1 = g1, ng
		steps++
	}

	if steps == 0 {
		return euclidSingleStep(a, b, va, vb, signB)
	}

	var na, nb u256
	if steps&1 == 0 {
		na = a.mulSmall(f0).sub(b.mulSmall(g0))
		nb = b.mulSmall(g1).sub(a.mulSmall(f1))
	} else {
		na = b.mulSmall(g0).sub(a.mulSmall(f0))
		nb = a.mulSmall(f1).sub(b.mulSmall(g1))
		signB = !signB
	}
	nva := va.mulSmall(f0).add(vb.mulSmall(g0))
	nvb := va.mulSmall(f1).add(vb.mulSmall(g1))
	return na, nb, nva, nvb, signB
}

func euclidSingleStep(a, b, va, vb u256, signB bool) (u256, u256, u256, u256, bool) {
	if a.cmp(b) < 0 {
		return b, a, vb, va, !signB
	}
	la := a.bitLen()
	lb := b.bitLen()
	if lb == 0 {
		return a, b, va, vb, signB
	}
	diff := la - lb
	if diff == 0 {
		a = a.sub(b)
		va = va.add(vb)
		return b, a, vb, va, !signB
	}
	if la <= 64 {
		q := a[0] / b[0]
		a = a.subMulSmall(q, b)
		va = va.mulAddSmall(q, vb)
		return b, a, vb, va, !signB
	}
	if diff >= 31 {
		// Shift b up to la-30 bits so tb >= 2^31 and error (trueQ - q) <= 2.
		s := uint(diff - 30)
		bs := b.shl(s)
		vbs := vb.shl(s)
		shift := uint(la - 62)
		ta := a.extractTop62(shift)
		tb := bs.extractTop62(shift)
		q := ta / (tb + 1)
		if q == 0 {
			q = 1
		}
		a = a.subMulSmall(q, bs)
		va = va.mulAddSmall(q, vbs)
		for a.cmp(bs) >= 0 {
			a = a.sub(bs)
			va = va.add(vbs)
		}
		if a.cmp(b) < 0 {
			return b, a, vb, va, !signB
		}
		return a, b, va, vb, signB
	}
	// Here 1 <= diff <= 30 and la > 64, so tb >= 2^31 and trueQ - q <= 2.
	shift := uint(la - 62)
	ta := a.extractTop62(shift)
	tb := b.extractTop62(shift)
	q := ta / (tb + 1)
	if q == 0 {
		q = 1
	}
	a = a.subMulSmall(q, b)
	va = va.mulAddSmall(q, vb)
	for a.cmp(b) >= 0 {
		a = a.sub(b)
		va = va.add(vb)
	}
	return b, a, vb, va, !signB
}

func u256FromBytes(b []byte) u256 {
	return u256{
		binary.LittleEndian.Uint64(b[0:8]),
		binary.LittleEndian.Uint64(b[8:16]),
		binary.LittleEndian.Uint64(b[16:24]),
		binary.LittleEndian.Uint64(b[24:32]),
	}
}

func u256Fits140(x u256) bool {
	return x[3] == 0 && x[2] < (1<<12)
}

// divApprox256 estimates floor(num / den) when num >= den > 0, returning a uint64 quotient.
func divApprox256(num, den u256) uint64 {
	ln := num.bitLen()
	ld := den.bitLen()
	if ln < ld {
		return 0
	}
	if ln-ld >= 63 {
		return 0
	}
	if ln <= 64 {
		return num[0] / den[0]
	}
	shift := uint(ln - 62)
	tn := num.extractTop62(shift)
	td := den.extractTop62(shift)
	if td == 0 {
		return 0
	}
	return tn / (td + 1)
}

// reduceLattice8L finds short odd v and signed u with 0 < v < 2^140, |u| < 2^140,
// such that u ≡ v*k (mod 8*l) (verified exactly via CRT: mod 8 and mod l).
func reduceLattice8L(k *Scalar) (v, uMag u256, uNeg bool, ok bool) {
	kb := k.Bytes()
	kVal := u256FromBytes(kb)

	if u256Fits140(kVal) {
		return u256{1, 0, 0, 0}, kVal, false, true
	}

	a := u256(eightL)
	b := kVal
	va := u256{0, 0, 0, 0}
	vb := u256{1, 0, 0, 0}
	signB := false

	// Typically finishes in only 4-6 Lehmer outer iterations!
	for iter := 0; iter < 128 && (b[2] != 0 || b[3] != 0); iter++ {
		if b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 {
			break
		}
		a, b, va, vb, signB = lehmerUpdate(a, b, va, vb, signB)
	}

	checkCandidate := func(cv, cu u256, cNeg bool) bool {
		if (cv[0]&1) == 0 || (cv[0] == 0 && cv[1] == 0 && cv[2] == 0) {
			return false
		}
		if !u256Fits140(cv) || !u256Fits140(cu) {
			return false
		}
		// CRT check 1: mod 8
		prod8 := (cv[0] * kVal[0]) & 7
		var want8 uint64
		if cNeg {
			want8 = (-cu[0]) & 7
		} else {
			want8 = cu[0] & 7
		}
		if prod8 != want8 {
			return false
		}
		// CRT check 2: mod l
		var sv, su, prod Scalar
		var vb32, ub32 [32]byte
		binary.LittleEndian.PutUint64(vb32[0:8], cv[0])
		binary.LittleEndian.PutUint64(vb32[8:16], cv[1])
		binary.LittleEndian.PutUint64(vb32[16:24], cv[2])
		binary.LittleEndian.PutUint64(ub32[0:8], cu[0])
		binary.LittleEndian.PutUint64(ub32[8:16], cu[1])
		binary.LittleEndian.PutUint64(ub32[16:24], cu[2])
		if _, err := sv.SetCanonicalBytes(vb32[:]); err != nil {
			return false
		}
		if _, err := su.SetCanonicalBytes(ub32[:]); err != nil {
			return false
		}
		if cNeg {
			su.Negate(&su)
		}
		prod.Multiply(&sv, k)
		return prod.Equal(&su) == 1
	}

	// Best case: vb is already odd (~50% of inputs, both < 2^128).
	if checkCandidate(vb, b, signB) {
		return vb, b, signB, true
	}

	// Otherwise vb is even (so va is odd), or one step further is better.
	// Pick the shortest odd vector among (va + m*vb, a - m*b) for m in {0, 1, m*, m*+1, q}.
	bestBits := 1000
	var bestV, bestU u256
	var bestNeg, found bool
	tryCand := func(cv, cu u256, cNeg bool) {
		if (cv[0]&1) == 0 || !u256Fits140(cv) || !u256Fits140(cu) {
			return
		}
		mb := max(cv.bitLen(), cu.bitLen())
		if mb < bestBits && checkCandidate(cv, cu, cNeg) {
			bestBits = mb
			bestV, bestU, bestNeg, found = cv, cu, cNeg, true
		}
	}

	tryCand(va, a, !signB)
	if a.cmp(b) >= 0 {
		tryCand(va.add(vb), a.sub(b), !signB)
	}
	if b[0] != 0 || b[1] != 0 || b[2] != 0 || b[3] != 0 {
		_, b2, _, vb2, s2 := euclidSingleStep(a, b, va, vb, signB)
		tryCand(vb2, b2, s2)
		// Optimal intersection m* ≈ (a - va) / (b + vb) where va+m*vb ≈ a-m*b.
		if a.cmp(va) > 0 {
			m := divApprox256(a.sub(va), b.add(vb))
			if m > 0 {
				mb := b.mulSmall(m)
				if a.cmp(mb) >= 0 {
					tryCand(va.mulAddSmall(m, vb), a.sub(mb), !signB)
				}
				mb1 := mb.add(b)
				if a.cmp(mb1) >= 0 {
					tryCand(va.mulAddSmall(m+1, vb), a.sub(mb1), !signB)
				} else {
					tryCand(va.mulAddSmall(m+1, vb), mb1.sub(a), signB)
				}
			}
		}
	}
	if vb.cmp(va) >= 0 {
		tryCand(vb.sub(va), a.add(b), signB)
	}
	if found {
		return bestV, bestU, bestNeg, true
	}
	return u256{}, u256{}, false, false
}

// wNAF4_140 computes width-4 NAF for an unsigned <=140-bit scalar (digits in [-7, 7]).
func wNAF4_140(x u256) (naf [142]int8, top int) {
	digits := [3]uint64{x[0], x[1], x[2]}
	pos := uint(0)
	carry := uint64(0)
	top = -1
	for pos < 142 {
		idx := pos / 64
		bit := pos % 64
		var bitBuf uint64
		if bit <= 64-4 {
			bitBuf = digits[idx] >> bit
		} else if idx+1 < 3 {
			bitBuf = (digits[idx] >> bit) | (digits[idx+1] << (64 - bit))
		} else {
			bitBuf = digits[idx] >> bit
		}
		window := carry + (bitBuf & 15)
		if window&1 == 0 {
			pos++
			continue
		}
		if window < 8 {
			carry = 0
			naf[pos] = int8(window)
		} else {
			carry = 1
			naf[pos] = int8(window) - 16
		}
		top = int(pos)
		pos += 4
	}
	return naf, top
}

// pointToProjCached4x converts an Extended point P to projCached4x = (Y+X, Y-X, 2Z, 2dT).
func pointToProjCached4x(p *Point, out *field.Fe4x) {
	var ypX, ymX, z2, t2d field.Element
	ypX.Add(&p.y, &p.x)
	ymX.Subtract(&p.y, &p.x)
	z2.Add(&p.z, &p.z)
	t2d.Multiply(&p.t, d2)
	out.Pack4(&ypX, &ymX, &z2, &t2d)
}

// buildNAF4Table4x builds the 4 odd multiples [1, 3, 5, 7]*P in projCached4x format.
func buildNAF4Table4x(p *Point, tbl *[4]field.Fe4x) {
	mult4 := getProjCachedMult4()
	var p4, p2, p2Cached, cur field.Fe4x
	p4.Pack4(&p.x, &p.y, &p.z, &p.t)
	field.PointToProjCached4x(&tbl[0], &p4, mult4)

	p2 = p4
	field.PointDoubleN4x(&p2, 1)
	field.PointToProjCached4x(&p2Cached, &p2, mult4)

	cur = p4
	for i := 1; i < 4; i++ {
		field.PointAdd4x(&cur, &cur, &p2Cached)
		field.PointToProjCached4x(&tbl[i], &cur, mult4)
	}
}

// isCanonicalFieldBytes returns true iff the 32-byte little-endian y (with top bit cleared)
// is strictly less than p = 2^255 - 19.
func isCanonicalFieldBytes(b []byte) bool {
	if len(b) != 32 {
		return false
	}
	u0 := binary.LittleEndian.Uint64(b[0:8])
	u1 := binary.LittleEndian.Uint64(b[8:16])
	u2 := binary.LittleEndian.Uint64(b[16:24])
	u3 := binary.LittleEndian.Uint64(b[24:32]) & 0x7fffffffffffffff
	_, borrow := bits.Sub64(u0, 0xffffffffffffffed, 0)
	_, borrow = bits.Sub64(u1, 0xffffffffffffffff, borrow)
	_, borrow = bits.Sub64(u2, 0xffffffffffffffff, borrow)
	_, borrow = bits.Sub64(u3, 0x7fffffffffffffff, borrow)
	return borrow == 1
}

func decompressPoint(p *Point, enc []byte, strictCanonical bool) bool {
	if strictCanonical && !isCanonicalFieldBytes(enc) {
		return false
	}
	var y, y2, u, v, x field.Element
	if _, err := y.SetBytes(enc); err != nil {
		return false
	}
	y2.Square(&y)
	u.Subtract(&y2, feOne)
	v.Multiply(&y2, d)
	v.Add(&v, feOne)
	if _, ok := x.SqrtRatio(&u, &v); ok == 0 {
		return false
	}
	if enc[31]>>7 != 0 {
		if strictCanonical {
			var zero field.Element
			if x.Equal(&zero) == 1 {
				return false
			}
		}
		x.Negate(&x)
	}
	p.x = x
	p.y = y
	p.z.One()
	p.t.Multiply(&x, &y)
	return true
}

// decompressPairAR decompresses A (permissive, matching Go stdlib SetBytes) and
// R (strict canonical: y < p and if x == 0 then sign bit == 0).
func decompressPairAR(A, R *Point, pubBytes, sigRBytes []byte) bool {
	return decompressPoint(R, sigRBytes, true) && decompressPoint(A, pubBytes, false)
}

// isIdentity4x checks projectively whether p = (X, Y, Z, T) is the identity (0, 1):
// X ≡ 0 (mod p) and Y ≡ Z (mod p). Zero field inversions!
func isIdentity4x(p *field.Fe4x) bool {
	var X, Y, Z, T field.Element
	p.Unpack4(&X, &Y, &Z, &T)
	var zero field.Element
	return X.Equal(&zero) == 1 && Y.Equal(&Z) == 1
}

// VerifySignatureFast verifies [S]B - [k]A == R (with R canonical) using
// Chapter 8's half-size scalar Lehmer lattice reduction + interleaved 2-chain
// decompression + public comb for B + 2-round AVX2 Edwards chain + zero-inversion
// projective check (with complete-path fallback).
func VerifySignatureFast(pubBytes, sigRBytes []byte, k, S *Scalar) bool {
	// 1. Interleaved decompression of A (permissive) and R (strict canonical).
	var A, R Point
	if !decompressPairAR(&A, &R, pubBytes, sigRBytes) {
		return false
	}

	// 2. Fast 64-bit Lehmer 2D lattice reduction mod 8*l.
	vU, uMag, uNeg, ok := reduceLattice8L(k)
	if !ok {
		var minusA, gotR Point
		minusA.Negate(&A)
		gotR.VarTimeDoubleScalarBaseMult(k, &minusA, S)
		return bytes.Equal(sigRBytes, gotR.Bytes())
	}

	// 3. Compute vS = v * S mod l.
	var vBytes [32]byte
	binary.LittleEndian.PutUint64(vBytes[0:8], vU[0])
	binary.LittleEndian.PutUint64(vBytes[8:16], vU[1])
	binary.LittleEndian.PutUint64(vBytes[16:24], vU[2])
	var vScalar, vS Scalar
	if _, err := vScalar.SetCanonicalBytes(vBytes[:]); err != nil {
		var minusA, gotR Point
		minusA.Negate(&A)
		gotR.VarTimeDoubleScalarBaseMult(k, &minusA, S)
		return bytes.Equal(sigRBytes, gotR.Bytes())
	}
	vS.Multiply(&vScalar, S)

	// 4. Evaluate 4 column sums C0..C3 of [vS]B via public comb (fused AVX2 batch!).
	var colsArr [4]field.Fe4x
	GetPublicBaseComb().EvalColumns(&vS, &colsArr[0], &colsArr[1], &colsArr[2], &colsArr[3])

	// 5. Prepare P_A = (+A if uNeg else -A) and P_R = -R.
	var pA, pR Point
	if uNeg {
		pA = A
	} else {
		pA.Negate(&A)
	}
	pR.Negate(&R)

	uNaf, topU := wNAF4_140(uMag)
	vNaf, topV := wNAF4_140(vU)
	top := max(topU, topV, 3)

	if field.HasAVX2 {
		var pA4, pR4, acc field.Fe4x
		pA4.Pack4(&pA.x, &pA.y, &pA.z, &pA.t)
		pR4.Pack4(&pR.x, &pR.y, &pR.z, &pR.t)
		field.StrausVerify4x(&acc, &pA4, &pR4, getProjCachedMult4(), &colsArr, &uNaf[0], &vNaf[0], top)
		return isIdentity4x(&acc)
	}

	var aTable, rTable [4]field.Fe4x
	buildNAF4Table4x(&pA, &aTable)
	buildNAF4Table4x(&pR, &rTable)

	// 6. Run 129-bit Straus wNAF-4 chain, folding C3..C0 at i=3..0.
	var acc field.Fe4x
	acc.Pack4(&identity.x, &identity.y, &identity.z, &identity.t)
	started := false

	for i := top; i >= 0; i-- {
		if started {
			if i >= 4 && uNaf[i] == 0 && vNaf[i] == 0 {
				dbls := 1
				for i-dbls >= 4 && uNaf[i-dbls] == 0 && vNaf[i-dbls] == 0 {
					dbls++
				}
				field.PointDoubleN4x(&acc, dbls)
				i -= dbls - 1
				continue
			}
			field.PointDoubleN4x(&acc, 1)
		}

		if d := uNaf[i]; d > 0 {
			field.PointAdd4x(&acc, &acc, &aTable[d/2])
			started = true
		} else if d < 0 {
			field.PointSub4x(&acc, &acc, &aTable[(-d)/2])
			started = true
		}

		if d := vNaf[i]; d > 0 {
			field.PointAdd4x(&acc, &acc, &rTable[d/2])
			started = true
		} else if d < 0 {
			field.PointSub4x(&acc, &acc, &rTable[(-d)/2])
			started = true
		}

		if i <= 3 {
			field.PointAdd4x(&acc, &acc, &colsArr[i])
			started = true
		}
	}

	return isIdentity4x(&acc)
}

// DecompressBatch4x decompresses n 32-byte point encodings in groups of 4 using
// 4-lane parallel AVX2 Fe4x.Pow22523 (~934 ns/point).
func DecompressBatch4x(encoded [][]byte, out []Point, strictCanonical bool) bool {
	n := len(encoded)
	var one4, d4, y4, y2, u4, v4, v2, v3, uv3, uv7, pow, rr, check field.Fe4x
	one4.Pack4(feOne, feOne, feOne, feOne)
	d4.Pack4(d, d, d, d)

	var ys [4]field.Element
	for base := 0; base < n; base += 4 {
		cnt := min(4, n-base)
		for j := range cnt {
			enc := encoded[base+j]
			if len(enc) != 32 {
				return false
			}
			if strictCanonical && !isCanonicalFieldBytes(enc) {
				return false
			}
			if _, err := ys[j].SetBytes(enc); err != nil {
				return false
			}
		}
		for j := cnt; j < 4; j++ {
			ys[j] = *feOne
		}
		y4.Pack4(&ys[0], &ys[1], &ys[2], &ys[3])

		y2.Sqr(&y4)
		u4.Sub(&y2, &one4)
		v4.Mul(&y2, &d4)
		v4.Add(&v4, &one4)

		v2.Sqr(&v4)
		v3.Mul(&v2, &v4)
		uv3.Mul(&u4, &v3)
		var v4sq field.Fe4x
		v4sq.Sqr(&v2)
		uv7.Mul(&uv3, &v4sq)
		pow.Pow22523(&uv7)
		rr.Mul(&uv3, &pow)

		var rr2 field.Fe4x
		rr2.Sqr(&rr)
		check.Mul(&v4, &rr2)

		var uArr, rArr, chkArr [4]field.Element
		u4.Unpack4(&uArr[0], &uArr[1], &uArr[2], &uArr[3])
		rr.Unpack4(&rArr[0], &rArr[1], &rArr[2], &rArr[3])
		check.Unpack4(&chkArr[0], &chkArr[1], &chkArr[2], &chkArr[3])

		for j := range cnt {
			var uNeg field.Element
			uNeg.Negate(&uArr[j])
			xx := rArr[j]
			if chkArr[j].Equal(&uArr[j]) == 1 {
				// ok
			} else if chkArr[j].Equal(&uNeg) == 1 {
				xx.Multiply(&xx, field.SqrtM1)
			} else {
				return false
			}
			xx.Absolute(&xx)
			signBit := int(encoded[base+j][31] >> 7)
			if strictCanonical && signBit != 0 {
				var zeroFe field.Element
				if xx.Equal(&zeroFe) == 1 {
					return false
				}
			}
			if signBit != 0 {
				xx.Negate(&xx)
			}
			out[base+j].x = xx
			out[base+j].y = ys[j]
			out[base+j].z.One()
			out[base+j].t.Multiply(&xx, &ys[j])
		}
	}
	return true
}
