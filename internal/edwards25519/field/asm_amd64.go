// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build amd64 && !purego

package field

import "golang.org/x/sys/cpu"

var (
	HasAVX2 = cpu.X86.HasAVX && cpu.X86.HasAVX2
	HasBMI1 = cpu.X86.HasBMI1
	HasBMI2 = cpu.X86.HasBMI2
)

// Scalar 5x51-bit field assembly (fe_amd64.s, fe_adx_amd64.s).

//go:noescape
func feMulBase(out *Element, a *Element, b *Element)

//go:noescape
func feSquareBMI2(out *Element, a *Element)

//go:noescape
func feSquareNBMI2(out *Element, a *Element, n int)

func feMul(out, a, b *Element) { feMulBase(out, a, b) }

func feSquare(out, a *Element) {
	if HasBMI2 {
		feSquareBMI2(out, a)
		return
	}
	feSquareGeneric(out, a)
}

func feSquareN(out, a *Element, n int) {
	if HasBMI2 {
		feSquareNBMI2(out, a, n)
		return
	}
	feSquareNGeneric(out, a, n)
}

// Divstep AVX2 inversion (invert_avx2_amd64.s).

//go:noescape
func divide30(s *division30, passes, public int)

//go:noescape
func update30(s *division30, least uint64)

//go:noescape
func feInvertPublicBGCD(out4 *[4]uint64, a0, a1, a2, a3 uint64) uint64

func feInvert(v, z *Element) {
	if HasAVX2 && HasBMI1 && HasBMI2 {
		feInvertAVX2(v, z)
		return
	}
	v.invertFermat(z)
}

func feInvertPublic(v, z *Element) {
	if HasBMI1 && HasBMI2 {
		feInvertPublicBGCDGo(v, z)
		return
	}
	v.invertFermat(z)
}

func feInvertAVX2(v, z *Element) {
	zz := *z
	zz.reduce()

	s := initialDivision30
	setLaneG30(&s, &zz)
	// 29 passes * 24 = 696 >= 673 period-three steps (constant-time bound for 255 bits).
	divide30(&s, 29, 0)
	update30(&s, 0)

	// Final step: f = ±1 (or d = 0), |d| <= 32*p < 64*p.
	// Matrix u = sign(f) << 17, stored times 64 = sign(f) << 23.
	u := uint64(int64(1-s.x[0][0]&2) << 23)
	s.matrix[0] = [4]uint64{u, 0, u, 0}
	s.matrix[1] = [4]uint64{0, 0, 0, 0}
	update30(&s, 1<<29)

	extractLaneD30(v, &s)
}

// feInvertPublicBGCDGo implements variable-time public inversion using 62-bit
// Pornin binary GCD (feInvertPublicBGCD) with BMI1 TZCNTQ + BMI2 MULXQ.
func feInvertPublicBGCDGo(v, z *Element) {
	zz := *z
	zz.reduce()
	a0 := zz.l0 | (zz.l1 << 51)
	a1 := (zz.l1 >> 13) | (zz.l2 << 38)
	a2 := (zz.l2 >> 26) | (zz.l3 << 25)
	a3 := (zz.l3 >> 39) | (zz.l4 << 12)
	if a0|a1|a2|a3 == 0 {
		v.Zero()
		return
	}

	var out4 [4]uint64
	k64 := feInvertPublicBGCD(&out4, a0, a1, a2, a3)

	v0, v1, v2, v3 := out4[0], out4[1], out4[2], out4[3]
	top := v3 >> 63
	var r Element
	r.l0 = (v0 & maskLow51Bits) + 19*top
	r.l1 = ((v0 >> 51) | (v1 << 13)) & maskLow51Bits
	r.l2 = ((v1 >> 38) | (v2 << 26)) & maskLow51Bits
	r.l3 = ((v2 >> 25) | (v3 << 39)) & maskLow51Bits
	r.l4 = (v3 >> 12) & maskLow51Bits

	if k64 == 0 {
		*v = r
		return
	}
	for k64 >= 16 {
		feMulBase(&r, &r, &inv2pow64[15])
		k64 -= 15
	}
	feMulBase(v, &r, &inv2pow64[k64])
}

// 4-lane AVX2 field, Edwards point, and comb kernels (fe4x_amd64.s, comb_amd64.s).

//go:noescape
func feMul4xAVX2(out, a, b *Fe4x)

//go:noescape
func feSqr4xAVX2(out, a *Fe4x)

//go:noescape
func feSqrN4xAVX2(out, a *Fe4x, n int)

//go:noescape
func feAdd4xAVX2(out, a, b *Fe4x)

//go:noescape
func feSub4xAVX2(out, a, b *Fe4x)

//go:noescape
func pointDoubleN4xAVX2(p *Fe4x, n int)

//go:noescape
func pointAdd4xAVX2(out, p, q *Fe4x)

//go:noescape
func pointSub4xAVX2(out, p, q *Fe4x)

//go:noescape
func pointToProjCached4xAVX2(out, p, mult4 *Fe4x)

//go:noescape
func strausVerifyAVX2(out, pA, pR, mult4 *Fe4x, cols *[4]Fe4x, uNaf, vNaf *int8, top int)

//go:noescape
func combineBitAccsAVX2(out *Fe4x, pts *Fe4x, n int, cols *[4]Fe4x)

//go:noescape
func fe4xPrefixMulAVX2(prefix, z *Fe4x, n int)

//go:noescape
func fe4xBatchToAffineAVX2(invAcc, d2Four, prefix, tX, tY, tZ, outYpX, outYmX, outT2d, outNegT2d *Fe4x, n int)

//go:noescape
func scanAffine4xAVX2(outYpX, outYmX, outT2d *Fe4x, table *uint32, numGroups int, digits *[4]uint16)

//go:noescape
func combAddAffine4xAVX2(X, Y, Z, T, qYpX, qYmX, qT2d *Fe4x)

//go:noescape
func combAddAffineBatchAVX2(X, Y, Z, T *Fe4x, ptrs *[4]*uint32, count int, accStride int)

//go:noescape
func extractSigned7PtrsBMI2(w0, w1, w2, w3 uint64, tblBase *uint32, outPtrs *[9][4]*uint32, outSign *[9]uint8)

//go:noescape
func evalSignedPubCombAVX2(out *Fe4x, ptrs *[4]*uint32, signs *uint8, count int, d2Four, fourFour, mult4, fixup *Fe4x, mode int)

func feMul4x(out, a, b *Fe4x) {
	if HasAVX2 {
		feMul4xAVX2(out, a, b)
		return
	}
	feMul4xGeneric(out, a, b)
}

func feSqr4x(out, a *Fe4x) {
	if HasAVX2 {
		feSqr4xAVX2(out, a)
		return
	}
	feSqr4xGeneric(out, a)
}

func feSqrN4x(out, a *Fe4x, n int) {
	if HasAVX2 {
		feSqrN4xAVX2(out, a, n)
		return
	}
	feSqrN4xGeneric(out, a, n)
}

func feAdd4x(out, a, b *Fe4x) {
	if HasAVX2 {
		feAdd4xAVX2(out, a, b)
		return
	}
	feAdd4xGeneric(out, a, b)
}

func feSub4x(out, a, b *Fe4x) {
	if HasAVX2 {
		feSub4xAVX2(out, a, b)
		return
	}
	feSub4xGeneric(out, a, b)
}

func PointDoubleN4x(p *Fe4x, n int) {
	if n <= 0 {
		return
	}
	if HasAVX2 {
		pointDoubleN4xAVX2(p, n)
		return
	}
	pointDoubleN4xGeneric(p, n)
}

func PointAdd4x(out, p, q *Fe4x) {
	if HasAVX2 {
		pointAdd4xAVX2(out, p, q)
		return
	}
	pointAdd4xGeneric(out, p, q)
}

func PointSub4x(out, p, q *Fe4x) {
	if HasAVX2 {
		pointSub4xAVX2(out, p, q)
		return
	}
	pointSub4xGeneric(out, p, q)
}

func PointToProjCached4x(out, p, mult4 *Fe4x) {
	if HasAVX2 {
		pointToProjCached4xAVX2(out, p, mult4)
		return
	}
	pointToProjCached4xGeneric(out, p, mult4)
}

func StrausVerify4x(out, pA, pR, mult4 *Fe4x, cols *[4]Fe4x, uNaf, vNaf *int8, top int) bool {
	if HasAVX2 {
		strausVerifyAVX2(out, pA, pR, mult4, cols, uNaf, vNaf, top)
		return true
	}
	return false
}

func CombineBitAccs4x(out *Fe4x, pts *Fe4x, n int, cols *[4]Fe4x) bool {
	if HasAVX2 {
		combineBitAccsAVX2(out, pts, n, cols)
		return true
	}
	return false
}

func Fe4xPrefixMul(prefix, z *Fe4x, n int) bool {
	if HasAVX2 {
		fe4xPrefixMulAVX2(prefix, z, n)
		return true
	}
	return false
}

func Fe4xBatchToAffine(invAcc, d2Four, prefix, tX, tY, tZ, outYpX, outYmX, outT2d, outNegT2d *Fe4x, n int) bool {
	if HasAVX2 {
		fe4xBatchToAffineAVX2(invAcc, d2Four, prefix, tX, tY, tZ, outYpX, outYmX, outT2d, outNegT2d, n)
		return true
	}
	return false
}

func ScanAffine4x(outYpX, outYmX, outT2d *Fe4x, table []uint32, numGroups int, digits *[4]uint16) {
	if HasAVX2 {
		scanAffine4xAVX2(outYpX, outYmX, outT2d, &table[0], numGroups, digits)
		return
	}
	scanAffine4xGeneric(outYpX, outYmX, outT2d, table, numGroups, digits)
}

func CombAddAffine4x(X, Y, Z, T, qYpX, qYmX, qT2d *Fe4x) {
	if HasAVX2 {
		combAddAffine4xAVX2(X, Y, Z, T, qYpX, qYmX, qT2d)
		return
	}
	combAddAffine4xGeneric(X, Y, Z, T, qYpX, qYmX, qT2d)
}

func CombAddAffineBatch4x(X, Y, Z, T *Fe4x, ptrs *[4]*uint32, count int, accStride int) bool {
	if HasAVX2 {
		combAddAffineBatchAVX2(X, Y, Z, T, ptrs, count, accStride)
		return true
	}
	return false
}

func ExtractSigned7Ptrs(w0, w1, w2, w3 uint64, tblBase *uint32, outPtrs *[9][4]*uint32, outSign *[9]uint8) bool {
	if HasBMI2 {
		extractSigned7PtrsBMI2(w0, w1, w2, w3, tblBase, outPtrs, outSign)
		return true
	}
	return false
}

func EvalSignedPubCombAVX2(out *Fe4x, ptrs *[4]*uint32, signs *uint8, count int, d2Four, fourFour, mult4, fixup *Fe4x, mode int) bool {
	if HasAVX2 {
		evalSignedPubCombAVX2(out, ptrs, signs, count, d2Four, fourFour, mult4, fixup, mode)
		return true
	}
	return false
}
