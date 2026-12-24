// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !amd64 || purego

package field

const (
	HasAVX2 = false
	HasBMI1 = false
	HasBMI2 = false
)

func feMul(v, x, y *Element)         { feMulGeneric(v, x, y) }
func feSquare(v, x *Element)         { feSquareGeneric(v, x) }
func feSquareN(v, x *Element, n int) { feSquareNGeneric(v, x, n) }

func feInvert(v, z *Element)       { v.invertFermat(z) }
func feInvertPublic(v, z *Element) { v.invertFermat(z) }

func feMul4x(out, a, b *Fe4x)      { feMul4xGeneric(out, a, b) }
func feSqr4x(out, a *Fe4x)         { feSqr4xGeneric(out, a) }
func feSqrN4x(out, a *Fe4x, n int) { feSqrN4xGeneric(out, a, n) }
func feAdd4x(out, a, b *Fe4x)      { feAdd4xGeneric(out, a, b) }
func feSub4x(out, a, b *Fe4x)      { feSub4xGeneric(out, a, b) }

func PointDoubleN4x(p *Fe4x, n int) {
	if n > 0 {
		pointDoubleN4xGeneric(p, n)
	}
}
func PointAdd4x(out, p, q *Fe4x)            { pointAdd4xGeneric(out, p, q) }
func PointSub4x(out, p, q *Fe4x)            { pointSub4xGeneric(out, p, q) }
func PointToProjCached4x(out, p, mult4 *Fe4x) { pointToProjCached4xGeneric(out, p, mult4) }

func StrausVerify4x(*Fe4x, *Fe4x, *Fe4x, *Fe4x, *[4]Fe4x, *int8, *int8, int) bool {
	return false
}
func CombineBitAccs4x(*Fe4x, *Fe4x, int, *[4]Fe4x) bool { return false }
func Fe4xPrefixMul(*Fe4x, *Fe4x, int) bool              { return false }
func Fe4xBatchToAffine(*Fe4x, *Fe4x, *Fe4x, *Fe4x, *Fe4x, *Fe4x, *Fe4x, *Fe4x, *Fe4x, *Fe4x, int) bool {
	return false
}

func ScanAffine4x(outYpX, outYmX, outT2d *Fe4x, table []uint32, numGroups int, digits *[4]uint16) {
	scanAffine4xGeneric(outYpX, outYmX, outT2d, table, numGroups, digits)
}
func CombAddAffine4x(X, Y, Z, T, qYpX, qYmX, qT2d *Fe4x) {
	combAddAffine4xGeneric(X, Y, Z, T, qYpX, qYmX, qT2d)
}
func CombAddAffineBatch4x(*Fe4x, *Fe4x, *Fe4x, *Fe4x, *[4]*uint32, int, int) bool { return false }
func ExtractSigned7Ptrs(uint64, uint64, uint64, uint64, *uint32, *[9][4]*uint32, *[9]uint8) bool {
	return false
}
func EvalSignedPubCombAVX2(*Fe4x, *[4]*uint32, *uint8, int, *Fe4x, *Fe4x, *Fe4x, *Fe4x, int) bool {
	return false
}
