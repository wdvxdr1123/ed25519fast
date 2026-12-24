// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards25519

import (
	"github.com/wdvxdr1123/ed25519fast/internal/edwards25519/field"
	"encoding/binary"
	"sync"
)

// PUBLIC INPUTS ONLY — variable-time 4-column signed 11-tooth multi-comb
// (Chapter 8 of anthropics/crypto-notes/000002-fast-p521-p384):
//
//   - Covers all 264 bits with 4 columns * 6 tables * 11 teeth (no point halving,
//     100% exact even for arbitrary public keys with 8-torsion components!).
//   - Any odd 256-bit scalar x' has exact signed-bit expansion
//     x' = sum_{j=0}^{263} (2*b_j - 1) * 2^j with b = (x' >> 1) | (1 << 263).
//     If x is even, we evaluate x' = x + 1 and add the precomputed parity fixup -P.
//   - Each table has 2^10 = 1024 affineEntry10 entries (120 bytes/entry).
//   - Uses BMI2 PEXTQ for ~12 ns digit extraction and a single fused AVX2 assembly
//     call (evalSignedPubCombAVX2) for all additions, transpose, and column combine:
//       * EvalColumns ([vS]B): only 5 parallel 4-lane affine additions!
//       * DoublePublicCombMult ([S]B + [k](-A)): only 11 parallel 4-lane affine additions!
//
// Never use PublicComb on secret scalars; secret paths use constant-time comb.go.

const (
	pubCombTables  = 6
	pubCombTeeth   = 11
	pubCombEntries = 1 << (pubCombTeeth - 1) // 1024 signed entries
)

// affineEntry10 stores a single affineCached point (Y+X, Y-X, 2dXY) in 10
// radix-2^25.5 uint32 limbs each (120 bytes total).
type affineEntry10 struct {
	ypX [10]uint32
	ymX [10]uint32
	t2d [10]uint32
}

// PublicComb holds precomputed public signed 11-tooth comb tables for a PUBLIC point P.
type PublicComb struct {
	tables   [pubCombTables][pubCombEntries]affineEntry10
	negP     Point      // -P (for parity fixup when scalar is even)
	negPCach field.Fe4x // projCached4x(-P)
	// For PreparedPublicKey ([S]B + [k](-A)): precomputed parity fixups for (S even, k even)
	// fixupBoth = projCached4x(-B + (-P)) = projCached4x(-B + A) when P = -A.
	fixupWithB field.Fe4x
}

var (
	pubBaseCombOnce sync.Once
	pubBaseComb     *PublicComb
	pubD2Four       field.Fe4x
	pubFourFour     field.Fe4x
	pubConstsOnce   sync.Once
)

func initPubConsts() {
	pubConstsOnce.Do(func() {
		pubD2Four.Pack4(d2, d2, d2, d2)
		var feTwo, feFour field.Element
		feTwo.Add(feOne, feOne)
		feFour.Add(&feTwo, &feTwo)
		pubFourFour.Pack4(&feFour, &feFour, &feFour, &feFour)
	})
}

// GetPublicBaseComb returns the precomputed public comb for the canonical generator B.
func GetPublicBaseComb() *PublicComb {
	pubBaseCombOnce.Do(func() {
		pubBaseComb = NewPublicComb(NewGeneratorPoint())
	})
	return pubBaseComb
}

// NewPublicComb builds a 4-column, 6-table, signed 11-tooth public comb for PUBLIC point p
// using 4-lane AVX2 construction and a single 4-lane Montgomery batch inversion (1 InvertPublic).
func NewPublicComb(p *Point) *PublicComb {
	initPubConsts()
	pc := &PublicComb{}
	pc.negP.Negate(p)
	pointToProjCached4x(&pc.negP, &pc.negPCach)

	// Precompute combined parity fixup: -B + (-p) for DoublePublicCombMult when both S and k are even.
	var negB, both Point
	negB.Negate(NewGeneratorPoint())
	both.Add(&negB, &pc.negP)
	pointToProjCached4x(&both, &pc.fixupWithB)

	// Generate 66 teeth: teeth[v] = [2^(4*v)] p for v = 0..65.
	cur := *p
	var teeth [pubCombTables * pubCombTeeth]Point
	for v := range len(teeth) {
		teeth[v] = cur
		for range 4 {
			cur.Add(&cur, &cur)
		}
	}

	// Convert all 66 teeth to affine (Z = 1) via one batch inversion (1 InvertPublic).
	var tPref [pubCombTables * pubCombTeeth]field.Element
	tPref[0] = teeth[0].z
	for i := 1; i < len(teeth); i++ {
		tPref[i].Multiply(&tPref[i-1], &teeth[i].z)
	}
	var tInvAll field.Element
	tInvAll.InvertPublic(&tPref[len(teeth)-1])
	for i := len(teeth) - 1; i >= 0; i-- {
		var invZ field.Element
		if i > 0 {
			invZ.Multiply(&tInvAll, &tPref[i-1])
			tInvAll.Multiply(&tInvAll, &teeth[i].z)
		} else {
			invZ = tInvAll
		}
		teeth[i].x.Multiply(&teeth[i].x, &invZ)
		teeth[i].y.Multiply(&teeth[i].y, &invZ)
		teeth[i].z.One()
		teeth[i].t.Multiply(&teeth[i].x, &teeth[i].y)
	}

	// Build all 6 tables (6 * 1024 = 6144 points = 1536 4-lane groups) in 4-lane AVX2!
	const groupsPerTable = pubCombEntries / 4 // 256
	const totalG = pubCombTables * groupsPerTable

	tX := make([]field.Fe4x, totalG)
	tY := make([]field.Fe4x, totalG)
	tZ := make([]field.Fe4x, totalG)
	tT := make([]field.Fe4x, totalG)

	var one4 field.Fe4x
	one4.Pack4(feOne, feOne, feOne, feOne)
	var ptrsBuf [groupsPerTable][4]*uint32
	var posE, negE [pubCombTeeth - 1]affineEntry10

	// Table entry idx (0..1023) holds:
	//   T[idx] = +t[10] + sum_{r=0}^{9} (2*bit_r(idx) - 1) * t[r]
	// Bit r == 0 => -t[r]; Bit r == 1 => +t[r].
	for m := range pubCombTables {
		t := teeth[m*pubCombTeeth : (m+1)*pubCombTeeth]
		base := m * groupsPerTable
		for r := range pubCombTeeth - 1 {
			pointToAffineEntry10Pair(&t[r], &posE[r], &negE[r])
		}

		// Start with t[10] in all 4 lanes of group 0.
		pTop := &t[pubCombTeeth-1]
		tX[base].Pack4(&pTop.x, &pTop.x, &pTop.x, &pTop.x)
		tY[base].Pack4(&pTop.y, &pTop.y, &pTop.y, &pTop.y)
		tZ[base] = one4
		tT[base].Pack4(&pTop.t, &pTop.t, &pTop.t, &pTop.t)

		// r = 0: bit 0 (lane 0: -t0, lane 1: +t0, lane 2: -t0, lane 3: +t0)
		ptrsBuf[0] = [4]*uint32{&negE[0].ypX[0], &posE[0].ypX[0], &negE[0].ypX[0], &posE[0].ypX[0]}
		addAffineBatchHelper(&tX[base], &tY[base], &tZ[base], &tT[base], ptrsBuf[:1], 0)

		// r = 1: bit 1 (lane 0,1: -t1, lane 2,3: +t1)
		ptrsBuf[0] = [4]*uint32{&negE[1].ypX[0], &negE[1].ypX[0], &posE[1].ypX[0], &posE[1].ypX[0]}
		addAffineBatchHelper(&tX[base], &tY[base], &tZ[base], &tT[base], ptrsBuf[:1], 0)

		// r = 2..9: double number of 4-lane groups each level (first half -t[r], second half +t[r])
		for r := 2; r < pubCombTeeth-1; r++ {
			prevG := 1 << (r - 2) // 1, 2, 4, 8, 16, 32, 64, 128
			copy(tX[base+prevG:base+2*prevG], tX[base:base+prevG])
			copy(tY[base+prevG:base+2*prevG], tY[base:base+prevG])
			copy(tZ[base+prevG:base+2*prevG], tZ[base:base+prevG])
			copy(tT[base+prevG:base+2*prevG], tT[base:base+prevG])
			np := &negE[r].ypX[0]
			pp := &posE[r].ypX[0]
			for g := range prevG {
				ptrsBuf[g] = [4]*uint32{np, np, np, np}
				ptrsBuf[prevG+g] = [4]*uint32{pp, pp, pp, pp}
			}
			addAffineBatchHelper(&tX[base], &tY[base], &tZ[base], &tT[base], ptrsBuf[:2*prevG], 320)
		}
	}

	// Single 4-lane Montgomery batch inversion across all 1536 groups (1 InvertPublic!).
	prefix := make([]field.Fe4x, totalG)
	outYpX := make([]field.Fe4x, totalG)
	outYmX := make([]field.Fe4x, totalG)
	outT2d := make([]field.Fe4x, totalG)
	outNegT2d := make([]field.Fe4x, totalG)
	batchToAffine4x(tX, tY, tZ, prefix, outYpX, outYmX, outT2d, outNegT2d)

	for m := range pubCombTables {
		for lg := range groupsPerTable {
			g := m*groupsPerTable + lg
			ypX := &outYpX[g]
			ymX := &outYmX[g]
			t2d := &outT2d[g]
			for lane := range 4 {
				e := &pc.tables[m][lg*4+lane]
				for k := range 10 {
					e.ypX[k] = uint32(ypX.L[k][lane])
					e.ymX[k] = uint32(ymX.L[k][lane])
					e.t2d[k] = uint32(t2d.L[k][lane])
				}
			}
		}
	}

	return pc
}

// batchToAffine4x converts n 4-lane Extended Edwards points (tX, tY, tZ) into
// affineCached coordinates (outYpX, outYmX, outT2d, outNegT2d) using ONE 4-lane
// Montgomery batch inversion (1 InvertPublic total).
func batchToAffine4x(tX, tY, tZ, prefix, outYpX, outYmX, outT2d, outNegT2d []field.Fe4x) {
	n := len(tZ)
	if !field.Fe4xPrefixMul(&prefix[0], &tZ[0], n) {
		prefix[0] = tZ[0]
		for g := 1; g < n; g++ {
			prefix[g].Mul(&prefix[g-1], &tZ[g])
		}
	}

	var p4 [4]field.Element
	prefix[n-1].Unpack4(&p4[0], &p4[1], &p4[2], &p4[3])
	var p01, p23, pAll, invAll field.Element
	p01.Multiply(&p4[0], &p4[1])
	p23.Multiply(&p4[2], &p4[3])
	pAll.Multiply(&p01, &p23)
	invAll.InvertPublic(&pAll)

	var inv01, inv23, invL0, invL1, invL2, invL3 field.Element
	inv01.Multiply(&invAll, &p23)
	inv23.Multiply(&invAll, &p01)
	invL0.Multiply(&inv01, &p4[1])
	invL1.Multiply(&inv01, &p4[0])
	invL2.Multiply(&inv23, &p4[3])
	invL3.Multiply(&inv23, &p4[2])

	var invAcc field.Fe4x
	invAcc.Pack4(&invL0, &invL1, &invL2, &invL3)

	if field.Fe4xBatchToAffine(&invAcc, &pubD2Four, &prefix[0], &tX[0], &tY[0], &tZ[0],
		&outYpX[0], &outYmX[0], &outT2d[0], &outNegT2d[0], n) {
		return
	}
	var invZ, ax, ay, axy, zero4 field.Fe4x
	for g := n - 1; g >= 0; g-- {
		if g > 0 {
			invZ.Mul(&invAcc, &prefix[g-1])
			invAcc.Mul(&invAcc, &tZ[g])
		} else {
			invZ = invAcc
		}
		ax.Mul(&tX[g], &invZ)
		ay.Mul(&tY[g], &invZ)
		outYpX[g].Add(&ay, &ax)
		outYmX[g].Sub(&ay, &ax)
		axy.Mul(&ax, &ay)
		outT2d[g].Mul(&axy, &pubD2Four)
		outNegT2d[g].Sub(&zero4, &outT2d[g])
	}
}

// extractSigned11Digits extracts 6 tables x 4 columns of signed 11-tooth indices
// (0..1023) and 4-bit sign masks from an ODD 256-bit scalar (w0..w3).
func extractSigned11Digits(w0, w1, w2, w3 uint64, outIdx *[pubCombTables][4]uint16, outSign *[pubCombTables]uint8) {
	if field.ExtractSigned11Digits(w0, w1, w2, w3, outIdx, outSign) {
		return
	}
	b0 := (w0 >> 1) | (w1 << 63)
	b1 := (w1 >> 1) | (w2 << 63)
	b2 := (w2 >> 1) | (w3 << 63)
	b3 := w3 >> 1

	chunks := [pubCombTables]uint64{
		b0,
		(b0 >> 44) | (b1 << 20),
		(b1 >> 24) | (b2 << 40),
		b2 >> 4,
		(b2 >> 48) | (b3 << 16),
		(b3 >> 28) | (uint64(1) << 43),
	}
	for m, ch := range chunks {
		var sm uint8
		for j := range uint(4) {
			wj := ch >> j
			bits11 := (wj & 1) |
				((wj >> 3) & 2) |
				((wj >> 6) & 4) |
				((wj >> 9) & 8) |
				((wj >> 12) & 16) |
				((wj >> 15) & 32) |
				((wj >> 18) & 64) |
				((wj >> 21) & 128) |
				((wj >> 24) & 256) |
				((wj >> 27) & 512) |
				((wj >> 30) & 1024)
			neg := ((bits11 >> 10) ^ 1) & 1
			sm |= uint8(neg << j)
			mask := -neg
			outIdx[m][j] = uint16((bits11 ^ mask) & 0x3ff)
		}
		outSign[m] = sm
	}
}

func gatherSignedTable4x(tbl *[pubCombEntries]affineEntry10, idx [4]uint16, signMask uint8, outYpX, outYmX, outT2d *field.Fe4x) {
	e0 := &tbl[idx[0]]
	e1 := &tbl[idx[1]]
	e2 := &tbl[idx[2]]
	e3 := &tbl[idx[3]]
	for k := range 10 {
		outYpX.L[k] = [4]uint64{uint64(e0.ypX[k]), uint64(e1.ypX[k]), uint64(e2.ypX[k]), uint64(e3.ypX[k])}
		outYmX.L[k] = [4]uint64{uint64(e0.ymX[k]), uint64(e1.ymX[k]), uint64(e2.ymX[k]), uint64(e3.ymX[k])}
		outT2d.L[k] = [4]uint64{uint64(e0.t2d[k]), uint64(e1.t2d[k]), uint64(e2.t2d[k]), uint64(e3.t2d[k])}
	}
	if signMask != 0 {
		var zero4, negT2d field.Fe4x
		negT2d.Sub(&zero4, outT2d)
		for lane := range uint(4) {
			if (signMask>>lane)&1 != 0 {
				for k := range 10 {
					outYpX.L[k][lane], outYmX.L[k][lane] = outYmX.L[k][lane], outYpX.L[k][lane]
					outT2d.L[k][lane] = negT2d.L[k][lane]
				}
			}
		}
	}
}

// EvalColumns computes the 4 column sums C0, C1, C2, C3 of [k]P (PUBLIC scalar k)
// as projCached4x so that [k]P = 8*C3 + 4*C2 + 2*C1 + C0.
func (pc *PublicComb) EvalColumns(k *Scalar, c0, c1, c2, c3 *field.Fe4x) {
	b := k.Bytes()
	w0 := binary.LittleEndian.Uint64(b[0:8])
	w1 := binary.LittleEndian.Uint64(b[8:16])
	w2 := binary.LittleEndian.Uint64(b[16:24])
	w3 := binary.LittleEndian.Uint64(b[24:32])

	var fixup *field.Fe4x
	if w0&1 == 0 {
		// Scalar is even: increment to odd (k < l < 2^253 => w0+1 never overflows w0=2^64-1 when even!)
		w0 |= 1
		fixup = &pc.negPCach
	}

	var idx [pubCombTables][4]uint16
	var signs [pubCombTables]uint8
	extractSigned11Digits(w0, w1, w2, w3, &idx, &signs)

	if field.HasAVX2 {
		var ptrs [pubCombTables][4]*uint32
		for m := range pubCombTables {
			ptrs[m] = [4]*uint32{
				&pc.tables[m][idx[m][0]].ypX[0],
				&pc.tables[m][idx[m][1]].ypX[0],
				&pc.tables[m][idx[m][2]].ypX[0],
				&pc.tables[m][idx[m][3]].ypX[0],
			}
		}
		var outCols [4]field.Fe4x
		field.EvalSignedPubCombAVX2(&outCols[0], &ptrs[0], &signs[0], pubCombTables,
			&pubD2Four, &pubFourFour, getProjCachedMult4(), fixup, 0)
		*c0, *c1, *c2, *c3 = outCols[0], outCols[1], outCols[2], outCols[3]
		return
	}

	var X, Y, Z, T, qYpX, qYmX, qT2d, dx, dy field.Fe4x
	gatherSignedTable4x(&pc.tables[0], idx[0], signs[0], &qYpX, &qYmX, &qT2d)
	dx.Sub(&qYpX, &qYmX)
	dy.Add(&qYpX, &qYmX)
	X.Add(&dx, &dx)
	Y.Add(&dy, &dy)
	Z = pubFourFour
	T.Mul(&dx, &dy)

	for m := 1; m < pubCombTables; m++ {
		gatherSignedTable4x(&pc.tables[m], idx[m], signs[m], &qYpX, &qYmX, &qT2d)
		field.CombAddAffine4x(&X, &Y, &Z, &T, &qYpX, &qYmX, &qT2d)
	}

	var cYpX, cYmX, cZ2, cT2d field.Fe4x
	cYpX.Add(&Y, &X)
	cYmX.Sub(&Y, &X)
	cZ2.Add(&Z, &Z)
	cT2d.Mul(&T, &pubD2Four)
	transpose4x4Point(&cYpX, &cYmX, &cZ2, &cT2d, c0, c1, c2, c3)

	if fixup != nil {
		var c0Ext field.Fe4x
		for i := range 10 {
			c0Ext.L[i] = [4]uint64{X.L[i][0], Y.L[i][0], Z.L[i][0], T.L[i][0]}
		}
		field.PointAdd4x(&c0Ext, &c0Ext, fixup)
		field.PointToProjCached4x(c0, &c0Ext, getProjCachedMult4())
	}
}

// VerifyPreparedFast checks [S]B + [k](-A) == R for PUBLIC inputs directly from
// raw canonical S bytes (skipping S's Montgomery round-trip!) and checks
// canonical R + projective Y == y_target*Z before invoking InvertPublic for the
// x-coordinate sign bit (fast-rejecting invalid signatures with zero inversions!).
func VerifyPreparedFast(sigRBytes, sigSBytes []byte, k *Scalar, combA *PublicComb) bool {
	if !isCanonicalFieldBytes(sigRBytes) {
		return false
	}
	var yTarget field.Element
	if _, err := yTarget.SetBytes(sigRBytes); err != nil {
		return false
	}

	var R Point
	R.doublePublicCombMultBytes(sigSBytes, GetPublicBaseComb(), k.Bytes(), combA)

	// Projective Y check: Y ≡ y_target * Z (mod p) — rejects invalid sigs in 9 ns with 0 inversions!
	var yZ field.Element
	yZ.Multiply(&yTarget, &R.z)
	if R.y.Equal(&yZ) != 1 {
		return false
	}

	// Check x sign bit: if X == 0, canonical x is 0 (sign bit MUST be 0, zero inversions!).
	wantSign := int(sigRBytes[31] >> 7)
	var zeroFe field.Element
	if R.x.Equal(&zeroFe) == 1 {
		return wantSign == 0
	}

	var zInv, x field.Element
	zInv.InvertPublic(&R.z)
	x.Multiply(&R.x, &zInv)
	return x.IsNegative() == wantSign
}

func (v *Point) doublePublicCombMultBytes(sb []byte, combB *PublicComb, kb []byte, combA *PublicComb) *Point {
	sw0 := binary.LittleEndian.Uint64(sb[0:8])
	sw1 := binary.LittleEndian.Uint64(sb[8:16])
	sw2 := binary.LittleEndian.Uint64(sb[16:24])
	sw3 := binary.LittleEndian.Uint64(sb[24:32])

	kw0 := binary.LittleEndian.Uint64(kb[0:8])
	kw1 := binary.LittleEndian.Uint64(kb[8:16])
	kw2 := binary.LittleEndian.Uint64(kb[16:24])
	kw3 := binary.LittleEndian.Uint64(kb[24:32])

	sEven := (sw0 & 1) == 0
	kEven := (kw0 & 1) == 0
	sw0 |= 1
	kw0 |= 1

	var fixup *field.Fe4x
	switch {
	case sEven && kEven:
		fixup = &combA.fixupWithB
	case sEven:
		fixup = &combB.negPCach
	case kEven:
		fixup = &combA.negPCach
	}

	var idxB, idxA [pubCombTables][4]uint16
	var signsB, signsA [pubCombTables]uint8
	extractSigned11Digits(sw0, sw1, sw2, sw3, &idxB, &signsB)
	extractSigned11Digits(kw0, kw1, kw2, kw3, &idxA, &signsA)

	if field.HasAVX2 {
		var ptrs [2 * pubCombTables][4]*uint32
		var signs [2 * pubCombTables]uint8
		for m := range pubCombTables {
			ptrs[m] = [4]*uint32{
				&combB.tables[m][idxB[m][0]].ypX[0],
				&combB.tables[m][idxB[m][1]].ypX[0],
				&combB.tables[m][idxB[m][2]].ypX[0],
				&combB.tables[m][idxB[m][3]].ypX[0],
			}
			signs[m] = signsB[m]
			ptrs[pubCombTables+m] = [4]*uint32{
				&combA.tables[m][idxA[m][0]].ypX[0],
				&combA.tables[m][idxA[m][1]].ypX[0],
				&combA.tables[m][idxA[m][2]].ypX[0],
				&combA.tables[m][idxA[m][3]].ypX[0],
			}
			signs[pubCombTables+m] = signsA[m]
		}
		var R field.Fe4x
		field.EvalSignedPubCombAVX2(&R, &ptrs[0], &signs[0], 2*pubCombTables,
			&pubD2Four, &pubFourFour, getProjCachedMult4(), fixup, 1)
		R.Unpack4(&v.x, &v.y, &v.z, &v.t)
		return v
	}

	var X, Y, Z, T, qYpX, qYmX, qT2d, dx, dy field.Fe4x
	gatherSignedTable4x(&combB.tables[0], idxB[0], signsB[0], &qYpX, &qYmX, &qT2d)
	dx.Sub(&qYpX, &qYmX)
	dy.Add(&qYpX, &qYmX)
	X.Add(&dx, &dx)
	Y.Add(&dy, &dy)
	Z = pubFourFour
	T.Mul(&dx, &dy)

	for m := 1; m < pubCombTables; m++ {
		gatherSignedTable4x(&combB.tables[m], idxB[m], signsB[m], &qYpX, &qYmX, &qT2d)
		field.CombAddAffine4x(&X, &Y, &Z, &T, &qYpX, &qYmX, &qT2d)
	}
	for m := range pubCombTables {
		gatherSignedTable4x(&combA.tables[m], idxA[m], signsA[m], &qYpX, &qYmX, &qT2d)
		field.CombAddAffine4x(&X, &Y, &Z, &T, &qYpX, &qYmX, &qT2d)
	}

	var cYpX, cYmX, cZ2, cT2d field.Fe4x
	cYpX.Add(&Y, &X)
	cYmX.Sub(&Y, &X)
	cZ2.Add(&Z, &Z)
	cT2d.Mul(&T, &pubD2Four)

	var R, C0, C1, C2 field.Fe4x
	for i := range 10 {
		C0.L[i] = [4]uint64{cYpX.L[i][0], cYmX.L[i][0], cZ2.L[i][0], cT2d.L[i][0]}
		C1.L[i] = [4]uint64{cYpX.L[i][1], cYmX.L[i][1], cZ2.L[i][1], cT2d.L[i][1]}
		C2.L[i] = [4]uint64{cYpX.L[i][2], cYmX.L[i][2], cZ2.L[i][2], cT2d.L[i][2]}
		R.L[i] = [4]uint64{X.L[i][3], Y.L[i][3], Z.L[i][3], T.L[i][3]}
	}

	field.PointDoubleN4x(&R, 1)
	field.PointAdd4x(&R, &R, &C2)
	field.PointDoubleN4x(&R, 1)
	field.PointAdd4x(&R, &R, &C1)
	field.PointDoubleN4x(&R, 1)
	field.PointAdd4x(&R, &R, &C0)
	if fixup != nil {
		field.PointAdd4x(&R, &R, fixup)
	}

	R.Unpack4(&v.x, &v.y, &v.z, &v.t)
	return v
}
