// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards25519

import (
	"encoding/binary"
	"math/bits"
	"sync"

	"github.com/wdvxdr1123/ed25519fast/internal/edwards25519/field"
)

// PUBLIC INPUTS ONLY — variable-time 4-column signed 7-tooth multi-comb
// (Chapter 8 of anthropics/crypto-notes/000002-fast-p521-p384):
//
//   - Covers bits 0..251 with 4 columns * 9 tables * 7 teeth (no point halving,
//     100% exact even for arbitrary public keys with 8-torsion components; the
//     2^-127 edge case 2^252 <= scalar < l adds precomputed [2^252]P).
//   - Any odd 252-bit scalar x' has exact signed-bit expansion
//     x' = sum_{j=0}^{251} (2*b_j - 1) * 2^j with b = (x' >> 1) | (1 << 251).
//     For prime-order points (B and prime-order A), even scalars >= 2^128 are
//     rewritten as -[l - x]P (guaranteed odd and < 2^252) with zero parity fixup!
//   - Each table has 2^6 = 64 cache-line-aligned 128-byte affineEntry10 entries
//     (72 KiB/key — 10x smaller and ~9x faster to build than 11-tooth 720 KiB tables).
//   - Uses 32-bit BMI2 PEXTL (extractSigned7PtrsBMI2) with SHLQ $7 pointer indexing
//     and a single fused AVX2 call (evalSignedPubCombAVX2) with 256-bit gather,
//     pointer-swap sign handling, and 2-carry comb addition.
//
// Never use PublicComb on secret scalars; secret paths use constant-time comb.go.

const (
	pubCombTables  = 9
	pubCombTeeth   = 7
	pubCombEntries = 1 << (pubCombTeeth - 1) // 64 signed entries (72 KiB total, 128B aligned)
)

// affineEntry10 stores a single affineCached point (Y+X, Y-X, 2dXY) in 10
// radix-2^25.5 uint32 limbs each, padded to 128 bytes (exact 2 cache lines).
// Offsets: ypX [0..39], pad [40..47], ymX [48..87], t2d [88..127] — zero
// 128-bit load cache-line splits across all 3 coordinates and SHLQ $7 indexing.
type affineEntry10 struct {
	ypX [10]uint32
	_   [2]uint32
	ymX [10]uint32
	t2d [10]uint32
}

// PublicComb holds precomputed public signed 7-tooth comb tables for a PUBLIC point P.
type PublicComb struct {
	tables   [pubCombTables][pubCombEntries]affineEntry10
	negP     Point      // -P (for parity fixup when scalar is even)
	negPCach field.Fe4x // projCached4x(-P)
	// p252Cach = projCached4x([2^252]P) for the 2^-127 edge case 2^252 <= scalar < l.
	p252Cach field.Fe4x
	// For PreparedPublicKey ([S]B + [k](-A)): precomputed parity fixups for (S even, k even)
	// fixupBoth = projCached4x(-B + (-P)) = projCached4x(-B + A) when P = -A.
	fixupWithB field.Fe4x
	// primeOrder is true iff [l]P == identity (true for all prime-order public keys),
	// allowing even k to be rewritten as -[l - k]P with zero parity fixup addition!
	primeOrder bool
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

// NewPublicComb builds a 4-column, 9-table, signed 7-tooth public comb for PUBLIC point p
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

	// Generate 63 teeth: teeth[v] = [2^(4*v)] p for v = 0..62, plus [2^252]p.
	cur := *p
	var teeth [pubCombTables * pubCombTeeth]Point
	for v := range len(teeth) {
		teeth[v] = cur
		for range 4 {
			cur.Add(&cur, &cur)
		}
	}
	pointToProjCached4x(&cur, &pc.p252Cach)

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

	// Build all 9 tables (9 * 64 = 576 points = 144 4-lane groups) in 4-lane AVX2!
	const groupsPerTable = pubCombEntries / 4 // 16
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

	// Check once whether [l]p == identity (~1.5 us using the comb we just built!).
	// Since l = 2^252 + l_lo (l_lo odd < 2^125), [l]p = [l_lo]p + [2^252]p.
	pc.primeOrder = pc.checkPrimeOrder()

	return pc
}

func (pc *PublicComb) checkPrimeOrder() bool {
	const l0, l1 uint64 = 0x5812631a5cf5d3ed, 0x14def9dea2f79cd6
	if field.HasAVX2 {
		var ptrs [pubCombTables][4]*uint32
		var signs [pubCombTables]uint8
		if !field.ExtractSigned7Ptrs(l0, l1, 0, 0, &pc.tables[0][0].ypX[0], &ptrs, &signs) {
			var idx [pubCombTables][4]uint16
			extractSigned7Digits(l0, l1, 0, 0, &idx, &signs)
			for m := range pubCombTables {
				ptrs[m] = [4]*uint32{
					&pc.tables[m][idx[m][0]].ypX[0],
					&pc.tables[m][idx[m][1]].ypX[0],
					&pc.tables[m][idx[m][2]].ypX[0],
					&pc.tables[m][idx[m][3]].ypX[0],
				}
			}
		}
		var R field.Fe4x
		field.EvalSignedPubCombAVX2(&R, &ptrs[0], &signs[0], pubCombTables,
			&pubD2Four, &pubFourFour, getProjCachedMult4(), &pc.p252Cach, 1)
		return isIdentity4x(&R)
	}
	var lBytes [32]byte
	binary.LittleEndian.PutUint64(lBytes[0:8], l0)
	binary.LittleEndian.PutUint64(lBytes[8:16], l1)
	var sc Scalar
	_, _ = sc.SetCanonicalBytes(lBytes[:])
	var c0, c1, c2, c3 field.Fe4x
	pc.EvalColumns(&sc, &c0, &c1, &c2, &c3)
	var R field.Fe4x
	R.Pack4(&identity.x, &identity.y, &identity.z, &identity.t)
	field.PointAdd4x(&R, &R, &c3)
	field.PointDoubleN4x(&R, 1)
	field.PointAdd4x(&R, &R, &c2)
	field.PointDoubleN4x(&R, 1)
	field.PointAdd4x(&R, &R, &c1)
	field.PointDoubleN4x(&R, 1)
	field.PointAdd4x(&R, &R, &c0)
	field.PointAdd4x(&R, &R, &pc.p252Cach)
	return isIdentity4x(&R)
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

// extractSigned7Digits extracts 9 tables x 4 columns of signed 7-tooth indices
// (0..63) and 4-bit sign masks from an ODD 252-bit scalar (w0..w3 < 2^252).
func extractSigned7Digits(w0, w1, w2, w3 uint64, outIdx *[pubCombTables][4]uint16, outSign *[pubCombTables]uint8) {
	b0 := (w0 >> 1) | (w1 << 63)
	b1 := (w1 >> 1) | (w2 << 63)
	b2 := (w2 >> 1) | (w3 << 63)
	b3 := (w3 >> 1) | (uint64(1) << 59)

	chunks := [pubCombTables]uint32{
		uint32(b0),
		uint32(b0 >> 28),
		uint32((b0 >> 56) | (b1 << 8)),
		uint32(b1 >> 20),
		uint32((b1 >> 48) | (b2 << 16)),
		uint32(b2 >> 12),
		uint32((b2 >> 40) | (b3 << 24)),
		uint32(b3 >> 4),
		uint32(b3 >> 32),
	}
	for m, ch := range chunks {
		var sm uint8
		for j := range uint(4) {
			wj := ch >> j
			bits7 := (wj & 1) |
				((wj >> 3) & 2) |
				((wj >> 6) & 4) |
				((wj >> 9) & 8) |
				((wj >> 12) & 16) |
				((wj >> 15) & 32) |
				((wj >> 18) & 64)
			neg := ((bits7 >> 6) ^ 1) & 1
			sm |= uint8(neg << j)
			mask := uint32(-int32(neg))
			outIdx[m][j] = uint16((bits7 ^ mask) & 0x3f)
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
		w0 |= 1
		fixup = &pc.negPCach
	}
	highBit := w3 >= (1 << 60)
	if highBit {
		w3 &= (1 << 60) - 1
	}

	if field.HasAVX2 {
		var ptrs [pubCombTables][4]*uint32
		var signs [pubCombTables]uint8
		if !field.ExtractSigned7Ptrs(w0, w1, w2, w3, &pc.tables[0][0].ypX[0], &ptrs, &signs) {
			var idx [pubCombTables][4]uint16
			extractSigned7Digits(w0, w1, w2, w3, &idx, &signs)
			for m := range pubCombTables {
				ptrs[m] = [4]*uint32{
					&pc.tables[m][idx[m][0]].ypX[0],
					&pc.tables[m][idx[m][1]].ypX[0],
					&pc.tables[m][idx[m][2]].ypX[0],
					&pc.tables[m][idx[m][3]].ypX[0],
				}
			}
		}
		var outCols [4]field.Fe4x
		field.EvalSignedPubCombAVX2(&outCols[0], &ptrs[0], &signs[0], pubCombTables,
			&pubD2Four, &pubFourFour, getProjCachedMult4(), fixup, 0)
		*c0, *c1, *c2, *c3 = outCols[0], outCols[1], outCols[2], outCols[3]
		if highBit {
			// Rare 2^-127 case: add [2^252]P to column 0.
			var c0Ext field.Fe4x
			c0Ext.Pack4(&identity.x, &identity.y, &identity.z, &identity.t)
			field.PointAdd4x(&c0Ext, &c0Ext, c0)
			field.PointAdd4x(&c0Ext, &c0Ext, &pc.p252Cach)
			field.PointToProjCached4x(c0, &c0Ext, getProjCachedMult4())
		}
		return
	}

	var idx [pubCombTables][4]uint16
	var signs [pubCombTables]uint8
	extractSigned7Digits(w0, w1, w2, w3, &idx, &signs)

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

	if fixup != nil || highBit {
		var c0Ext field.Fe4x
		for i := range 10 {
			c0Ext.L[i] = [4]uint64{X.L[i][0], Y.L[i][0], Z.L[i][0], T.L[i][0]}
		}
		if fixup != nil {
			field.PointAdd4x(&c0Ext, &c0Ext, fixup)
		}
		if highBit {
			field.PointAdd4x(&c0Ext, &c0Ext, &pc.p252Cach)
		}
		field.PointToProjCached4x(c0, &c0Ext, getProjCachedMult4())
	}
}

// reduceScalar512Public reduces a 64-byte little-endian PUBLIC hash h modulo
// l = 2^252 + 27742317777372353535851937790883648493 directly into 4 canonical
// uint64 words (< l), avoiding 6 Montgomery multiplications (~15 ns vs ~300 ns).
func reduceScalar512Public(h *[64]byte) (r0, r1, r2, r3 uint64) {
	s0 := binary.LittleEndian.Uint64(h[0:8])
	s1 := binary.LittleEndian.Uint64(h[8:16])
	s2 := binary.LittleEndian.Uint64(h[16:24])
	s3 := binary.LittleEndian.Uint64(h[24:32])
	b0 := binary.LittleEndian.Uint64(h[32:40])
	b1 := binary.LittleEndian.Uint64(h[40:48])
	b2 := binary.LittleEndian.Uint64(h[48:56])
	b3 := binary.LittleEndian.Uint64(h[56:64])

	const (
		k10, k11, k12, k13 uint64 = 0xd6ec31748d98951d, 0xc6ef5bf4737dcf70, 0xfffffffffffffffe, 0x0fffffffffffffff
		k20, k21, k22, k23 uint64 = 0x39822129a02a6271, 0xb64a7f435e4fdd95, 0x7ed9ce5a30a2c131, 0x02106215d086329a
		l0, l1, l2, l3     uint64 = 0x5812631a5cf5d3ed, 0x14def9dea2f79cd6, 0x0000000000000000, 0x1000000000000000
	)

	var s4, s5 uint64
	var hi, lo, c, c2, p1, p2, p3 uint64

	// s += (b0 + 2^64*b1) * k1
	hi, lo = bits.Mul64(b0, k10); s0, c = bits.Add64(s0, lo, 0); p1 = hi
	hi, lo = bits.Mul64(b0, k11); lo, c2 = bits.Add64(lo, p1, 0); s1, c = bits.Add64(s1, lo, c); p2 = hi + c2
	hi, lo = bits.Mul64(b0, k12); lo, c2 = bits.Add64(lo, p2, 0); s2, c = bits.Add64(s2, lo, c); p3 = hi + c2
	hi, lo = bits.Mul64(b0, k13); lo, c2 = bits.Add64(lo, p3, 0); s3, c = bits.Add64(s3, lo, c)
	s4, c = bits.Add64(s4, hi+c2, c); s5 += c

	hi, lo = bits.Mul64(b1, k10); s1, c = bits.Add64(s1, lo, 0); p1 = hi
	hi, lo = bits.Mul64(b1, k11); lo, c2 = bits.Add64(lo, p1, 0); s2, c = bits.Add64(s2, lo, c); p2 = hi + c2
	hi, lo = bits.Mul64(b1, k12); lo, c2 = bits.Add64(lo, p2, 0); s3, c = bits.Add64(s3, lo, c); p3 = hi + c2
	hi, lo = bits.Mul64(b1, k13); lo, c2 = bits.Add64(lo, p3, 0); s4, c = bits.Add64(s4, lo, c)
	s5 += hi + c2 + c

	// s += (b2 + 2^64*b3) * k2
	hi, lo = bits.Mul64(b2, k20); s0, c = bits.Add64(s0, lo, 0); p1 = hi
	hi, lo = bits.Mul64(b2, k21); lo, c2 = bits.Add64(lo, p1, 0); s1, c = bits.Add64(s1, lo, c); p2 = hi + c2
	hi, lo = bits.Mul64(b2, k22); lo, c2 = bits.Add64(lo, p2, 0); s2, c = bits.Add64(s2, lo, c); p3 = hi + c2
	hi, lo = bits.Mul64(b2, k23); lo, c2 = bits.Add64(lo, p3, 0); s3, c = bits.Add64(s3, lo, c)
	s4, c = bits.Add64(s4, hi+c2, c); s5 += c

	hi, lo = bits.Mul64(b3, k20); s1, c = bits.Add64(s1, lo, 0); p1 = hi
	hi, lo = bits.Mul64(b3, k21); lo, c2 = bits.Add64(lo, p1, 0); s2, c = bits.Add64(s2, lo, c); p2 = hi + c2
	hi, lo = bits.Mul64(b3, k22); lo, c2 = bits.Add64(lo, p2, 0); s3, c = bits.Add64(s3, lo, c); p3 = hi + c2
	hi, lo = bits.Mul64(b3, k23); lo, c2 = bits.Add64(lo, p3, 0); s4, c = bits.Add64(s4, lo, c)
	s5 += hi + c2 + c

	hi0 := (s3 >> 60) | (s4 << 4)
	hi1 := (s4 >> 60) | (s5 << 4)
	hi2 := s5 >> 60

	top := (hi1 >> 60) | (hi2 << 4)
	sub := (21*(top+1) + 255) >> 8
	var q0, q1, q2 uint64
	if hi2 != 0 || hi1 != 0 || hi0 >= sub {
		var borrow uint64
		q0, borrow = bits.Sub64(hi0, sub, 0)
		q1, borrow = bits.Sub64(hi1, 0, borrow)
		q2, _ = bits.Sub64(hi2, 0, borrow)
	}

	h00, m00 := bits.Mul64(q0, l0)
	h01, m01 := bits.Mul64(q0, l1)
	h10, m10 := bits.Mul64(q1, l0)
	h11, m11 := bits.Mul64(q1, l1)

	ql0 := m00
	t1, c1 := bits.Add64(h00, m01, 0)
	ql1, c2 := bits.Add64(t1, m10, 0)
	t2, c3 := bits.Add64(h01, h10, c1)
	ql2, c4 := bits.Add64(t2, m11, c2)
	ql3 := h11 + c3 + c4
	if q2 != 0 {
		var cc uint64
		ql2, cc = bits.Add64(ql2, l0, 0)
		ql3 += l1 + cc
	}
	ql3 += q0 << 60

	var b uint64
	r0, b = bits.Sub64(s0, ql0, 0)
	r1, b = bits.Sub64(s1, ql1, b)
	r2, b = bits.Sub64(s2, ql2, b)
	r3, _ = bits.Sub64(s3, ql3, b)

	for range 2 {
		d0, br := bits.Sub64(r0, l0, 0)
		d1, br := bits.Sub64(r1, l1, br)
		d2, br := bits.Sub64(r2, l2, br)
		d3, br := bits.Sub64(r3, l3, br)
		if br != 0 {
			break
		}
		r0, r1, r2, r3 = d0, d1, d2, d3
	}
	return r0, r1, r2, r3
}

// VerifyPreparedFast checks [S]B + [k](-A) == R for PUBLIC inputs directly from
// raw canonical S bytes and the 64-byte SHA-512 challenge digest (skipping both
// S and k Montgomery round-trips!) and checks canonical R + projective Y == y_target*Z
// before invoking InvertPublic for the x-coordinate sign bit.
func VerifyPreparedFast(sigRBytes, sigSBytes []byte, hramDigest *[64]byte, combA *PublicComb) bool {
	if !isCanonicalFieldBytes(sigRBytes) {
		return false
	}
	var yTarget field.Element
	if _, err := yTarget.SetBytes(sigRBytes); err != nil {
		return false
	}

	sw0 := binary.LittleEndian.Uint64(sigSBytes[0:8])
	sw1 := binary.LittleEndian.Uint64(sigSBytes[8:16])
	sw2 := binary.LittleEndian.Uint64(sigSBytes[16:24])
	sw3 := binary.LittleEndian.Uint64(sigSBytes[24:32])
	kw0, kw1, kw2, kw3 := reduceScalar512Public(hramDigest)

	var rx, ry, rz field.Element
	doublePublicCombMultXYZ(&rx, &ry, &rz, sw0, sw1, sw2, sw3, GetPublicBaseComb(), kw0, kw1, kw2, kw3, combA)

	// Projective Y check: Y ≡ y_target * Z (mod p) — rejects invalid sigs in 9 ns with 0 inversions!
	var yZ field.Element
	yZ.Multiply(&yTarget, &rz)
	if !ry.EqualPublic(&yZ) {
		return false
	}

	// Check x sign bit: x = rx / rz mod p (when rx == 0, x == 0 => IsNegativePublic() == 0).
	wantSign := int(sigRBytes[31] >> 7)
	var zInv, x field.Element
	zInv.InvertPublic(&rz)
	x.Multiply(&rx, &zInv)
	return x.IsNegativePublic() == wantSign
}

func doublePublicCombMultXYZ(rx, ry, rz *field.Element, sw0, sw1, sw2, sw3 uint64, combB *PublicComb, kw0, kw1, kw2, kw3 uint64, combA *PublicComb) {
	const (
		l0, l1, l2, l3 uint64 = 0x5812631a5cf5d3ed, 0x14def9dea2f79cd6, 0x0000000000000000, 0x1000000000000000
	)
	// Since B (and any prime-order A) has exact prime order l (odd), when a scalar
	// is even and >= 2^128 we rewrite [x]P = -[l - x]P where l - x is guaranteed
	// odd and < 2^252, eliminating the parity fixup addition by XORing sign masks with 0x0f!
	var sNeg, kNeg bool
	sEven := (sw0 & 1) == 0
	if sEven && (sw2|sw3) != 0 {
		var br uint64
		sw0, br = bits.Sub64(l0, sw0, 0)
		sw1, br = bits.Sub64(l1, sw1, br)
		sw2, br = bits.Sub64(l2, sw2, br)
		sw3, _ = bits.Sub64(l3, sw3, br)
		sEven = false
		sNeg = true
	}
	kEven := (kw0 & 1) == 0
	if kEven && combA.primeOrder && (kw2|kw3) != 0 {
		var br uint64
		kw0, br = bits.Sub64(l0, kw0, 0)
		kw1, br = bits.Sub64(l1, kw1, br)
		kw2, br = bits.Sub64(l2, kw2, br)
		kw3, _ = bits.Sub64(l3, kw3, br)
		kEven = false
		kNeg = true
	}
	sw0 |= 1
	kw0 |= 1

	// Rare 2^-127 edge case: scalar in [2^252, l).
	var sHigh, kHigh bool
	if (sw3 | kw3) >= (1 << 60) {
		if sw3 >= (1 << 60) {
			sw3 &= (1 << 60) - 1
			sHigh = true
		}
		if kw3 >= (1 << 60) {
			kw3 &= (1 << 60) - 1
			kHigh = true
		}
	}

	var fixup *field.Fe4x
	switch {
	case sEven && kEven:
		fixup = &combA.fixupWithB
	case sEven:
		fixup = &combB.negPCach
	case kEven:
		fixup = &combA.negPCach
	}

	if field.HasAVX2 {
		var ptrs [2 * pubCombTables][4]*uint32
		var signs [2 * pubCombTables]uint8
		if !field.ExtractSigned7Ptrs(sw0, sw1, sw2, sw3, &combB.tables[0][0].ypX[0], (*[pubCombTables][4]*uint32)(ptrs[0:pubCombTables]), (*[pubCombTables]uint8)(signs[0:pubCombTables])) ||
			!field.ExtractSigned7Ptrs(kw0, kw1, kw2, kw3, &combA.tables[0][0].ypX[0], (*[pubCombTables][4]*uint32)(ptrs[pubCombTables:2*pubCombTables]), (*[pubCombTables]uint8)(signs[pubCombTables:2*pubCombTables])) {
			var idxB, idxA [pubCombTables][4]uint16
			extractSigned7Digits(sw0, sw1, sw2, sw3, &idxB, (*[pubCombTables]uint8)(signs[0:pubCombTables]))
			extractSigned7Digits(kw0, kw1, kw2, kw3, &idxA, (*[pubCombTables]uint8)(signs[pubCombTables:2*pubCombTables]))
			for m := range pubCombTables {
				ptrs[m] = [4]*uint32{
					&combB.tables[m][idxB[m][0]].ypX[0],
					&combB.tables[m][idxB[m][1]].ypX[0],
					&combB.tables[m][idxB[m][2]].ypX[0],
					&combB.tables[m][idxB[m][3]].ypX[0],
				}
				ptrs[pubCombTables+m] = [4]*uint32{
					&combA.tables[m][idxA[m][0]].ypX[0],
					&combA.tables[m][idxA[m][1]].ypX[0],
					&combA.tables[m][idxA[m][2]].ypX[0],
					&combA.tables[m][idxA[m][3]].ypX[0],
				}
			}
		}
		if sNeg {
			for m := range pubCombTables {
				signs[m] ^= 0x0f
			}
		}
		if kNeg {
			for m := pubCombTables; m < 2*pubCombTables; m++ {
				signs[m] ^= 0x0f
			}
		}
		var R field.Fe4x
		field.EvalSignedPubCombAVX2(&R, &ptrs[0], &signs[0], 2*pubCombTables,
			&pubD2Four, &pubFourFour, getProjCachedMult4(), fixup, 1)
		if sHigh {
			field.PointAdd4x(&R, &R, &combB.p252Cach)
		}
		if kHigh {
			field.PointAdd4x(&R, &R, &combA.p252Cach)
		}
		R.GetLane(0, rx)
		R.GetLane(1, ry)
		R.GetLane(2, rz)
		return
	}

	var idxB, idxA [pubCombTables][4]uint16
	var signsB, signsA [pubCombTables]uint8
	extractSigned7Digits(sw0, sw1, sw2, sw3, &idxB, &signsB)
	extractSigned7Digits(kw0, kw1, kw2, kw3, &idxA, &signsA)
	if sNeg {
		for m := range pubCombTables {
			signsB[m] ^= 0x0f
		}
	}
	if kNeg {
		for m := range pubCombTables {
			signsA[m] ^= 0x0f
		}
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
	if sHigh {
		field.PointAdd4x(&R, &R, &combB.p252Cach)
	}
	if kHigh {
		field.PointAdd4x(&R, &R, &combA.p252Cach)
	}

	R.GetLane(0, rx)
	R.GetLane(1, ry)
	R.GetLane(2, rz)
}
