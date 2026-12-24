// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards25519

import (
	"bytes"
	"github.com/wdvxdr1123/ed25519fast/internal/edwards25519/field"
	"encoding/binary"
	"sync"
	"unsafe"
)

func ptrCastFe4x(p *field.Fe4x) unsafe.Pointer { return unsafe.Pointer(p) }
func ptrCastU32(p *uint32) unsafe.Pointer      { return unsafe.Pointer(p) }

// Chapter 8 Batch Verification using asymmetric signed-sum tables (kA=6, kR=5
// for n>=24; kA=5, kR=4 for small batches), a single 4-lane Montgomery batch
// inversion (1 InvertPublic), 4-lane horizontal CombAddAffineBatch4x row
// accumulation across 256 bit positions, fused 256-bit CombineBitAccs4x final
// chain, repeated-key deduplication, and pooled zero-GC scratch workspace.

type batchWorkspace struct {
	uniqPubs [][]byte
	pubIdx   []int
	ptsR     []Point
	ptsA     []Point
	negA     []Point
	negR     []Point
	extraPts []Point
	oddZLo   []uint64
	aScalars []u256

	tablesA []signedTable6
	tablesR []signedTable6
	chunks  []chunkInfo
	tX        []field.Fe4x
	tY        []field.Fe4x
	tZ        []field.Fe4x
	tT        []field.Fe4x
	prefix    []field.Fe4x
	outYpX    []field.Fe4x
	outYmX    []field.Fe4x
	outT2d    []field.Fe4x
	outNegT2d []field.Fe4x

	ptrsBuf   [8][4]*uint32
	ptrs256   [64][4]*uint32
	ptrs128   [32][4]*uint32
	posE      [6]affineEntry10
	negE      [6]affineEntry10
	accX      [64]field.Fe4x
	accY      [64]field.Fe4x
	accZ      [64]field.Fe4x
	accT      [64]field.Fe4x
	bitCached [256]field.Fe4x
}

type chunkInfo struct {
	pts      []Point
	dst      *signedTable6
	groupOff int
	numG     int
	half     int
}

var batchWorkPool = sync.Pool{
	New: func() any { return new(batchWorkspace) },
}

func growSlice[T any](s []T, n int) []T {
	if cap(s) < n {
		return make([]T, n)
	}
	return s[:n]
}

func addMod8L(a, b u256) u256 {
	s := a.add(b)
	if s.cmp(u256(eightL)) >= 0 {
		s = s.sub(u256(eightL))
	}
	return s
}

func pointToAffineEntry10Pair(p *Point, pos, neg *affineEntry10) {
	var ypX, ymX, t2d, negT2d field.Element
	ypX.Add(&p.y, &p.x)
	ymX.Subtract(&p.y, &p.x)
	t2d.Multiply(&p.t, d2)
	negT2d.Negate(&t2d)

	var fe field.Fe4x
	fe.Pack4(&ypX, &ymX, &t2d, &negT2d)
	for k := range 10 {
		p0 := uint32(fe.L[k][0])
		p1 := uint32(fe.L[k][1])
		p2 := uint32(fe.L[k][2])
		p3 := uint32(fe.L[k][3])
		pos.ypX[k] = p0
		pos.ymX[k] = p1
		pos.t2d[k] = p2
		neg.ypX[k] = p1
		neg.ymX[k] = p0
		neg.t2d[k] = p3
	}
}

type signedTable6 struct {
	// entries[0..half-1]     = +T[0..half-1]
	// entries[32..32+half-1] = -T[0..half-1]
	entries [64]affineEntry10
	size    int // number of points in group (1..6)
}

// buildSignedTables builds asymmetric signed-sum tables (group sizes kA for negA,
// kR for negR) in parallel 4-lane Extended AVX2, converting ALL tables to affine
// with ONE single 4-lane Montgomery batch inversion (1 InvertPublic total!).
func buildSignedTables(ws *batchWorkspace, negA, negR []Point, kA, kR int) (tablesA, tablesR []signedTable6) {
	initPubConsts()
	numA := (len(negA) + kA - 1) / kA
	numR := (len(negR) + kR - 1) / kR
	ws.tablesA = growSlice(ws.tablesA, numA)
	ws.tablesR = growSlice(ws.tablesR, numR)
	tablesA = ws.tablesA
	tablesR = ws.tablesR

	ws.chunks = ws.chunks[:0]
	totalG := 0
	addChunks := func(src []Point, dst []signedTable6, kMax int) {
		for c := range dst {
			lo := c * kMax
			hi := min(lo+kMax, len(src))
			k := hi - lo
			half := 1 << (k - 1)
			ng := (half + 3) / 4
			dst[c].size = k
			ws.chunks = append(ws.chunks, chunkInfo{
				pts:      src[lo:hi],
				dst:      &dst[c],
				groupOff: totalG,
				numG:     ng,
				half:     half,
			})
			totalG += ng
		}
	}
	addChunks(negA, tablesA, kA)
	addChunks(negR, tablesR, kR)

	ws.tX = growSlice(ws.tX, totalG)
	ws.tY = growSlice(ws.tY, totalG)
	ws.tZ = growSlice(ws.tZ, totalG)
	ws.tT = growSlice(ws.tT, totalG)
	ws.prefix = growSlice(ws.prefix, totalG)
	ws.outYpX = growSlice(ws.outYpX, totalG)
	ws.outYmX = growSlice(ws.outYmX, totalG)
	ws.outT2d = growSlice(ws.outT2d, totalG)
	ws.outNegT2d = growSlice(ws.outNegT2d, totalG)
	tX, tY, tZ, tT, prefix := ws.tX, ws.tY, ws.tZ, ws.tT, ws.prefix

	var one4 field.Fe4x
	one4.Pack4(feOne, feOne, feOne, feOne)
	ptrsBuf := &ws.ptrsBuf
	posE, negE := &ws.posE, &ws.negE

	for _, ch := range ws.chunks {
		k := len(ch.pts)
		base := ch.groupOff

		for m := 1; m < k; m++ {
			pointToAffineEntry10Pair(&ch.pts[m], &posE[m], &negE[m])
		}

		p0 := &ch.pts[0]
		tX[base].Pack4(&p0.x, &p0.x, &p0.x, &p0.x)
		tY[base].Pack4(&p0.y, &p0.y, &p0.y, &p0.y)
		tZ[base] = one4
		tT[base].Pack4(&p0.t, &p0.t, &p0.t, &p0.t)

		if k >= 2 {
			ptrsBuf[0] = [4]*uint32{&posE[1].ypX[0], &negE[1].ypX[0], &posE[1].ypX[0], &negE[1].ypX[0]}
			addAffineBatchHelper(&tX[base], &tY[base], &tZ[base], &tT[base], ptrsBuf[:1], 0)
		}
		if k >= 3 {
			ptrsBuf[0] = [4]*uint32{&posE[2].ypX[0], &posE[2].ypX[0], &negE[2].ypX[0], &negE[2].ypX[0]}
			addAffineBatchHelper(&tX[base], &tY[base], &tZ[base], &tT[base], ptrsBuf[:1], 0)
		}
		for m := 3; m < k; m++ {
			prevG := 1 << (m - 3)
			copy(tX[base+prevG:base+2*prevG], tX[base:base+prevG])
			copy(tY[base+prevG:base+2*prevG], tY[base:base+prevG])
			copy(tZ[base+prevG:base+2*prevG], tZ[base:base+prevG])
			copy(tT[base+prevG:base+2*prevG], tT[base:base+prevG])
			pp := &posE[m].ypX[0]
			np := &negE[m].ypX[0]
			for g := range prevG {
				ptrsBuf[g] = [4]*uint32{pp, pp, pp, pp}
				ptrsBuf[prevG+g] = [4]*uint32{np, np, np, np}
			}
			addAffineBatchHelper(&tX[base], &tY[base], &tZ[base], &tT[base], ptrsBuf[:2*prevG], 320)
		}
	}

	// ONE 4-lane Montgomery batch inversion across ALL totalG groups (1 InvertPublic!).
	batchToAffine4x(tX, tY, tZ, prefix, ws.outYpX, ws.outYmX, ws.outT2d, ws.outNegT2d)
	for _, ch := range ws.chunks {
		for lg := range ch.numG {
			g := ch.groupOff + lg
			ypX := &ws.outYpX[g]
			ymX := &ws.outYmX[g]
			t2d := &ws.outT2d[g]
			negT2d := &ws.outNegT2d[g]
			for lane := range 4 {
				idx := lg*4 + lane
				if idx >= ch.half {
					continue
				}
				pos := &ch.dst.entries[idx]
				neg := &ch.dst.entries[32+idx]
				for k := range 10 {
					vYp := uint32(ypX.L[k][lane])
					vYm := uint32(ymX.L[k][lane])
					vT := uint32(t2d.L[k][lane])
					vNT := uint32(negT2d.L[k][lane])
					pos.ypX[k] = vYp
					pos.ymX[k] = vYm
					pos.t2d[k] = vT
					neg.ypX[k] = vYm
					neg.ymX[k] = vYp
					neg.t2d[k] = vNT
				}
			}
		}
	}
	return tablesA, tablesR
}

func addAffineBatchHelper(X, Y, Z, T *field.Fe4x, ptrs [][4]*uint32, stride int) {
	if field.CombAddAffineBatch4x(X, Y, Z, T, &ptrs[0], len(ptrs), stride) {
		return
	}
	var qYpX, qYmX, qT2d field.Fe4x
	xSlice := (*[1 << 20]field.Fe4x)(ptrCastFe4x(X))
	ySlice := (*[1 << 20]field.Fe4x)(ptrCastFe4x(Y))
	zSlice := (*[1 << 20]field.Fe4x)(ptrCastFe4x(Z))
	tSlice := (*[1 << 20]field.Fe4x)(ptrCastFe4x(T))
	step := 0
	if stride != 0 {
		step = 1
	}
	for i := range ptrs {
		gatherPtrs4x(ptrs[i], &qYpX, &qYmX, &qT2d)
		idx := i * step
		field.CombAddAffine4x(&xSlice[idx], &ySlice[idx], &zSlice[idx], &tSlice[idx], &qYpX, &qYmX, &qT2d)
	}
}

func gatherPtrs4x(p [4]*uint32, outYpX, outYmX, outT2d *field.Fe4x) {
	e0 := (*affineEntry10)(ptrCastU32(p[0]))
	e1 := (*affineEntry10)(ptrCastU32(p[1]))
	e2 := (*affineEntry10)(ptrCastU32(p[2]))
	e3 := (*affineEntry10)(ptrCastU32(p[3]))
	for k := range 10 {
		outYpX.L[k] = [4]uint64{uint64(e0.ypX[k]), uint64(e1.ypX[k]), uint64(e2.ypX[k]), uint64(e3.ypX[k])}
		outYmX.L[k] = [4]uint64{uint64(e0.ymX[k]), uint64(e1.ymX[k]), uint64(e2.ymX[k]), uint64(e3.ymX[k])}
		outT2d.L[k] = [4]uint64{uint64(e0.t2d[k]), uint64(e1.t2d[k]), uint64(e2.t2d[k]), uint64(e3.t2d[k])}
	}
}

func extractGroupRow256(tbl *signedTable6, scalars []u256, ptrs *[64][4]*uint32) {
	k := len(scalars)
	var s0 u256
	s0[0] = ^((scalars[0][0] >> 1) | (scalars[0][1] << 63))
	s0[1] = ^((scalars[0][1] >> 1) | (scalars[0][2] << 63))
	s0[2] = ^((scalars[0][2] >> 1) | (scalars[0][3] << 63))
	s0[3] = ^(scalars[0][3] >> 1) & 0x7fffffffffffffff

	var diff [5]u256
	for m := 1; m < k; m++ {
		d0 := scalars[m][0] ^ scalars[0][0]
		d1 := scalars[m][1] ^ scalars[0][1]
		d2 := scalars[m][2] ^ scalars[0][2]
		d3 := scalars[m][3] ^ scalars[0][3]
		diff[m-1][0] = (d0 >> 1) | (d1 << 63)
		diff[m-1][1] = (d1 >> 1) | (d2 << 63)
		diff[m-1][2] = (d2 >> 1) | (d3 << 63)
		diff[m-1][3] = d3 >> 1
	}

	for w := range 4 {
		wS0 := s0[w]
		wD0, wD1, wD2, wD3, wD4 := diff[0][w], diff[1][w], diff[2][w], diff[3][w], diff[4][w]
		baseG := w * 16
		for g := range 16 {
			for lane := range 4 {
				idx := ((wS0 & 1) << 5) |
					(wD0 & 1) |
					((wD1 & 1) << 1) |
					((wD2 & 1) << 2) |
					((wD3 & 1) << 3) |
					((wD4 & 1) << 4)
				ptrs[baseG+g][lane] = &tbl.entries[idx].ypX[0]
				wS0 >>= 1
				wD0 >>= 1
				wD1 >>= 1
				wD2 >>= 1
				wD3 >>= 1
				wD4 >>= 1
			}
		}
	}
}

func extractGroupRow128(tbl *signedTable6, zLo, zHi []uint64, ptrs *[32][4]*uint32) {
	k := len(zLo)
	s0Lo := ^((zLo[0] >> 1) | (zHi[0] << 63))
	s0Hi := ^(zHi[0] >> 1) & 0x7fffffffffffffff

	var dLo, dHi [5]uint64
	for m := 1; m < k; m++ {
		x0 := zLo[m] ^ zLo[0]
		x1 := zHi[m] ^ zHi[0]
		dLo[m-1] = (x0 >> 1) | (x1 << 63)
		dHi[m-1] = x1 >> 1
	}

	sArr := [2]uint64{s0Lo, s0Hi}
	for w := range 2 {
		wS0 := sArr[w]
		var wD0, wD1, wD2, wD3, wD4 uint64
		if w == 0 {
			wD0, wD1, wD2, wD3, wD4 = dLo[0], dLo[1], dLo[2], dLo[3], dLo[4]
		} else {
			wD0, wD1, wD2, wD3, wD4 = dHi[0], dHi[1], dHi[2], dHi[3], dHi[4]
		}
		baseG := w * 16
		for g := range 16 {
			for lane := range 4 {
				idx := ((wS0 & 1) << 5) |
					(wD0 & 1) |
					((wD1 & 1) << 1) |
					((wD2 & 1) << 2) |
					((wD3 & 1) << 3) |
					((wD4 & 1) << 4)
				ptrs[baseG+g][lane] = &tbl.entries[idx].ypX[0]
				wS0 >>= 1
				wD0 >>= 1
				wD1 >>= 1
				wD2 >>= 1
				wD3 >>= 1
				wD4 >>= 1
			}
		}
	}
}

// VerifyBatchFast checks sum_i [z_i S_i mod l]B - sum_i [z_i k_i mod 8l]A_i - sum_i [z_i]R_i == O
// using Chapter 8's asymmetric signed-sum tables, 4-lane parallel decompression,
// 4-lane Montgomery batch inversion (1 InvertPublic), fused horizontal 4-lane
// CombAddAffineBatch4x row accumulation, fused 256-bit CombineBitAccs4x final
// chain, repeated-public-key deduplication, and pooled zero-GC workspace.
func VerifyBatchFast(pubKeys, sigRs [][]byte, ks, Ss []*Scalar, zLo, zHi []uint64) bool {
	n := len(pubKeys)
	if n == 0 {
		return true
	}
	if n == 1 {
		return VerifySignatureFast(pubKeys[0], sigRs[0], ks[0], Ss[0])
	}

	ws := batchWorkPool.Get().(*batchWorkspace)
	defer batchWorkPool.Put(ws)

	// 1. Deduplicate repeated public keys (Chapter 8).
	ws.uniqPubs = ws.uniqPubs[:0]
	ws.pubIdx = growSlice(ws.pubIdx, n)
	pubIdx := ws.pubIdx
	if n <= 64 {
		var uniqK0 [64]uint64
		for i := range n {
			k0 := binary.LittleEndian.Uint64(pubKeys[i][0:8])
			found := -1
			for j := range len(ws.uniqPubs) {
				if uniqK0[j] == k0 && bytes.Equal(ws.uniqPubs[j], pubKeys[i]) {
					found = j
					break
				}
			}
			if found < 0 {
				found = len(ws.uniqPubs)
				uniqK0[found] = k0
				ws.uniqPubs = append(ws.uniqPubs, pubKeys[i])
			}
			pubIdx[i] = found
		}
	} else {
		seen := make(map[[32]byte]int, n)
		for i := range n {
			var key [32]byte
			copy(key[:], pubKeys[i])
			if idx, ok := seen[key]; ok {
				pubIdx[i] = idx
			} else {
				idx = len(ws.uniqPubs)
				seen[key] = idx
				ws.uniqPubs = append(ws.uniqPubs, pubKeys[i])
			}
		}
	}
	u := len(ws.uniqPubs)

	// 2. Decompress all unique A_j (permissive) and all R_i (strict canonical) in 4-lane AVX2.
	ws.ptsR = growSlice(ws.ptsR, n)
	if !DecompressBatch4x(sigRs, ws.ptsR, true) {
		return false
	}
	ws.ptsA = growSlice(ws.ptsA, u)
	if !DecompressBatch4x(ws.uniqPubs, ws.ptsA, false) {
		return false
	}

	// 3. Make all 128-bit weights z_i odd, compute sTotal = sum(z_i * S_i) mod l,
	//    and merge aScalars[uid] = sum(z_i * k_i) mod 8*l.
	ws.oddZLo = growSlice(ws.oddZLo, n)
	ws.aScalars = growSlice(ws.aScalars, u)
	clear(ws.aScalars)
	oddZLo, aScalars := ws.oddZLo, ws.aScalars

	var sTotal Scalar
	var zBytes [32]byte
	lWords := u256{0x5812631a5cf5d3ed, 0x14def9dea2f79cd6, 0, 0x1000000000000000}

	for i := range n {
		zlo := zLo[i] | 1
		oddZLo[i] = zlo
		binary.LittleEndian.PutUint64(zBytes[0:8], zlo)
		binary.LittleEndian.PutUint64(zBytes[8:16], zHi[i])

		var zSc, prod Scalar
		zSc.SetCanonicalBytes(zBytes[:])
		prod.Multiply(&zSc, Ss[i])
		sTotal.Add(&sTotal, &prod)

		prod.Multiply(&zSc, ks[i])
		mL := u256FromBytes(prod.Bytes())
		k0 := binary.LittleEndian.Uint64(ks[i].Bytes()[0:8])
		want8 := (zlo * k0) & 7
		t := (5 * (want8 - (mL[0] & 7))) & 7
		term := mL.mulAddSmall(t, lWords)

		uid := pubIdx[i]
		aScalars[uid] = addMod8L(aScalars[uid], term)
	}

	ws.extraPts = ws.extraPts[:0]
	for j := range u {
		if (aScalars[j][0] & 1) == 0 {
			aScalars[j] = aScalars[j].add(u256{1, 0, 0, 0})
			ws.extraPts = append(ws.extraPts, ws.ptsA[j])
		}
	}

	ws.negA = growSlice(ws.negA, u)
	for j := range u {
		ws.negA[j].Negate(&ws.ptsA[j])
	}
	ws.negR = growSlice(ws.negR, n)
	for i := range n {
		ws.negR[i].Negate(&ws.ptsR[i])
	}

	// Choose optimal asymmetric group sizes: A spans 64 4-lane groups, R spans only 32.
	kA, kR := 6, 5
	if u < 20 {
		kA = 5
	}
	if n < 20 {
		kR = 4
	}

	// 4. Build signed-sum affine tables using 1 single InvertPublic!
	tablesA, tablesR := buildSignedTables(ws, ws.negA, ws.negR, kA, kR)

	// 5. Horizontal 4-lane row accumulation across 64 4-lane accumulators (256 bit positions).
	accX, accY, accZ, accT := &ws.accX, &ws.accY, &ws.accZ, &ws.accT
	ptrs256 := &ws.ptrs256
	ptrs128 := &ws.ptrs128

	{
		hi := min(kA, u)
		extractGroupRow256(&tablesA[0], aScalars[0:hi], ptrs256)
		var qYpX, qYmX, qT2d, dx, dy field.Fe4x
		for g := range 64 {
			gatherPtrs4x(ptrs256[g], &qYpX, &qYmX, &qT2d)
			dx.Sub(&qYpX, &qYmX)
			dy.Add(&qYpX, &qYmX)
			accX[g].Add(&dx, &dx)
			accY[g].Add(&dy, &dy)
			accZ[g] = pubFourFour
			accT[g].Mul(&dx, &dy)
		}
	}

	for c := 1; c < len(tablesA); c++ {
		lo := c * kA
		hi := min(lo+kA, u)
		extractGroupRow256(&tablesA[c], aScalars[lo:hi], ptrs256)
		addAffineBatchHelper(&accX[0], &accY[0], &accZ[0], &accT[0], ptrs256[:], 320)
	}

	for c := range tablesR {
		lo := c * kR
		hi := min(lo+kR, n)
		extractGroupRow128(&tablesR[c], oddZLo[lo:hi], zHi[lo:hi], ptrs128)
		addAffineBatchHelper(&accX[0], &accY[0], &accZ[0], &accT[0], ptrs128[:], 320)
	}

	// 6. Convert all 64 4-lane accumulators to 256 projCached4x points in parallel.
	bitCached := &ws.bitCached
	var cYpX, cYmX, cZ2, cT2d field.Fe4x
	for g := range 64 {
		cYpX.Add(&accY[g], &accX[g])
		cYmX.Sub(&accY[g], &accX[g])
		cZ2.Add(&accZ[g], &accZ[g])
		cT2d.Mul(&accT[g], &pubD2Four)
		transpose4x4Point(&cYpX, &cYmX, &cZ2, &cT2d,
			&bitCached[4*g], &bitCached[4*g+1], &bitCached[4*g+2], &bitCached[4*g+3])
	}

	// 7. Evaluate 4 column sums of [sTotal]B via public comb.
	var cols [4]field.Fe4x
	GetPublicBaseComb().EvalColumns(&sTotal, &cols[0], &cols[1], &cols[2], &cols[3])

	// 8. Run fused 256-bit final chain (folding [sTotal]B cols into bits 3..0).
	var total field.Fe4x
	if !field.CombineBitAccs4x(&total, &bitCached[0], 256, &cols) {
		total.Pack4(&identity.x, &identity.y, &identity.z, &identity.t)
		for i := 255; i >= 0; i-- {
			if i < 255 {
				field.PointDoubleN4x(&total, 1)
			}
			field.PointAdd4x(&total, &total, &bitCached[i])
			if i <= 3 {
				field.PointAdd4x(&total, &total, &cols[i])
			}
		}
	}

	// 9. Add bit-0 compensation +A_j for any even aScalars[j].
	if len(ws.extraPts) > 0 {
		mult4 := getProjCachedMult4()
		var p4, pc4 field.Fe4x
		for i := range ws.extraPts {
			p4.Pack4(&ws.extraPts[i].x, &ws.extraPts[i].y, &ws.extraPts[i].z, &ws.extraPts[i].t)
			field.PointToProjCached4x(&pc4, &p4, mult4)
			field.PointAdd4x(&total, &total, &pc4)
		}
	}

	return isIdentity4x(&total)
}
