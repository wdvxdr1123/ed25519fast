// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build amd64 && !purego

#include "textflag.h"

// Batched constant-time VPSHUFB table scans and 4-lane parallel affine
// Edwards additions for the signed multi-comb (Chapter 5).

// Shuffle & mask constants (32-byte aligned):
// +0:   shuf_digits = repeat low byte of each uint16 4x: 0x0202020200000000, 0x0606060604040404
// +32:  mask_idx    = 0x7e7e7e7e7e7e7e7e (bits 1..6)
// +64:  byte_offs   = 0x0302010003020100
// +96:  add_70      = 0x7070707070707070 (128 - 16)
// +128: sub_10      = 0x1010101010101010 (16 bytes per group of 4 uint32s)
// +160: const_one   = (1, 1, 1, 1) as uint64
DATA combConsts<>+0(SB)/8,   $0x0202020200000000
DATA combConsts<>+8(SB)/8,   $0x0606060604040404
DATA combConsts<>+16(SB)/8,  $0x0202020200000000
DATA combConsts<>+24(SB)/8,  $0x0606060604040404
DATA combConsts<>+32(SB)/8,  $0x7e7e7e7e7e7e7e7e
DATA combConsts<>+40(SB)/8,  $0x7e7e7e7e7e7e7e7e
DATA combConsts<>+48(SB)/8,  $0x7e7e7e7e7e7e7e7e
DATA combConsts<>+56(SB)/8,  $0x7e7e7e7e7e7e7e7e
DATA combConsts<>+64(SB)/8,  $0x0302010003020100
DATA combConsts<>+72(SB)/8,  $0x0302010003020100
DATA combConsts<>+80(SB)/8,  $0x0302010003020100
DATA combConsts<>+88(SB)/8,  $0x0302010003020100
DATA combConsts<>+96(SB)/8,  $0x7070707070707070
DATA combConsts<>+104(SB)/8, $0x7070707070707070
DATA combConsts<>+112(SB)/8, $0x7070707070707070
DATA combConsts<>+120(SB)/8, $0x7070707070707070
DATA combConsts<>+128(SB)/8, $0x1010101010101010
DATA combConsts<>+136(SB)/8, $0x1010101010101010
DATA combConsts<>+144(SB)/8, $0x1010101010101010
DATA combConsts<>+152(SB)/8, $0x1010101010101010
DATA combConsts<>+160(SB)/8, $0x0000000000000001
DATA combConsts<>+168(SB)/8, $0x0000000000000001
DATA combConsts<>+176(SB)/8, $0x0000000000000001
DATA combConsts<>+184(SB)/8, $0x0000000000000001
GLOBL combConsts<>(SB), RODATA|NOPTR, $192

// Internal helper: scanOneFe4x_sub
// SI = table pointer (numGroups * 5 YMMs = numGroups * 160 bytes)
// CX = numGroups (1..16)
// DI = output *Fe4x
// Y14 = initial control bytes (preserved via Y11 copy)
// Uses Y0..Y4 (accumulators), Y5..Y9 (unpack), Y10 (tmp), Y11 (bytes), Y12 (order), Y13 (add70), Y15 (sub10).
TEXT scanOneFe4x_sub<>(SB), NOSPLIT|NOFRAME, $0
	VMOVDQA Y14, Y11
	VMOVDQU combConsts<>+96(SB), Y13   // 0x70
	VMOVDQU combConsts<>+128(SB), Y15  // 0x10
	VPXOR   X0, X0, X0
	VPXOR   X1, X1, X1
	VPXOR   X2, X2, X2
	VPXOR   X3, X3, X3
	VPXOR   X4, X4, X4
	MOVQ    CX, AX

scan1_loop:
	VPADDUSB Y13, Y11, Y12
	VPSUBB   Y15, Y11, Y11

	VMOVDQU 0(SI), Y10;   VPSHUFB Y12, Y10, Y10; VPOR Y10, Y0, Y0
	VMOVDQU 32(SI), Y10;  VPSHUFB Y12, Y10, Y10; VPOR Y10, Y1, Y1
	VMOVDQU 64(SI), Y10;  VPSHUFB Y12, Y10, Y10; VPOR Y10, Y2, Y2
	VMOVDQU 96(SI), Y10;  VPSHUFB Y12, Y10, Y10; VPOR Y10, Y3, Y3
	VMOVDQU 128(SI), Y10; VPSHUFB Y12, Y10, Y10; VPOR Y10, Y4, Y4

	ADDQ $160, SI
	DECQ AX
	JNE  scan1_loop

	// Unpack 5 limb-pairs (even in low 128-bit lane, odd in high 128-bit lane)
	// into 10 uint64x4 vectors in Fe4x.
	VPMOVZXDQ X0, Y5;  VEXTRACTI128 $1, Y0, X10; VPMOVZXDQ X10, Y6
	VMOVDQU   Y5, 0(DI);   VMOVDQU Y6, 32(DI)
	VPMOVZXDQ X1, Y5;  VEXTRACTI128 $1, Y1, X10; VPMOVZXDQ X10, Y6
	VMOVDQU   Y5, 64(DI);  VMOVDQU Y6, 96(DI)
	VPMOVZXDQ X2, Y5;  VEXTRACTI128 $1, Y2, X10; VPMOVZXDQ X10, Y6
	VMOVDQU   Y5, 128(DI); VMOVDQU Y6, 160(DI)
	VPMOVZXDQ X3, Y5;  VEXTRACTI128 $1, Y3, X10; VPMOVZXDQ X10, Y6
	VMOVDQU   Y5, 192(DI); VMOVDQU Y6, 224(DI)
	VPMOVZXDQ X4, Y5;  VEXTRACTI128 $1, Y4, X10; VPMOVZXDQ X10, Y6
	VMOVDQU   Y5, 256(DI); VMOVDQU Y6, 288(DI)
	RET

// scanAffine4xAVX2 performs a batched constant-time VPSHUFB lookup for 4 lanes
// simultaneously across a woven affineCached table of numGroups*4 entries
// (numGroups <= 16, i.e. up to 64 entries), and conditionally negates each lane
// according to digits[j] & 1.
//
// Table layout:
//   [0 .. numGroups*160):                  YpX woven groups
//   [numGroups*160 .. 2*numGroups*160):    YmX woven groups
//   [2*numGroups*160 .. 3*numGroups*160):  T2d woven groups
//
// func scanAffine4xAVX2(outYpX, outYmX, outT2d *Fe4x, table *uint32, numGroups int, digits *[4]uint16)
TEXT ·scanAffine4xAVX2(SB), NOSPLIT, $0-48
	MOVQ table+24(FP), SI
	MOVQ numGroups+32(FP), CX
	MOVQ digits+40(FP), R9

	// Build control bytes Y14 = [4*idx_j + {0,1,2,3}] in both 128-bit lanes.
	VMOVQ       (R9), X14
	VINSERTI128 $1, X14, Y14, Y14
	VPSHUFB     combConsts<>+0(SB), Y14, Y14
	VPAND       combConsts<>+32(SB), Y14, Y14
	VPADDB      Y14, Y14, Y14
	VPOR        combConsts<>+64(SB), Y14, Y14

	// Scan YpX (SI advances automatically to YmX!)
	MOVQ outYpX+0(FP), DI
	CALL scanOneFe4x_sub<>(SB)

	// Scan YmX (SI advances automatically to T2d!)
	MOVQ outYmX+8(FP), DI
	CALL scanOneFe4x_sub<>(SB)

	// Scan T2d
	MOVQ outT2d+16(FP), DI
	CALL scanOneFe4x_sub<>(SB)

	// Build 64-bit sign mask Y15 = (-sign_0, -sign_1, -sign_2, -sign_3)
	VMOVQ     (R9), X15
	VPMOVZXWQ X15, Y15
	VPAND     combConsts<>+160(SB), Y15, Y15
	VPXOR     X14, X14, X14
	VPSUBQ    Y15, Y14, Y15

	// Conditionally swap outYpX <-> outYmX where Y15 == -1
	MOVQ outYpX+0(FP), SI
	MOVQ outYmX+8(FP), DX
	XORQ AX, AX
scan_swap_loop:
	VMOVDQU (SI)(AX*1), Y0
	VMOVDQU (DX)(AX*1), Y1
	VPXOR   Y1, Y0, Y2
	VPAND   Y15, Y2, Y2
	VPXOR   Y2, Y0, Y0
	VPXOR   Y2, Y1, Y1
	VMOVDQU Y0, (SI)(AX*1)
	VMOVDQU Y1, (DX)(AX*1)
	ADDQ    $32, AX
	CMPQ    AX, $320
	JNE     scan_swap_loop

	// Conditionally negate outT2d where Y15 == -1: Y1 = 2*p - Y0, blend, carry once.
	MOVQ    outT2d+16(FP), DI
	VMOVDQU ·fe4xConsts+96(SB), Y12   // 2*p0
	VMOVDQU ·fe4xConsts+128(SB), Y13  // 2*pe
	VMOVDQU ·fe4xConsts+160(SB), Y14  // 2*po

#define COND_NEG_LIMB(off, twoP, dstReg) \
	VMOVDQU   off(DI), Y10; \
	VPSUBQ    Y10, twoP, Y11; \
	VPBLENDVB Y15, Y11, Y10, dstReg

	COND_NEG_LIMB(0,   Y12, Y5)
	COND_NEG_LIMB(32,  Y14, Y0)
	COND_NEG_LIMB(64,  Y13, Y6)
	COND_NEG_LIMB(96,  Y14, Y1)
	COND_NEG_LIMB(128, Y13, Y7)
	COND_NEG_LIMB(160, Y14, Y2)
	COND_NEG_LIMB(192, Y13, Y8)
	COND_NEG_LIMB(224, Y14, Y3)
	COND_NEG_LIMB(256, Y13, Y9)
	COND_NEG_LIMB(288, Y14, Y4)

	// 1-pass carry on outT2d so limbs stay < 2^26 + 38 / < 2^25 + 3
	VMOVDQU ·fe4xConsts+32(SB), Y10
	VMOVDQU ·fe4xConsts+64(SB), Y11
	VPSRLQ $26, Y5, Y12; VPAND Y10, Y5, Y5; VPADDQ Y12, Y0, Y0
	VPSRLQ $26, Y6, Y13; VPAND Y10, Y6, Y6; VPADDQ Y13, Y1, Y1
	VPSRLQ $26, Y7, Y14; VPAND Y10, Y7, Y7; VPADDQ Y14, Y2, Y2
	VPSRLQ $26, Y8, Y15; VPAND Y10, Y8, Y8; VPADDQ Y15, Y3, Y3
	VPSRLQ $26, Y9, Y12; VPAND Y10, Y9, Y9; VPADDQ Y12, Y4, Y4
	VPSRLQ $25, Y0, Y12; VPAND Y11, Y0, Y0; VPADDQ Y12, Y6, Y6
	VPSRLQ $25, Y1, Y13; VPAND Y11, Y1, Y1; VPADDQ Y13, Y7, Y7
	VPSRLQ $25, Y2, Y14; VPAND Y11, Y2, Y2; VPADDQ Y14, Y8, Y8
	VPSRLQ $25, Y3, Y15; VPAND Y11, Y3, Y3; VPADDQ Y15, Y9, Y9
	VPSRLQ $25, Y4, Y12; VPAND Y11, Y4, Y4
	VPSLLQ $4, Y12, Y13; VPSLLQ $1, Y12, Y14; VPADDQ Y12, Y13, Y13; VPADDQ Y14, Y13, Y13; VPADDQ Y13, Y5, Y5

	VMOVDQU Y5, 0(DI);   VMOVDQU Y0, 32(DI)
	VMOVDQU Y6, 64(DI);  VMOVDQU Y1, 96(DI)
	VMOVDQU Y7, 128(DI); VMOVDQU Y2, 160(DI)
	VMOVDQU Y8, 192(DI); VMOVDQU Y3, 224(DI)
	VMOVDQU Y9, 256(DI); VMOVDQU Y4, 288(DI)
	VZEROUPPER
	RET

// CARRY_STORE(dst): 1-pass carry on (Y5,Y0,Y6,Y1,Y7,Y2,Y8,Y3,Y9,Y4) and store to dst.
#define CARRY_STORE(dst) \
	VMOVDQU ·fe4xConsts+32(SB), Y10; \
	VMOVDQU ·fe4xConsts+64(SB), Y11; \
	VPSRLQ $26, Y5, Y12; VPAND Y10, Y5, Y5; VPADDQ Y12, Y0, Y0; \
	VPSRLQ $26, Y6, Y13; VPAND Y10, Y6, Y6; VPADDQ Y13, Y1, Y1; \
	VPSRLQ $26, Y7, Y14; VPAND Y10, Y7, Y7; VPADDQ Y14, Y2, Y2; \
	VPSRLQ $26, Y8, Y15; VPAND Y10, Y8, Y8; VPADDQ Y15, Y3, Y3; \
	VPSRLQ $26, Y9, Y12; VPAND Y10, Y9, Y9; VPADDQ Y12, Y4, Y4; \
	VPSRLQ $25, Y0, Y12; VPAND Y11, Y0, Y0; VPADDQ Y12, Y6, Y6; \
	VPSRLQ $25, Y1, Y13; VPAND Y11, Y1, Y1; VPADDQ Y13, Y7, Y7; \
	VPSRLQ $25, Y2, Y14; VPAND Y11, Y2, Y2; VPADDQ Y14, Y8, Y8; \
	VPSRLQ $25, Y3, Y15; VPAND Y11, Y3, Y3; VPADDQ Y15, Y9, Y9; \
	VPSRLQ $25, Y4, Y12; VPAND Y11, Y4, Y4; \
	VPMULUDQ ·fe4xConsts+0(SB), Y12, Y13; VPADDQ Y13, Y5, Y5; \
	VMOVDQU Y5, 0(dst);   VMOVDQU Y0, 32(dst); \
	VMOVDQU Y6, 64(dst);  VMOVDQU Y1, 96(dst); \
	VMOVDQU Y7, 128(dst); VMOVDQU Y2, 160(dst); \
	VMOVDQU Y8, 192(dst); VMOVDQU Y3, 224(dst); \
	VMOVDQU Y9, 256(dst); VMOVDQU Y4, 288(dst)

// CARRY_MEM_PTR(ptr): 1-pass carry in-place on Fe4x at ptr using Y0..Y15.
#define CARRY_MEM_PTR(ptr) \
	VMOVDQU 0(ptr), Y5;   VMOVDQU 32(ptr), Y0; \
	VMOVDQU 64(ptr), Y6;  VMOVDQU 96(ptr), Y1; \
	VMOVDQU 128(ptr), Y7; VMOVDQU 160(ptr), Y2; \
	VMOVDQU 192(ptr), Y8; VMOVDQU 224(ptr), Y3; \
	VMOVDQU 256(ptr), Y9; VMOVDQU 288(ptr), Y4; \
	CARRY_STORE(ptr)

#define CADD_PRE(off, twoP) \
	VMOVDQU off(DX), Y10; \
	VMOVDQU off(SI), Y11; \
	VPADDQ  Y11, Y10, Y15; \
	VMOVDQU Y15, off(DI); \
	VPADDQ  twoP, Y10, Y10; \
	VPSUBQ  Y11, Y10, Y10; \
	VMOVDQU Y10, off(R9)

#define CADD_EH(off, twoP, dstReg) \
	VMOVDQU off(SI), Y10; \
	VMOVDQU off(DX), Y11; \
	VPADDQ  Y11, Y10, Y15; \
	VMOVDQU Y15, off(DX); \
	VPADDQ  twoP, Y10, dstReg; \
	VPSUBQ  Y11, dstReg, dstReg

#define CADD_GF(off, twoP, dstReg) \
	VMOVDQU off(SI), Y10; \
	VPADDQ  Y10, Y10, Y10; \
	VMOVDQU off(DX), Y11; \
	VPADDQ  Y11, Y10, Y15; \
	VMOVDQU Y15, off(DX); \
	VPADDQ  twoP, Y10, dstReg; \
	VPSUBQ  Y11, dstReg, dstReg

// combAddAffine4x_sub performs one 4-lane parallel affine addition into (X,Y,Z,T):
//   R8:  1760-byte scratch (0..479 mul, 480 tmpA, 800 tmpB, 1120 tmpC, 1440 tmpD)
//   R11: pointer to [4]*Fe4x {X, Y, Z, T}
//   R13, R14, R15: qYpX (carried), qYmX (carried), qT2d (<= 2p) pointers
// Preserves BX, CX, R8, R10, R11, R12, R13, R14, R15.
TEXT combAddAffine4x_sub<>(SB), NOSPLIT|NOFRAME, $0
	// 1. tmpA = Y + X (< 2p, uncarried), tmpB = Y - X + 2p (< 3p, uncarried)
	MOVQ 0(R11), SI
	MOVQ 8(R11), DX
	LEAQ 480(R8), DI
	LEAQ 800(R8), R9
	VMOVDQU ·fe4xConsts+96(SB), Y12
	VMOVDQU ·fe4xConsts+128(SB), Y13
	VMOVDQU ·fe4xConsts+160(SB), Y14
	CADD_PRE(0, Y12);   CADD_PRE(32, Y14)
	CADD_PRE(64, Y13);  CADD_PRE(96, Y14)
	CADD_PRE(128, Y13); CADD_PRE(160, Y14)
	CADD_PRE(192, Y13); CADD_PRE(224, Y14)
	CADD_PRE(256, Y13); CADD_PRE(288, Y14)

	// 2. Round 1 (3 muls): put tightly-carried operand in SI, uncarried in DX.
	//    PP = qYpX * tmpA, MM = qYmX * tmpB, TT2d = T * qT2d
	MOVQ R13, SI;     LEAQ 480(R8), DX; LEAQ 480(R8), DI;  CALL ·feMul4x_sub(SB)
	MOVQ R14, SI;     LEAQ 800(R8), DX; LEAQ 800(R8), DI;  CALL ·feMul4x_sub(SB)
	MOVQ 24(R11), SI; MOVQ R15, DX;     LEAQ 1120(R8), DI; CALL ·feMul4x_sub(SB)

	// 3. E = carry(PP - MM + 2p) -> tmpA, H = PP + MM (< 2p, uncarried) -> tmpB
	LEAQ 480(R8), SI
	LEAQ 800(R8), DX
	VMOVDQU ·fe4xConsts+96(SB), Y12
	VMOVDQU ·fe4xConsts+128(SB), Y13
	VMOVDQU ·fe4xConsts+160(SB), Y14
	CADD_EH(0, Y12, Y5);   CADD_EH(32, Y14, Y0)
	CADD_EH(64, Y13, Y6);  CADD_EH(96, Y14, Y1)
	CADD_EH(128, Y13, Y7); CADD_EH(160, Y14, Y2)
	CADD_EH(192, Y13, Y8); CADD_EH(224, Y14, Y3)
	CADD_EH(256, Y13, Y9); CADD_EH(288, Y14, Y4)
	CARRY_STORE(SI)

	// 4. G = 2*Z + TT2d (< 3p, uncarried) -> tmpC, F = carry(2*Z - TT2d + 2p) -> tmpD
	MOVQ 16(R11), SI
	LEAQ 1120(R8), DX
	LEAQ 1440(R8), DI
	VMOVDQU ·fe4xConsts+96(SB), Y12
	VMOVDQU ·fe4xConsts+128(SB), Y13
	VMOVDQU ·fe4xConsts+160(SB), Y14
	CADD_GF(0, Y12, Y5);   CADD_GF(32, Y14, Y0)
	CADD_GF(64, Y13, Y6);  CADD_GF(96, Y14, Y1)
	CADD_GF(128, Y13, Y7); CADD_GF(160, Y14, Y2)
	CADD_GF(192, Y13, Y8); CADD_GF(224, Y14, Y3)
	CADD_GF(256, Y13, Y9); CADD_GF(288, Y14, Y4)
	CARRY_STORE(DI)

	// 5. Round 2 (4 muls): X=E*F, Y=H*G (19*H_s < 2^32), Z=F*G (F carried in SI), T=E*H
	LEAQ 480(R8), SI;  LEAQ 1440(R8), DX; MOVQ 0(R11), DI;  CALL ·feMul4x_sub(SB)
	LEAQ 800(R8), SI;  LEAQ 1120(R8), DX; MOVQ 8(R11), DI;  CALL ·feMul4x_sub(SB)
	LEAQ 1440(R8), SI; LEAQ 1120(R8), DX; MOVQ 16(R11), DI; CALL ·feMul4x_sub(SB)
	LEAQ 480(R8), SI;  LEAQ 800(R8), DX;  MOVQ 24(R11), DI; CALL ·feMul4x_sub(SB)
	RET

// combAddAffine4xAVX2 adds 4 affineCached points (qYpX, qYmX, qT2d) into 4
// independent Extended Edwards accumulators (X, Y, Z, T) in parallel (one point
// per AVX2 lane) in a single fused assembly routine (7 feMul4x_sub calls).
//
// func combAddAffine4xAVX2(X, Y, Z, T, qYpX, qYmX, qT2d *Fe4x)
TEXT ·combAddAffine4xAVX2(SB), $1808-56
	// MXCSR guard
	MOVL    $0x00001fbf, 1792(SP)
	STMXCSR 1792(SP)
	MOVL    1792(SP), AX
	ORL     $0x3f, 1792(SP)
	CMPL    AX, 1792(SP)
	JEQ     cadd_flagged
	LDMXCSR 1792(SP)
	LFENCE
cadd_flagged:

	LEAQ 31(SP), R8
	ANDQ $-32, R8
	LEAQ X+0(FP), R11
	MOVQ qYpX+32(FP), R13
	MOVQ qYmX+40(FP), R14
	MOVQ qT2d+48(FP), R15
	CALL combAddAffine4x_sub<>(SB)
	VZEROUPPER
	RET

// GATHER10 gathers 4 affineEntry10 coordinates (at byte offset `off` from SI,DX,DI,AX)
// into 10 [4]uint64 vectors at `dst` using 256-bit AVX2 4x4 in-lane transpose for
// limbs 0..7 (halving loads and cutting 4 Port-5 shuffles per coordinate).
#define GATHER10(off, dst) \
	VMOVDQU      (off+0)(SI), Y0; \
	VMOVDQU      (off+0)(DX), Y1; \
	VMOVDQU      (off+0)(DI), Y2; \
	VMOVDQU      (off+0)(AX), Y3; \
	VPUNPCKLDQ   Y1, Y0, Y4; \
	VPUNPCKLDQ   Y3, Y2, Y5; \
	VPUNPCKLQDQ  Y5, Y4, Y6; \
	VPMOVZXDQ    X6, Y8; VMOVDQU Y8, 0(dst); \
	VEXTRACTI128 $1, Y6, X8; VPMOVZXDQ X8, Y8; VMOVDQU Y8, 128(dst); \
	VPUNPCKHQDQ  Y5, Y4, Y7; \
	VPMOVZXDQ    X7, Y9; VMOVDQU Y9, 32(dst); \
	VEXTRACTI128 $1, Y7, X9; VPMOVZXDQ X9, Y9; VMOVDQU Y9, 160(dst); \
	VPUNPCKHDQ   Y1, Y0, Y4; \
	VPUNPCKHDQ   Y3, Y2, Y5; \
	VPUNPCKLQDQ  Y5, Y4, Y6; \
	VPMOVZXDQ    X6, Y8; VMOVDQU Y8, 64(dst); \
	VEXTRACTI128 $1, Y6, X8; VPMOVZXDQ X8, Y8; VMOVDQU Y8, 192(dst); \
	VPUNPCKHQDQ  Y5, Y4, Y7; \
	VPMOVZXDQ    X7, Y9; VMOVDQU Y9, 96(dst); \
	VEXTRACTI128 $1, Y7, X9; VPMOVZXDQ X9, Y9; VMOVDQU Y9, 224(dst); \
	VMOVQ        (off+32)(SI), X0; \
	VMOVQ        (off+32)(DX), X1; \
	VMOVQ        (off+32)(DI), X2; \
	VMOVQ        (off+32)(AX), X3; \
	VPUNPCKLDQ   X1, X0, X4; \
	VPUNPCKLDQ   X3, X2, X5; \
	VPUNPCKLQDQ  X5, X4, X6; VPMOVZXDQ X6, Y6; VMOVDQU Y6, 256(dst); \
	VPUNPCKHQDQ  X5, X4, X7; VPMOVZXDQ X7, Y7; VMOVDQU Y7, 288(dst)

// combAddAffineBatchAVX2 gathers and adds `count` groups of 4 affineEntry10
// points into (X, Y, Z, T) in a single AVX2 call with zero intermediate VZEROUPPERs.
// Public verification only (no MXCSR guard needed).
//
// Stack layout (2720 bytes):
//   0..479(SP):    480-byte mul scratch (R8)
//   480..799(SP):  320-byte tmpA
//   800..1119(SP): 320-byte tmpB
//   1120..1439(SP): 320-byte tmpC
//   1440..1759(SP): 320-byte tmpD
//   1760..2079(SP): 320-byte qYpX (R13)
//   2080..2399(SP): 320-byte qYmX (R14)
//   2400..2719(SP): 320-byte qT2d (R15)
//
// func combAddAffineBatchAVX2(X, Y, Z, T *Fe4x, ptrs *[4]*uint32, count int, accStride int)
TEXT ·combAddAffineBatchAVX2(SB), $2752-56
	MOVQ ptrs+32(FP), BX
	MOVQ count+40(FP), CX
	CMPQ CX, $0
	JLE  cbatch_done

	LEAQ 31(SP), R8
	ANDQ $-32, R8
	LEAQ X+0(FP), R11
	LEAQ 1760(R8), R13
	LEAQ 2080(R8), R14
	LEAQ 2400(R8), R15

cbatch_loop:
	// Gather 4 cache-line-aligned 128-byte affineEntry10 entries (ypX +0, ymX +48, t2d +88)
	MOVQ 0(BX), SI
	MOVQ 8(BX), DX
	MOVQ 16(BX), DI
	MOVQ 24(BX), AX
	GATHER10(0, R13)
	GATHER10(48, R14)
	GATHER10(88, R15)

	CALL combAddAffine4x_sub<>(SB)

	MOVQ accStride+48(FP), AX
	ADDQ AX, X+0(FP)
	ADDQ AX, Y+8(FP)
	ADDQ AX, Z+16(FP)
	ADDQ AX, T+24(FP)

	ADDQ $32, BX
	DECQ CX
	JNE  cbatch_loop

cbatch_done:
	VZEROUPPER
	RET

// 16-entry 4-lane sign-mask table (512 bytes in RODATA):
// entry s (0..15) has qword lane l = -1 iff bit l of s is set, else 0.
DATA signMaskTable<>+0(SB)/8,   $0x0000000000000000
DATA signMaskTable<>+8(SB)/8,   $0x0000000000000000
DATA signMaskTable<>+16(SB)/8,  $0x0000000000000000
DATA signMaskTable<>+24(SB)/8,  $0x0000000000000000
DATA signMaskTable<>+32(SB)/8,  $0xffffffffffffffff
DATA signMaskTable<>+40(SB)/8,  $0x0000000000000000
DATA signMaskTable<>+48(SB)/8,  $0x0000000000000000
DATA signMaskTable<>+56(SB)/8,  $0x0000000000000000
DATA signMaskTable<>+64(SB)/8,  $0x0000000000000000
DATA signMaskTable<>+72(SB)/8,  $0xffffffffffffffff
DATA signMaskTable<>+80(SB)/8,  $0x0000000000000000
DATA signMaskTable<>+88(SB)/8,  $0x0000000000000000
DATA signMaskTable<>+96(SB)/8,  $0xffffffffffffffff
DATA signMaskTable<>+104(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+112(SB)/8, $0x0000000000000000
DATA signMaskTable<>+120(SB)/8, $0x0000000000000000
DATA signMaskTable<>+128(SB)/8, $0x0000000000000000
DATA signMaskTable<>+136(SB)/8, $0x0000000000000000
DATA signMaskTable<>+144(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+152(SB)/8, $0x0000000000000000
DATA signMaskTable<>+160(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+168(SB)/8, $0x0000000000000000
DATA signMaskTable<>+176(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+184(SB)/8, $0x0000000000000000
DATA signMaskTable<>+192(SB)/8, $0x0000000000000000
DATA signMaskTable<>+200(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+208(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+216(SB)/8, $0x0000000000000000
DATA signMaskTable<>+224(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+232(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+240(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+248(SB)/8, $0x0000000000000000
DATA signMaskTable<>+256(SB)/8, $0x0000000000000000
DATA signMaskTable<>+264(SB)/8, $0x0000000000000000
DATA signMaskTable<>+272(SB)/8, $0x0000000000000000
DATA signMaskTable<>+280(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+288(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+296(SB)/8, $0x0000000000000000
DATA signMaskTable<>+304(SB)/8, $0x0000000000000000
DATA signMaskTable<>+312(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+320(SB)/8, $0x0000000000000000
DATA signMaskTable<>+328(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+336(SB)/8, $0x0000000000000000
DATA signMaskTable<>+344(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+352(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+360(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+368(SB)/8, $0x0000000000000000
DATA signMaskTable<>+376(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+384(SB)/8, $0x0000000000000000
DATA signMaskTable<>+392(SB)/8, $0x0000000000000000
DATA signMaskTable<>+400(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+408(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+416(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+424(SB)/8, $0x0000000000000000
DATA signMaskTable<>+432(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+440(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+448(SB)/8, $0x0000000000000000
DATA signMaskTable<>+456(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+464(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+472(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+480(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+488(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+496(SB)/8, $0xffffffffffffffff
DATA signMaskTable<>+504(SB)/8, $0xffffffffffffffff
GLOBL signMaskTable<>(SB), RODATA|NOPTR, $512

// extractSigned7PtrsBMI2 extracts 9 tables x 4 columns of signed 7-tooth entry
// pointers directly into outPtrs (tblBase + m*8192 + idx*128) and 4-bit sign
// masks into outSign from an odd 252-bit scalar (w0..w3 < 2^252) using 32-bit BMI2 PEXTL.
//
// func extractSigned7PtrsBMI2(w0, w1, w2, w3 uint64, tblBase *uint32, outPtrs *[9][4]*uint32, outSign *[9]uint8)
TEXT ·extractSigned7PtrsBMI2(SB), NOSPLIT, $0-56
	MOVQ w0+0(FP), R8
	MOVQ w1+8(FP), R9
	MOVQ w2+16(FP), R10
	MOVQ w3+24(FP), R11
	MOVQ tblBase+32(FP), R14
	MOVQ outPtrs+40(FP), DI
	MOVQ outSign+48(FP), SI

	// Shift right by 1 and set bit 251: (b0,b1,b2,b3) = (w0..w3) >> 1 | (1 << 251)
	SHRQ $1, R9, R8
	SHRQ $1, R10, R9
	SHRQ $1, R11, R10
	SHRQ $1, R11
	BTSQ $59, R11

	MOVL $0x01111111, R15

// Extract 4 columns from 28-bit chunk in CX into outPtrs[m][0..3] and outSign[m].
// Table m starts at R14 + m*8192 (64 entries * 128 bytes = 8192 bytes; SHLQ $7!).
#define EXTRACT7_CHUNK(m) \
	XORL  BX, BX; \
	PEXTL R15, CX, AX; \
	MOVL  AX, DX; SHRL $6, DX; XORL $1, DX; \
	ORL   DX, BX; \
	NEGQ  DX; XORQ DX, AX; ANDQ $0x3f, AX; \
	SHLQ  $7, AX; ADDQ R14, AX; MOVQ AX, (m*32+0)(DI); \
	SHRL  $1, CX; PEXTL R15, CX, AX; \
	MOVL  AX, DX; SHRL $6, DX; XORL $1, DX; \
	LEAL  (BX)(DX*2), BX; \
	NEGQ  DX; XORQ DX, AX; ANDQ $0x3f, AX; \
	SHLQ  $7, AX; ADDQ R14, AX; MOVQ AX, (m*32+8)(DI); \
	SHRL  $1, CX; PEXTL R15, CX, AX; \
	MOVL  AX, DX; SHRL $6, DX; XORL $1, DX; \
	LEAL  (BX)(DX*4), BX; \
	NEGQ  DX; XORQ DX, AX; ANDQ $0x3f, AX; \
	SHLQ  $7, AX; ADDQ R14, AX; MOVQ AX, (m*32+16)(DI); \
	SHRL  $1, CX; PEXTL R15, CX, AX; \
	MOVL  AX, DX; SHRL $6, DX; XORL $1, DX; \
	LEAL  (BX)(DX*8), BX; \
	NEGQ  DX; XORQ DX, AX; ANDQ $0x3f, AX; \
	SHLQ  $7, AX; ADDQ R14, AX; MOVQ AX, (m*32+24)(DI); \
	MOVB  BX, m(SI); \
	ADDQ  $8192, R14

	MOVL R8, CX;                       EXTRACT7_CHUNK(0)
	MOVQ R8, CX;  SHRQ $28, CX;        EXTRACT7_CHUNK(1)
	SHRQ $56, R9, R8;  MOVL R8, CX;    EXTRACT7_CHUNK(2)
	MOVQ R9, CX;  SHRQ $20, CX;        EXTRACT7_CHUNK(3)
	SHRQ $48, R10, R9; MOVL R9, CX;    EXTRACT7_CHUNK(4)
	MOVQ R10, CX; SHRQ $12, CX;        EXTRACT7_CHUNK(5)
	SHRQ $40, R11, R10; MOVL R10, CX;  EXTRACT7_CHUNK(6)
	MOVQ R11, CX; SHRQ $4, CX;         EXTRACT7_CHUNK(7)
	SHRQ $32, R11; MOVL R11, CX;       EXTRACT7_CHUNK(8)

	RET

// Conditional in-register negate for a pair of limbs (Y6 even, Y7 odd) using
// Y15 = signMask, evenP = 2*p0 or 2*pe, Y14 = 2*po, storing to off(dst), (off+32)(dst).
#define CNEG_STORE_PAIR(evenP, off, dst) \
	VPSUBQ    Y6, evenP, Y8; VPBLENDVB Y15, Y8, Y6, Y6; VMOVDQU Y6, off(dst); \
	VPSUBQ    Y7, Y14, Y9;   VPBLENDVB Y15, Y9, Y7, Y7; VMOVDQU Y7, (off+32)(dst)

// Internal helper: gather4Signed_sub
// Loads 4 cache-line-aligned 128-byte affineEntry10 pointers from (BX) and
// 4-bit signMask from (R12) into qYpX(R13), qYmX(R14), qT2d(R15):
//   - Zero cache-line splits across all 36 gather loads (ypX +0, ymX +48, t2d +88).
//   - Swaps YpX(+0) <-> YmX(+48) at pointer level (ZERO SIMD swap overhead!).
//   - Fuses conditional 2p - T2d negation in registers via VPBLENDVB during T2d gather.
TEXT gather4Signed_sub<>(SB), NOSPLIT|NOFRAME, $0
	MOVBLZX (R12), R9
	MOVQ    0(BX), SI
	MOVQ    8(BX), DX
	MOVQ    16(BX), DI
	MOVQ    24(BX), AX

	// 1. Gather T2d (+88) with 256-bit transpose + fused VPBLENDVB conditional negate (2p - T2d)
	SHLQ    $5, R9
	LEAQ    signMaskTable<>(SB), R10
	VMOVDQU (R10)(R9*1), Y15
	SHRQ    $5, R9
	VMOVDQU ·fe4xConsts+96(SB), Y12   // 2*p0
	VMOVDQU ·fe4xConsts+128(SB), Y13  // 2*pe
	VMOVDQU ·fe4xConsts+160(SB), Y14  // 2*po

#define CNEG_STORE_ONE(reg, twoP, off, dst) \
	VPSUBQ reg, twoP, Y10; VPBLENDVB Y15, Y10, reg, reg; VMOVDQU reg, off(dst)

	VMOVDQU      88(SI), Y0; VMOVDQU 88(DX), Y1; VMOVDQU 88(DI), Y2; VMOVDQU 88(AX), Y3
	VPUNPCKLDQ   Y1, Y0, Y4; VPUNPCKLDQ Y3, Y2, Y5
	VPUNPCKLQDQ  Y5, Y4, Y6
	VPMOVZXDQ    X6, Y8;  CNEG_STORE_ONE(Y8, Y12, 0, R15)
	VEXTRACTI128 $1, Y6, X9; VPMOVZXDQ X9, Y9; CNEG_STORE_ONE(Y9, Y13, 128, R15)
	VPUNPCKHQDQ  Y5, Y4, Y7
	VPMOVZXDQ    X7, Y8;  CNEG_STORE_ONE(Y8, Y14, 32, R15)
	VEXTRACTI128 $1, Y7, X9; VPMOVZXDQ X9, Y9; CNEG_STORE_ONE(Y9, Y14, 160, R15)
	VPUNPCKHDQ   Y1, Y0, Y4; VPUNPCKHDQ Y3, Y2, Y5
	VPUNPCKLQDQ  Y5, Y4, Y6
	VPMOVZXDQ    X6, Y8;  CNEG_STORE_ONE(Y8, Y13, 64, R15)
	VEXTRACTI128 $1, Y6, X9; VPMOVZXDQ X9, Y9; CNEG_STORE_ONE(Y9, Y13, 192, R15)
	VPUNPCKHQDQ  Y5, Y4, Y7
	VPMOVZXDQ    X7, Y8;  CNEG_STORE_ONE(Y8, Y14, 96, R15)
	VEXTRACTI128 $1, Y7, X9; VPMOVZXDQ X9, Y9; CNEG_STORE_ONE(Y9, Y14, 224, R15)

	VMOVQ        120(SI), X0; VMOVQ 120(DX), X1; VMOVQ 120(DI), X2; VMOVQ 120(AX), X3
	VPUNPCKLDQ   X1, X0, X4; VPUNPCKLDQ X3, X2, X5
	VPUNPCKLQDQ  X5, X4, X6; VPMOVZXDQ X6, Y6
	VPUNPCKHQDQ  X5, X4, X7; VPMOVZXDQ X7, Y7
	CNEG_STORE_PAIR(Y13, 256, R15)

	// 2. Gather qYpX (lane l uses +48 if sign_l == 1, else +0)
	LEAQ 48(SI), R10; TESTQ $1, R9; CMOVQNE R10, SI
	LEAQ 48(DX), R10; TESTQ $2, R9; CMOVQNE R10, DX
	LEAQ 48(DI), R10; TESTQ $4, R9; CMOVQNE R10, DI
	LEAQ 48(AX), R10; TESTQ $8, R9; CMOVQNE R10, AX
	GATHER10(0, R13)

	// 3. Gather qYmX (lane l uses +48 if sign_l == 0, else +0)
	MOVQ 0(BX), SI
	MOVQ 8(BX), DX
	MOVQ 16(BX), DI
	MOVQ 24(BX), AX
	LEAQ 48(SI), R10; TESTQ $1, R9; CMOVQEQ R10, SI
	LEAQ 48(DX), R10; TESTQ $2, R9; CMOVQEQ R10, DX
	LEAQ 48(DI), R10; TESTQ $4, R9; CMOVQEQ R10, DI
	LEAQ 48(AX), R10; TESTQ $8, R9; CMOVQEQ R10, AX
	GATHER10(0, R14)
	RET

// evalSignedPubCombAVX2 performs end-to-end signed 4-column public comb evaluation
// inside ONE single AVX2 assembly call (zero intermediate VZEROUPPERs!):
//   - mode == 0 (EvalColumns): writes 4 projCached4x columns C0..C3 to out[0..3].
//     If fixup != nil, adds fixup (projCached4x) to column 0 before converting to projCached4x.
//   - mode == 1 (DoublePublicCombMult): writes final Extended point
//     8*C3 + 4*C2 + 2*C1 + C0 (+ fixup if non-nil) directly to out[0].
//
// Stack layout (4000 bytes — strictly under 4 KiB to prevent 4K-aliasing stalls!):
//   0..479(SP):     480-byte mul scratch (R8)
//   480..799(SP):   320-byte tmpA
//   800..1119(SP):  320-byte tmpB
//   1120..1439(SP): 320-byte tmpC
//   1440..1759(SP): 320-byte tmpD
//   1760..2079(SP): 320-byte qYpX (R13)  [reused as C0_ext scratch in mode==0]
//   2080..2399(SP): 320-byte qYmX (R14)
//   2400..2719(SP): 320-byte qT2d (R15)
//   2720..3039(SP): 320-byte X           [reused as C0 in mode==1]
//   3040..3359(SP): 320-byte Y           [reused as C1 in mode==1]
//   3360..3679(SP): 320-byte Z           [reused as C2 in mode==1]
//   3680..3999(SP): 320-byte T
//
// func evalSignedPubCombAVX2(out *Fe4x, ptrs *[4]*uint32, signs *uint8, count int, d2Four, fourFour, mult4, fixup *Fe4x, mode int)
TEXT ·evalSignedPubCombAVX2(SB), $4064-72
	MOVQ ptrs+8(FP), BX
	MOVQ signs+16(FP), R12
	MOVQ count+24(FP), CX
	LEAQ 31(SP), R8
	ANDQ $-32, R8
	LEAQ 1760(R8), R13
	LEAQ 2080(R8), R14
	LEAQ 2400(R8), R15
	LEAQ 2720(R8), AX; MOVQ AX, 4000(R8)
	LEAQ 3040(R8), AX; MOVQ AX, 4008(R8)
	LEAQ 3360(R8), AX; MOVQ AX, 4016(R8)
	LEAQ 3680(R8), AX; MOVQ AX, 4024(R8)
	LEAQ 4000(R8), R11

	// 1. Gather group 0 and initialize X=2*(YpX-YmX), Y=2*(YpX+YmX), Z=4, T=(YpX-YmX)*(YpX+YmX).
	CALL gather4Signed_sub<>(SB)

	LEAQ 480(R8), SI    // dx -> tmpA
	LEAQ 800(R8), DX    // dy -> tmpB
	LEAQ 2720(R8), DI   // X
	LEAQ 3040(R8), R9   // Y

	// dx = carry(qYpX + 2p - qYmX) -> SI; X = carry(2*dx) -> DI (all in registers!)
	VMOVDQU ·fe4xConsts+96(SB), Y12
	VMOVDQU ·fe4xConsts+128(SB), Y13
	VMOVDQU ·fe4xConsts+160(SB), Y14
	VMOVDQU 0(R13), Y5;   VPADDQ Y12, Y5, Y5; VPSUBQ 0(R14), Y5, Y5
	VMOVDQU 32(R13), Y0;  VPADDQ Y14, Y0, Y0; VPSUBQ 32(R14), Y0, Y0
	VMOVDQU 64(R13), Y6;  VPADDQ Y13, Y6, Y6; VPSUBQ 64(R14), Y6, Y6
	VMOVDQU 96(R13), Y1;  VPADDQ Y14, Y1, Y1; VPSUBQ 96(R14), Y1, Y1
	VMOVDQU 128(R13), Y7; VPADDQ Y13, Y7, Y7; VPSUBQ 128(R14), Y7, Y7
	VMOVDQU 160(R13), Y2; VPADDQ Y14, Y2, Y2; VPSUBQ 160(R14), Y2, Y2
	VMOVDQU 192(R13), Y8; VPADDQ Y13, Y8, Y8; VPSUBQ 192(R14), Y8, Y8
	VMOVDQU 224(R13), Y3; VPADDQ Y14, Y3, Y3; VPSUBQ 224(R14), Y3, Y3
	VMOVDQU 256(R13), Y9; VPADDQ Y13, Y9, Y9; VPSUBQ 256(R14), Y9, Y9
	VMOVDQU 288(R13), Y4; VPADDQ Y14, Y4, Y4; VPSUBQ 288(R14), Y4, Y4
	CARRY_STORE(SI)
	VPADDQ Y5, Y5, Y5; VPADDQ Y0, Y0, Y0; VPADDQ Y6, Y6, Y6; VPADDQ Y1, Y1, Y1; VPADDQ Y7, Y7, Y7
	VPADDQ Y2, Y2, Y2; VPADDQ Y8, Y8, Y8; VPADDQ Y3, Y3, Y3; VPADDQ Y9, Y9, Y9; VPADDQ Y4, Y4, Y4
	CARRY_STORE(DI)

	// dy = carry(qYpX + qYmX) -> DX; Y = carry(2*dy) -> R9 (all in registers!)
	VMOVDQU 0(R13), Y5;   VPADDQ 0(R14), Y5, Y5
	VMOVDQU 32(R13), Y0;  VPADDQ 32(R14), Y0, Y0
	VMOVDQU 64(R13), Y6;  VPADDQ 64(R14), Y6, Y6
	VMOVDQU 96(R13), Y1;  VPADDQ 96(R14), Y1, Y1
	VMOVDQU 128(R13), Y7; VPADDQ 128(R14), Y7, Y7
	VMOVDQU 160(R13), Y2; VPADDQ 160(R14), Y2, Y2
	VMOVDQU 192(R13), Y8; VPADDQ 192(R14), Y8, Y8
	VMOVDQU 224(R13), Y3; VPADDQ 224(R14), Y3, Y3
	VMOVDQU 256(R13), Y9; VPADDQ 256(R14), Y9, Y9
	VMOVDQU 288(R13), Y4; VPADDQ 288(R14), Y4, Y4
	CARRY_STORE(DX)
	VPADDQ Y5, Y5, Y5; VPADDQ Y0, Y0, Y0; VPADDQ Y6, Y6, Y6; VPADDQ Y1, Y1, Y1; VPADDQ Y7, Y7, Y7
	VPADDQ Y2, Y2, Y2; VPADDQ Y8, Y8, Y8; VPADDQ Y3, Y3, Y3; VPADDQ Y9, Y9, Y9; VPADDQ Y4, Y4, Y4
	CARRY_STORE(R9)

	// Z = fourFour
	MOVQ fourFour+40(FP), AX
	LEAQ 3360(R8), R10
	VMOVDQU 0(AX), Y0;   VMOVDQU Y0, 0(R10)
	VMOVDQU 32(AX), Y1;  VMOVDQU Y1, 32(R10)
	VMOVDQU 64(AX), Y2;  VMOVDQU Y2, 64(R10)
	VMOVDQU 96(AX), Y3;  VMOVDQU Y3, 96(R10)
	VMOVDQU 128(AX), Y4; VMOVDQU Y4, 128(R10)
	VMOVDQU 160(AX), Y5; VMOVDQU Y5, 160(R10)
	VMOVDQU 192(AX), Y6; VMOVDQU Y6, 192(R10)
	VMOVDQU 224(AX), Y7; VMOVDQU Y7, 224(R10)
	VMOVDQU 256(AX), Y8; VMOVDQU Y8, 256(R10)
	VMOVDQU 288(AX), Y9; VMOVDQU Y9, 288(R10)

	// T = dx * dy
	LEAQ 480(R8), SI
	LEAQ 800(R8), DX
	LEAQ 3680(R8), DI
	CALL ·feMul4x_sub(SB)

	DECQ CX
	JLE  espc_after_loop

espc_loop:
	ADDQ $32, BX
	INCQ R12
	CALL gather4Signed_sub<>(SB)

	CALL combAddAffine4x_sub<>(SB)

	DECQ CX
	JNE  espc_loop

espc_after_loop:
	// Build projCached4x coordinates across all 4 lanes (fused in-register carry):
	//   qYpX (R13) = carry(Y + X)
	//   qYmX (R14) = carry(Y + 2p - X)
	//   qT2d (R15) = carry(2 * Z)   [temporarily holds cZ2!]
	//   tmpD       = T * d2Four     [holds cT2d!]
	LEAQ 2720(R8), SI   // X
	LEAQ 3040(R8), DX   // Y
	LEAQ 3360(R8), DI   // Z

	// cYpX = carry(Y + X) -> R13
	VMOVDQU 0(DX), Y5;   VPADDQ 0(SI), Y5, Y5
	VMOVDQU 32(DX), Y0;  VPADDQ 32(SI), Y0, Y0
	VMOVDQU 64(DX), Y6;  VPADDQ 64(SI), Y6, Y6
	VMOVDQU 96(DX), Y1;  VPADDQ 96(SI), Y1, Y1
	VMOVDQU 128(DX), Y7; VPADDQ 128(SI), Y7, Y7
	VMOVDQU 160(DX), Y2; VPADDQ 160(SI), Y2, Y2
	VMOVDQU 192(DX), Y8; VPADDQ 192(SI), Y8, Y8
	VMOVDQU 224(DX), Y3; VPADDQ 224(SI), Y3, Y3
	VMOVDQU 256(DX), Y9; VPADDQ 256(SI), Y9, Y9
	VMOVDQU 288(DX), Y4; VPADDQ 288(SI), Y4, Y4
	CARRY_STORE(R13)

	// cYmX = carry(Y + 2p - X) -> R14
	VMOVDQU ·fe4xConsts+96(SB), Y12
	VMOVDQU ·fe4xConsts+128(SB), Y13
	VMOVDQU ·fe4xConsts+160(SB), Y14
	VMOVDQU 0(DX), Y5;   VPADDQ Y12, Y5, Y5; VPSUBQ 0(SI), Y5, Y5
	VMOVDQU 32(DX), Y0;  VPADDQ Y14, Y0, Y0; VPSUBQ 32(SI), Y0, Y0
	VMOVDQU 64(DX), Y6;  VPADDQ Y13, Y6, Y6; VPSUBQ 64(SI), Y6, Y6
	VMOVDQU 96(DX), Y1;  VPADDQ Y14, Y1, Y1; VPSUBQ 96(SI), Y1, Y1
	VMOVDQU 128(DX), Y7; VPADDQ Y13, Y7, Y7; VPSUBQ 128(SI), Y7, Y7
	VMOVDQU 160(DX), Y2; VPADDQ Y14, Y2, Y2; VPSUBQ 160(SI), Y2, Y2
	VMOVDQU 192(DX), Y8; VPADDQ Y13, Y8, Y8; VPSUBQ 192(SI), Y8, Y8
	VMOVDQU 224(DX), Y3; VPADDQ Y14, Y3, Y3; VPSUBQ 224(SI), Y3, Y3
	VMOVDQU 256(DX), Y9; VPADDQ Y13, Y9, Y9; VPSUBQ 256(SI), Y9, Y9
	VMOVDQU 288(DX), Y4; VPADDQ Y14, Y4, Y4; VPSUBQ 288(SI), Y4, Y4
	CARRY_STORE(R14)

	// cZ2 = carry(2 * Z) -> R15
	VMOVDQU 0(DI), Y5;   VPADDQ Y5, Y5, Y5
	VMOVDQU 32(DI), Y0;  VPADDQ Y0, Y0, Y0
	VMOVDQU 64(DI), Y6;  VPADDQ Y6, Y6, Y6
	VMOVDQU 96(DI), Y1;  VPADDQ Y1, Y1, Y1
	VMOVDQU 128(DI), Y7; VPADDQ Y7, Y7, Y7
	VMOVDQU 160(DI), Y2; VPADDQ Y2, Y2, Y2
	VMOVDQU 192(DI), Y8; VPADDQ Y8, Y8, Y8
	VMOVDQU 224(DI), Y3; VPADDQ Y3, Y3, Y3
	VMOVDQU 256(DI), Y9; VPADDQ Y9, Y9, Y9
	VMOVDQU 288(DI), Y4; VPADDQ Y4, Y4, Y4
	CARRY_STORE(R15)

	// tmpD (1440(R8)) = T * d2Four
	LEAQ 3680(R8), SI
	MOVQ d2Four+32(FP), DX
	LEAQ 1440(R8), DI
	CALL ·feMul4x_sub(SB)

	// Branch on mode (0 = EvalColumns, 1 = DoublePublicCombMult)
	MOVQ mode+64(FP), AX
	TESTQ AX, AX
	JNZ  espc_mode1

	// --- mode == 0: transpose (cYpX=R13, cYmX=R14, cZ2=R15, cT2d=1440(R8)) -> out[0..3] ---
	MOVQ out+0(FP), AX         // C0
	LEAQ 320(AX), BX           // C1
	LEAQ 640(AX), CX           // C2
	LEAQ 960(AX), DX           // C3
	LEAQ 1440(R8), SI          // cT2d

#define TRANSPOSE4_LIMB(off) \
	VMOVDQU     off(R13), Y0; \
	VMOVDQU     off(R14), Y1; \
	VMOVDQU     off(R15), Y2; \
	VMOVDQU     off(SI),  Y3; \
	VPUNPCKLQDQ Y1, Y0, Y4; \
	VPUNPCKHQDQ Y1, Y0, Y5; \
	VPUNPCKLQDQ Y3, Y2, Y6; \
	VPUNPCKHQDQ Y3, Y2, Y7; \
	VPERM2I128  $0x20, Y6, Y4, Y0; VMOVDQU Y0, off(AX); \
	VPERM2I128  $0x20, Y7, Y5, Y1; VMOVDQU Y1, off(BX); \
	VPERM2I128  $0x31, Y6, Y4, Y2; VMOVDQU Y2, off(CX); \
	VPERM2I128  $0x31, Y7, Y5, Y3; VMOVDQU Y3, off(DX)

	TRANSPOSE4_LIMB(0);   TRANSPOSE4_LIMB(32);  TRANSPOSE4_LIMB(64);  TRANSPOSE4_LIMB(96);  TRANSPOSE4_LIMB(128)
	TRANSPOSE4_LIMB(160); TRANSPOSE4_LIMB(192); TRANSPOSE4_LIMB(224); TRANSPOSE4_LIMB(256); TRANSPOSE4_LIMB(288)

	// If fixup != nil, add fixup to C0_ext (lane 0 of X,Y,Z,T) and rewrite out[0] = toProjCached(C0_ext).
	MOVQ fixup+56(FP), DX
	TESTQ DX, DX
	JZ   espc_done

	LEAQ 2720(R8), SI   // X
	LEAQ 3040(R8), R9   // Y
	LEAQ 3360(R8), R10  // Z
	LEAQ 3680(R8), R11  // T
	LEAQ 1760(R8), DI   // C0_ext (reuses dead qYpX slot!)

#define EXTRACT_LANE0(off) \
	VMOVDQU     off(SI),  Y0; \
	VMOVDQU     off(R9),  Y1; \
	VMOVDQU     off(R10), Y2; \
	VMOVDQU     off(R11), Y3; \
	VPUNPCKLQDQ Y1, Y0, Y4; \
	VPUNPCKLQDQ Y3, Y2, Y5; \
	VPERM2I128  $0x20, Y5, Y4, Y6; \
	VMOVDQU     Y6, off(DI)

	EXTRACT_LANE0(0);   EXTRACT_LANE0(32);  EXTRACT_LANE0(64);  EXTRACT_LANE0(96);  EXTRACT_LANE0(128)
	EXTRACT_LANE0(160); EXTRACT_LANE0(192); EXTRACT_LANE0(224); EXTRACT_LANE0(256); EXTRACT_LANE0(288)

	LEAQ 480(R8), R9
	LEAQ 800(R8), R10
	LEAQ 1760(R8), SI
	MOVQ fixup+56(FP), DX
	LEAQ 1760(R8), DI
	CALL ·pointAdd4x_sub(SB)

	LEAQ 1760(R8), SI
	MOVQ mult4+48(FP), DX
	MOVQ out+0(FP), DI
	CALL ·pointToProjCached4x_sub(SB)
	JMP  espc_done

espc_mode1:
	// --- mode == 1: DoublePublicCombMult ---
	// First extract R = lane 3 of (X,Y,Z,T) into 3680(R8) (32-byte aligned!),
	// then transpose C0, C1, C2 into freed 2720(R8), 3040(R8), 3360(R8).
	LEAQ 3680(R8), R11         // R (Extended, 32-byte aligned!)
	LEAQ 2720(R8), SI          // X
	LEAQ 3040(R8), R9          // Y
	LEAQ 3360(R8), R10         // Z
	LEAQ 3680(R8), DX          // T

#define EXTRACT_LANE3(off) \
	VMOVDQU     off(SI),  Y0; \
	VMOVDQU     off(R9),  Y1; \
	VMOVDQU     off(R10), Y2; \
	VMOVDQU     off(DX),  Y3; \
	VPUNPCKHQDQ Y1, Y0, Y4; \
	VPUNPCKHQDQ Y3, Y2, Y5; \
	VPERM2I128  $0x31, Y5, Y4, Y6; \
	VMOVDQU     Y6, off(R11)

	EXTRACT_LANE3(0);   EXTRACT_LANE3(32);  EXTRACT_LANE3(64);  EXTRACT_LANE3(96);  EXTRACT_LANE3(128)
	EXTRACT_LANE3(160); EXTRACT_LANE3(192); EXTRACT_LANE3(224); EXTRACT_LANE3(256); EXTRACT_LANE3(288)

	// Transpose C0, C1, C2 into freed 2720(R8), 3040(R8), 3360(R8) (zero 4K-aliasing!).
	LEAQ 2720(R8), AX          // C0
	LEAQ 3040(R8), BX          // C1
	LEAQ 3360(R8), CX          // C2
	LEAQ 1440(R8), SI          // cT2d

#define TRANSPOSE_M1_LIMB(off) \
	VMOVDQU     off(R13), Y0; \
	VMOVDQU     off(R14), Y1; \
	VMOVDQU     off(R15), Y2; \
	VMOVDQU     off(SI),  Y3; \
	VPUNPCKLQDQ Y1, Y0, Y4; \
	VPUNPCKHQDQ Y1, Y0, Y5; \
	VPUNPCKLQDQ Y3, Y2, Y6; \
	VPUNPCKHQDQ Y3, Y2, Y7; \
	VPERM2I128  $0x20, Y6, Y4, Y0; VMOVDQU Y0, off(AX); \
	VPERM2I128  $0x20, Y7, Y5, Y1; VMOVDQU Y1, off(BX); \
	VPERM2I128  $0x31, Y6, Y4, Y2; VMOVDQU Y2, off(CX)

	TRANSPOSE_M1_LIMB(0);   TRANSPOSE_M1_LIMB(32);  TRANSPOSE_M1_LIMB(64);  TRANSPOSE_M1_LIMB(96);  TRANSPOSE_M1_LIMB(128)
	TRANSPOSE_M1_LIMB(160); TRANSPOSE_M1_LIMB(192); TRANSPOSE_M1_LIMB(224); TRANSPOSE_M1_LIMB(256); TRANSPOSE_M1_LIMB(288)

	// R = 8*C3 + 4*C2 + 2*C1 + C0 (+ fixup)
	LEAQ 480(R8), R9
	LEAQ 800(R8), R10

	CALL ·pointDouble4x_sub(SB)
	MOVQ R11, SI; LEAQ 3360(R8), DX; MOVQ R11, DI; CALL ·pointAdd4x_sub(SB)
	CALL ·pointDouble4x_sub(SB)
	MOVQ R11, SI; LEAQ 3040(R8), DX; MOVQ R11, DI; CALL ·pointAdd4x_sub(SB)
	CALL ·pointDouble4x_sub(SB)

	MOVQ fixup+56(FP), AX
	TESTQ AX, AX
	JNZ  espc_mode1_fixup

	// Common path (fixup == nil): write final R + C0 directly to out+0(FP), skipping 320B copy!
	MOVQ R11, SI; LEAQ 2720(R8), DX; MOVQ out+0(FP), DI; CALL ·pointAdd4x_sub(SB)
	JMP  espc_done

espc_mode1_fixup:
	MOVQ R11, SI; LEAQ 2720(R8), DX; MOVQ R11, DI; CALL ·pointAdd4x_sub(SB)
	MOVQ R11, SI; MOVQ fixup+56(FP), DX; MOVQ out+0(FP), DI; CALL ·pointAdd4x_sub(SB)

espc_done:
	VZEROUPPER
	RET
