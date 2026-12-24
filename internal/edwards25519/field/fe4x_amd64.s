// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build amd64 && !purego

#include "textflag.h"

// 4-lane AVX2 field arithmetic (Even-Odd Karatsuba modulo 2^255 - 19:
// 75 VPMULUDQ for 4 parallel muls, 45 VPMULUDQ for 4 parallel sqrs)
// and fused 2-round Extended Edwards point operations (Chapter 10).

// Constants (32-byte aligned in RODATA):
// +0:   19
// +32:  mask26 = (1<<26) - 1
// +64:  mask25 = (1<<25) - 1
// +96:  2*p0   = 2*((1<<26) - 19) = 0x07ffffda
// +128: 2*pe   = 2*((1<<26) - 1)  = 0x07fffffe
// +160: 2*po   = 2*((1<<25) - 1)  = 0x03fffffe
// +192: 4*p0   = 4*((1<<26) - 19) = 0x0fffffb4
// +224: 4*pe   = 4*((1<<26) - 1)  = 0x0ffffffc
// +256: 4*po   = 4*((1<<25) - 1)  = 0x07fffffc
DATA ·fe4xConsts+0(SB)/8,   $0x0000000000000013
DATA ·fe4xConsts+8(SB)/8,   $0x0000000000000013
DATA ·fe4xConsts+16(SB)/8,  $0x0000000000000013
DATA ·fe4xConsts+24(SB)/8,  $0x0000000000000013
DATA ·fe4xConsts+32(SB)/8,  $0x0000000003ffffff
DATA ·fe4xConsts+40(SB)/8,  $0x0000000003ffffff
DATA ·fe4xConsts+48(SB)/8,  $0x0000000003ffffff
DATA ·fe4xConsts+56(SB)/8,  $0x0000000003ffffff
DATA ·fe4xConsts+64(SB)/8,  $0x0000000001ffffff
DATA ·fe4xConsts+72(SB)/8,  $0x0000000001ffffff
DATA ·fe4xConsts+80(SB)/8,  $0x0000000001ffffff
DATA ·fe4xConsts+88(SB)/8,  $0x0000000001ffffff
DATA ·fe4xConsts+96(SB)/8,  $0x0000000007ffffda
DATA ·fe4xConsts+104(SB)/8, $0x0000000007ffffda
DATA ·fe4xConsts+112(SB)/8, $0x0000000007ffffda
DATA ·fe4xConsts+120(SB)/8, $0x0000000007ffffda
DATA ·fe4xConsts+128(SB)/8, $0x0000000007fffffe
DATA ·fe4xConsts+136(SB)/8, $0x0000000007fffffe
DATA ·fe4xConsts+144(SB)/8, $0x0000000007fffffe
DATA ·fe4xConsts+152(SB)/8, $0x0000000007fffffe
DATA ·fe4xConsts+160(SB)/8, $0x0000000003fffffe
DATA ·fe4xConsts+168(SB)/8, $0x0000000003fffffe
DATA ·fe4xConsts+176(SB)/8, $0x0000000003fffffe
DATA ·fe4xConsts+184(SB)/8, $0x0000000003fffffe
DATA ·fe4xConsts+192(SB)/8, $0x000000000fffffb4
DATA ·fe4xConsts+200(SB)/8, $0x000000000fffffb4
DATA ·fe4xConsts+208(SB)/8, $0x000000000fffffb4
DATA ·fe4xConsts+216(SB)/8, $0x000000000fffffb4
DATA ·fe4xConsts+224(SB)/8, $0x000000000ffffffc
DATA ·fe4xConsts+232(SB)/8, $0x000000000ffffffc
DATA ·fe4xConsts+240(SB)/8, $0x000000000ffffffc
DATA ·fe4xConsts+248(SB)/8, $0x000000000ffffffc
DATA ·fe4xConsts+256(SB)/8, $0x0000000007fffffc
DATA ·fe4xConsts+264(SB)/8, $0x0000000007fffffc
DATA ·fe4xConsts+272(SB)/8, $0x0000000007fffffc
DATA ·fe4xConsts+280(SB)/8, $0x0000000007fffffc
GLOBL ·fe4xConsts(SB), RODATA|NOPTR, $288

DATA fe4xIdExt<>+0(SB)/8,   $0
DATA fe4xIdExt<>+8(SB)/8,   $1
DATA fe4xIdExt<>+16(SB)/8,  $1
DATA fe4xIdExt<>+24(SB)/8,  $0
GLOBL fe4xIdExt<>(SB), RODATA|NOPTR, $32

// MXCSR guard (Chapter 13) using 8 bytes at mxcsr_slot.
#define FE4X_MXCSR_GUARD(slot, label) \
	MOVL    $0x00001fbf, slot; \
	STMXCSR slot; \
	MOVL    slot, AX; \
	ORL     $0x3f, slot; \
	CMPL    AX, slot; \
	JEQ     label; \
	LDMXCSR slot; \
	LFENCE; \
label:

// MUL5X5(base, step): computes 5x5 product mod (t^5 - 19) of A=(Y5..Y9) with
// B at (0*step(base) .. 4*step(base)), leaving (r0..r4) in Y0..Y4.
// Uses Y10..Y13 = 19*A[1..4], Y14 = b_j, Y15 = temp.
#define MUL5X5(b0, b1, b2, b3, b4) \
	VMOVDQU  ·fe4xConsts+0(SB), Y15; \
	VPMULUDQ Y15, Y6, Y10; \
	VPMULUDQ Y15, Y7, Y11; \
	VPMULUDQ Y15, Y8, Y12; \
	VPMULUDQ Y15, Y9, Y13; \
	VMOVDQU  b0, Y14; \
	VPMULUDQ Y5, Y14, Y0; \
	VPMULUDQ Y6, Y14, Y1; \
	VPMULUDQ Y7, Y14, Y2; \
	VPMULUDQ Y8, Y14, Y3; \
	VPMULUDQ Y9, Y14, Y4; \
	VMOVDQU  b1, Y14; \
	VPMULUDQ Y13, Y14, Y15; VPADDQ Y15, Y0, Y0; \
	VPMULUDQ Y5, Y14, Y15;  VPADDQ Y15, Y1, Y1; \
	VPMULUDQ Y6, Y14, Y15;  VPADDQ Y15, Y2, Y2; \
	VPMULUDQ Y7, Y14, Y15;  VPADDQ Y15, Y3, Y3; \
	VPMULUDQ Y8, Y14, Y15;  VPADDQ Y15, Y4, Y4; \
	VMOVDQU  b2, Y14; \
	VPMULUDQ Y12, Y14, Y15; VPADDQ Y15, Y0, Y0; \
	VPMULUDQ Y13, Y14, Y15; VPADDQ Y15, Y1, Y1; \
	VPMULUDQ Y5, Y14, Y15;  VPADDQ Y15, Y2, Y2; \
	VPMULUDQ Y6, Y14, Y15;  VPADDQ Y15, Y3, Y3; \
	VPMULUDQ Y7, Y14, Y15;  VPADDQ Y15, Y4, Y4; \
	VMOVDQU  b3, Y14; \
	VPMULUDQ Y11, Y14, Y15; VPADDQ Y15, Y0, Y0; \
	VPMULUDQ Y12, Y14, Y15; VPADDQ Y15, Y1, Y1; \
	VPMULUDQ Y13, Y14, Y15; VPADDQ Y15, Y2, Y2; \
	VPMULUDQ Y5, Y14, Y15;  VPADDQ Y15, Y3, Y3; \
	VPMULUDQ Y6, Y14, Y15;  VPADDQ Y15, Y4, Y4; \
	VMOVDQU  b4, Y14; \
	VPMULUDQ Y10, Y14, Y15; VPADDQ Y15, Y0, Y0; \
	VPMULUDQ Y11, Y14, Y15; VPADDQ Y15, Y1, Y1; \
	VPMULUDQ Y12, Y14, Y15; VPADDQ Y15, Y2, Y2; \
	VPMULUDQ Y13, Y14, Y15; VPADDQ Y15, Y3, Y3; \
	VPMULUDQ Y5, Y14, Y15;  VPADDQ Y15, Y4, Y4

// MUL5X5_SUM: computes 5x5 product mod (t^5 - 19) of A=(Y5..Y9) with
// B_s = B_e + B_o computed on-the-fly from (DX), eliminating 5 stack stores + 5 reloads.
#define MUL5X5_SUM \
	VMOVDQU  ·fe4xConsts+0(SB), Y15; \
	VPMULUDQ Y15, Y6, Y10; \
	VPMULUDQ Y15, Y7, Y11; \
	VPMULUDQ Y15, Y8, Y12; \
	VPMULUDQ Y15, Y9, Y13; \
	VMOVDQU  0(DX), Y14;   VPADDQ 32(DX), Y14, Y14; \
	VPMULUDQ Y5, Y14, Y0; \
	VPMULUDQ Y6, Y14, Y1; \
	VPMULUDQ Y7, Y14, Y2; \
	VPMULUDQ Y8, Y14, Y3; \
	VPMULUDQ Y9, Y14, Y4; \
	VMOVDQU  64(DX), Y14;  VPADDQ 96(DX), Y14, Y14; \
	VPMULUDQ Y13, Y14, Y15; VPADDQ Y15, Y0, Y0; \
	VPMULUDQ Y5, Y14, Y15;  VPADDQ Y15, Y1, Y1; \
	VPMULUDQ Y6, Y14, Y15;  VPADDQ Y15, Y2, Y2; \
	VPMULUDQ Y7, Y14, Y15;  VPADDQ Y15, Y3, Y3; \
	VPMULUDQ Y8, Y14, Y15;  VPADDQ Y15, Y4, Y4; \
	VMOVDQU  128(DX), Y14; VPADDQ 160(DX), Y14, Y14; \
	VPMULUDQ Y12, Y14, Y15; VPADDQ Y15, Y0, Y0; \
	VPMULUDQ Y13, Y14, Y15; VPADDQ Y15, Y1, Y1; \
	VPMULUDQ Y5, Y14, Y15;  VPADDQ Y15, Y2, Y2; \
	VPMULUDQ Y6, Y14, Y15;  VPADDQ Y15, Y3, Y3; \
	VPMULUDQ Y7, Y14, Y15;  VPADDQ Y15, Y4, Y4; \
	VMOVDQU  192(DX), Y14; VPADDQ 224(DX), Y14, Y14; \
	VPMULUDQ Y11, Y14, Y15; VPADDQ Y15, Y0, Y0; \
	VPMULUDQ Y12, Y14, Y15; VPADDQ Y15, Y1, Y1; \
	VPMULUDQ Y13, Y14, Y15; VPADDQ Y15, Y2, Y2; \
	VPMULUDQ Y5, Y14, Y15;  VPADDQ Y15, Y3, Y3; \
	VPMULUDQ Y6, Y14, Y15;  VPADDQ Y15, Y4, Y4; \
	VMOVDQU  256(DX), Y14; VPADDQ 288(DX), Y14, Y14; \
	VPMULUDQ Y10, Y14, Y15; VPADDQ Y15, Y0, Y0; \
	VPMULUDQ Y11, Y14, Y15; VPADDQ Y15, Y1, Y1; \
	VPMULUDQ Y12, Y14, Y15; VPADDQ Y15, Y2, Y2; \
	VPMULUDQ Y13, Y14, Y15; VPADDQ Y15, Y3, Y3; \
	VPMULUDQ Y5, Y14, Y15;  VPADDQ Y15, Y4, Y4

// SQR5: computes 5-limb squaring mod (t^5 - 19) of A=(Y5..Y9) into Y0..Y4 (15 VPMULUDQ).
// Doubles 64-bit products for 38* terms so inputs can safely be uncarried sums of 2 elements.
#define SQR5 \
	VPADDQ   Y5, Y5, Y10; \
	VPADDQ   Y6, Y6, Y11; \
	VMOVDQU  ·fe4xConsts+0(SB), Y15; \
	VPMULUDQ Y15, Y8, Y12; \
	VPMULUDQ Y15, Y9, Y13; \
	VPMULUDQ Y5, Y5, Y0; \
	VPMULUDQ Y10, Y6, Y1; \
	VPMULUDQ Y10, Y7, Y2; \
	VPMULUDQ Y10, Y8, Y3; \
	VPMULUDQ Y10, Y9, Y4; \
	VPMULUDQ Y6, Y6, Y15;  VPADDQ Y15, Y2, Y2; \
	VPMULUDQ Y11, Y7, Y15; VPADDQ Y15, Y3, Y3; \
	VPMULUDQ Y11, Y8, Y15; VPADDQ Y15, Y4, Y4; \
	VPMULUDQ Y7, Y7, Y15;  VPADDQ Y15, Y4, Y4; \
	VPMULUDQ Y12, Y8, Y15; VPADDQ Y15, Y1, Y1; \
	VPMULUDQ Y12, Y7, Y15; VPADDQ Y15, Y15, Y15; VPADDQ Y15, Y0, Y0; \
	VPMULUDQ Y13, Y9, Y15; VPADDQ Y15, Y3, Y3; \
	VPMULUDQ Y13, Y6, Y15; VPADDQ Y15, Y15, Y15; VPADDQ Y15, Y0, Y0; \
	VPMULUDQ Y13, Y7, Y15; VPADDQ Y15, Y15, Y15; VPADDQ Y15, Y1, Y1; \
	VPMULUDQ Y13, Y8, Y15; VPADDQ Y15, Y15, Y15; VPADDQ Y15, Y2, Y2

// CARRY_15PASS: reduces (c0..c9) in (Y5,Y0, Y6,Y1, Y7,Y2, Y8,Y3, Y9,Y4)
// using 1.5 parallel carry passes so even limbs < 2^26 and odd limbs < 2^25 + 2^17.
// Uses Y10=mask26, Y11=mask25, Y12..Y15 scratch.
#define CARRY_15PASS \
	VMOVDQU ·fe4xConsts+32(SB), Y10; \
	VMOVDQU ·fe4xConsts+64(SB), Y11; \
	/* Pass 1a: even -> odd */ \
	VPSRLQ $26, Y5, Y12; VPAND Y10, Y5, Y5; VPADDQ Y12, Y0, Y0; \
	VPSRLQ $26, Y6, Y13; VPAND Y10, Y6, Y6; VPADDQ Y13, Y1, Y1; \
	VPSRLQ $26, Y7, Y14; VPAND Y10, Y7, Y7; VPADDQ Y14, Y2, Y2; \
	VPSRLQ $26, Y8, Y15; VPAND Y10, Y8, Y8; VPADDQ Y15, Y3, Y3; \
	VPSRLQ $26, Y9, Y12; VPAND Y10, Y9, Y9; VPADDQ Y12, Y4, Y4; \
	/* Pass 1b: odd -> next even (and 19*c9 -> c0) */ \
	VPSRLQ $25, Y0, Y12; VPAND Y11, Y0, Y0; VPADDQ Y12, Y6, Y6; \
	VPSRLQ $25, Y1, Y13; VPAND Y11, Y1, Y1; VPADDQ Y13, Y7, Y7; \
	VPSRLQ $25, Y2, Y14; VPAND Y11, Y2, Y2; VPADDQ Y14, Y8, Y8; \
	VPSRLQ $25, Y3, Y15; VPAND Y11, Y3, Y3; VPADDQ Y15, Y9, Y9; \
	VPSRLQ $25, Y4, Y12; VPAND Y11, Y4, Y4; \
	VPMULUDQ ·fe4xConsts+0(SB), Y12, Y13; VPADDQ Y13, Y5, Y5; \
	/* Pass 2a: even -> odd (Y6..Y9 first to overlap 19*c9 -> Y5 latency) */ \
	VPSRLQ $26, Y6, Y13; VPAND Y10, Y6, Y6; VPADDQ Y13, Y1, Y1; \
	VPSRLQ $26, Y7, Y14; VPAND Y10, Y7, Y7; VPADDQ Y14, Y2, Y2; \
	VPSRLQ $26, Y8, Y15; VPAND Y10, Y8, Y8; VPADDQ Y15, Y3, Y3; \
	VPSRLQ $26, Y9, Y12; VPAND Y10, Y9, Y9; VPADDQ Y12, Y4, Y4; \
	VPSRLQ $26, Y5, Y13; VPAND Y10, Y5, Y5; VPADDQ Y13, Y0, Y0

// CARRY_1PASS_MEM(ptr): single carry pass on Fe4x at ptr (for sums/diffs up to ~5*2^26).
#define CARRY_1PASS_MEM(ptr) \
	VMOVDQU ·fe4xConsts+32(SB), Y10; \
	VMOVDQU ·fe4xConsts+64(SB), Y11; \
	VMOVDQU 0(ptr), Y5;   VMOVDQU 32(ptr), Y0; \
	VMOVDQU 64(ptr), Y6;  VMOVDQU 96(ptr), Y1; \
	VMOVDQU 128(ptr), Y7; VMOVDQU 160(ptr), Y2; \
	VMOVDQU 192(ptr), Y8; VMOVDQU 224(ptr), Y3; \
	VMOVDQU 256(ptr), Y9; VMOVDQU 288(ptr), Y4; \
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
	VMOVDQU Y5, 0(ptr);   VMOVDQU Y0, 32(ptr); \
	VMOVDQU Y6, 64(ptr);  VMOVDQU Y1, 96(ptr); \
	VMOVDQU Y7, 128(ptr); VMOVDQU Y2, 160(ptr); \
	VMOVDQU Y8, 192(ptr); VMOVDQU Y3, 224(ptr); \
	VMOVDQU Y9, 256(ptr); VMOVDQU Y4, 288(ptr)

// Internal subroutine: feMul4x_sub
// SI = &a, DX = &b, DI = &out, R8 = 480-byte scratch.
// Preserves SI, DX, DI, R8, R9, R10, R11, CX.
TEXT ·feMul4x_sub(SB), NOSPLIT|NOFRAME, $0
	// 1. P = A_e * B_e -> 0(R8)..128(R8)
	VMOVDQU 0(SI), Y5
	VMOVDQU 64(SI), Y6
	VMOVDQU 128(SI), Y7
	VMOVDQU 192(SI), Y8
	VMOVDQU 256(SI), Y9
	MUL5X5(0(DX), 64(DX), 128(DX), 192(DX), 256(DX))
	VMOVDQU Y0, 0(R8)
	VMOVDQU Y1, 32(R8)
	VMOVDQU Y2, 64(R8)
	VMOVDQU Y3, 96(R8)
	VMOVDQU Y4, 128(R8)

	// 2. Q = A_o * B_o -> 160(R8)..288(R8)
	VMOVDQU 32(SI), Y5
	VMOVDQU 96(SI), Y6
	VMOVDQU 160(SI), Y7
	VMOVDQU 224(SI), Y8
	VMOVDQU 288(SI), Y9
	MUL5X5(32(DX), 96(DX), 160(DX), 224(DX), 288(DX))
	VMOVDQU Y0, 160(R8)
	VMOVDQU Y1, 192(R8)
	VMOVDQU Y2, 224(R8)
	VMOVDQU Y3, 256(R8)
	VMOVDQU Y4, 288(R8)

	// 3. M = (A_e + A_o) * (B_e + B_o), computing B_s on-the-fly in MUL5X5_SUM!
	VPADDQ 0(SI), Y5, Y5
	VPADDQ 64(SI), Y6, Y6
	VPADDQ 128(SI), Y7, Y7
	VPADDQ 192(SI), Y8, Y8
	VPADDQ 256(SI), Y9, Y9
	MUL5X5_SUM

	// 4. Recombine:
	// O_k = M_k - P_k - Q_k in Y0..Y4
	// E_0 = P_0 + 38*Q_4 in Y5; E_k = P_k + 2*Q_{k-1} in Y6..Y9
	VMOVDQU 0(R8), Y5;   VPSUBQ Y5, Y0, Y0
	VMOVDQU 32(R8), Y6;  VPSUBQ Y6, Y1, Y1
	VMOVDQU 64(R8), Y7;  VPSUBQ Y7, Y2, Y2
	VMOVDQU 96(R8), Y8;  VPSUBQ Y8, Y3, Y3
	VMOVDQU 128(R8), Y9; VPSUBQ Y9, Y4, Y4

	VMOVDQU 160(R8), Y10; VPSUBQ Y10, Y0, Y0; VPADDQ Y10, Y10, Y10; VPADDQ Y10, Y6, Y6
	VMOVDQU 192(R8), Y11; VPSUBQ Y11, Y1, Y1; VPADDQ Y11, Y11, Y11; VPADDQ Y11, Y7, Y7
	VMOVDQU 224(R8), Y12; VPSUBQ Y12, Y2, Y2; VPADDQ Y12, Y12, Y12; VPADDQ Y12, Y8, Y8
	VMOVDQU 256(R8), Y13; VPSUBQ Y13, Y3, Y3; VPADDQ Y13, Y13, Y13; VPADDQ Y13, Y9, Y9
	VMOVDQU 288(R8), Y14; VPSUBQ Y14, Y4, Y4
	// 38 * Q_4 = (Q_4 << 5) + (Q_4 << 2) + (Q_4 << 1)
	VPSLLQ $5, Y14, Y15
	VPSLLQ $2, Y14, Y13
	VPSLLQ $1, Y14, Y14
	VPADDQ Y13, Y15, Y15
	VPADDQ Y14, Y15, Y15
	VPADDQ Y15, Y5, Y5

	CARRY_15PASS

	VMOVDQU Y5, 0(DI)
	VMOVDQU Y0, 32(DI)
	VMOVDQU Y6, 64(DI)
	VMOVDQU Y1, 96(DI)
	VMOVDQU Y7, 128(DI)
	VMOVDQU Y2, 160(DI)
	VMOVDQU Y8, 192(DI)
	VMOVDQU Y3, 224(DI)
	VMOVDQU Y9, 256(DI)
	VMOVDQU Y4, 288(DI)
	RET

// Internal subroutine: feSqr4x_sub
// SI = &a, DI = &out, R8 = 320-byte scratch.
// Preserves SI, DX, DI, R8, R9, R10, R11, CX.
TEXT feSqr4x_sub<>(SB), NOSPLIT|NOFRAME, $0
	// 1. P = A_e^2 -> 0(R8)..128(R8)
	VMOVDQU 0(SI), Y5
	VMOVDQU 64(SI), Y6
	VMOVDQU 128(SI), Y7
	VMOVDQU 192(SI), Y8
	VMOVDQU 256(SI), Y9
	SQR5
	VMOVDQU Y0, 0(R8)
	VMOVDQU Y1, 32(R8)
	VMOVDQU Y2, 64(R8)
	VMOVDQU Y3, 96(R8)
	VMOVDQU Y4, 128(R8)

	// 2. Q = A_o^2 -> 160(R8)..288(R8)
	VMOVDQU 32(SI), Y5
	VMOVDQU 96(SI), Y6
	VMOVDQU 160(SI), Y7
	VMOVDQU 224(SI), Y8
	VMOVDQU 288(SI), Y9
	SQR5
	VMOVDQU Y0, 160(R8)
	VMOVDQU Y1, 192(R8)
	VMOVDQU Y2, 224(R8)
	VMOVDQU Y3, 256(R8)
	VMOVDQU Y4, 288(R8)

	// 3. M = (A_e + A_o)^2 -> Y0..Y4
	VPADDQ 0(SI), Y5, Y5
	VPADDQ 64(SI), Y6, Y6
	VPADDQ 128(SI), Y7, Y7
	VPADDQ 192(SI), Y8, Y8
	VPADDQ 256(SI), Y9, Y9
	SQR5

	// 4. Recombine
	VMOVDQU 0(R8), Y5;   VPSUBQ Y5, Y0, Y0
	VMOVDQU 32(R8), Y6;  VPSUBQ Y6, Y1, Y1
	VMOVDQU 64(R8), Y7;  VPSUBQ Y7, Y2, Y2
	VMOVDQU 96(R8), Y8;  VPSUBQ Y8, Y3, Y3
	VMOVDQU 128(R8), Y9; VPSUBQ Y9, Y4, Y4

	VMOVDQU 160(R8), Y10; VPSUBQ Y10, Y0, Y0; VPADDQ Y10, Y10, Y10; VPADDQ Y10, Y6, Y6
	VMOVDQU 192(R8), Y11; VPSUBQ Y11, Y1, Y1; VPADDQ Y11, Y11, Y11; VPADDQ Y11, Y7, Y7
	VMOVDQU 224(R8), Y12; VPSUBQ Y12, Y2, Y2; VPADDQ Y12, Y12, Y12; VPADDQ Y12, Y8, Y8
	VMOVDQU 256(R8), Y13; VPSUBQ Y13, Y3, Y3; VPADDQ Y13, Y13, Y13; VPADDQ Y13, Y9, Y9
	VMOVDQU 288(R8), Y14; VPSUBQ Y14, Y4, Y4
	VPSLLQ $5, Y14, Y15
	VPSLLQ $2, Y14, Y13
	VPSLLQ $1, Y14, Y14
	VPADDQ Y13, Y15, Y15
	VPADDQ Y14, Y15, Y15
	VPADDQ Y15, Y5, Y5

	CARRY_15PASS

	VMOVDQU Y5, 0(DI)
	VMOVDQU Y0, 32(DI)
	VMOVDQU Y6, 64(DI)
	VMOVDQU Y1, 96(DI)
	VMOVDQU Y7, 128(DI)
	VMOVDQU Y2, 160(DI)
	VMOVDQU Y8, 192(DI)
	VMOVDQU Y3, 224(DI)
	VMOVDQU Y9, 256(DI)
	VMOVDQU Y4, 288(DI)
	RET

// func feMul4xAVX2(out, a, b *Fe4x)
TEXT ·feMul4xAVX2(SB), NOSPLIT, $528-24
	FE4X_MXCSR_GUARD(512(SP), feMul4x_flagged)
	MOVQ out+0(FP), DI
	MOVQ a+8(FP), SI
	MOVQ b+16(FP), DX
	LEAQ 31(SP), R8
	ANDQ $-32, R8
	CALL ·feMul4x_sub(SB)
	VZEROUPPER
	RET

// func feSqr4xAVX2(out, a *Fe4x)
TEXT ·feSqr4xAVX2(SB), NOSPLIT, $368-16
	FE4X_MXCSR_GUARD(352(SP), feSqr4x_flagged)
	MOVQ out+0(FP), DI
	MOVQ a+8(FP), SI
	LEAQ 31(SP), R8
	ANDQ $-32, R8
	CALL feSqr4x_sub<>(SB)
	VZEROUPPER
	RET

// func feSqrN4xAVX2(out, a *Fe4x, n int)
TEXT ·feSqrN4xAVX2(SB), NOSPLIT, $368-24
	FE4X_MXCSR_GUARD(352(SP), feSqrN4x_flagged)
	MOVQ out+0(FP), DI
	MOVQ a+8(FP), SI
	MOVQ n+16(FP), CX
	CMPQ CX, $0
	JLE  feSqrN4x_done
	LEAQ 31(SP), R8
	ANDQ $-32, R8
	CALL feSqr4x_sub<>(SB)
	MOVQ DI, SI
	DECQ CX
	JEQ  feSqrN4x_done
feSqrN4x_loop:
	CALL feSqr4x_sub<>(SB)
	DECQ CX
	JNE  feSqrN4x_loop
feSqrN4x_done:
	VZEROUPPER
	RET

// func feAdd4xAVX2(out, a, b *Fe4x)
TEXT ·feAdd4xAVX2(SB), NOSPLIT, $0-24
	MOVQ out+0(FP), DI
	MOVQ a+8(FP), SI
	MOVQ b+16(FP), DX
	VMOVDQU 0(SI), Y5;   VPADDQ 0(DX), Y5, Y5
	VMOVDQU 32(SI), Y0;  VPADDQ 32(DX), Y0, Y0
	VMOVDQU 64(SI), Y6;  VPADDQ 64(DX), Y6, Y6
	VMOVDQU 96(SI), Y1;  VPADDQ 96(DX), Y1, Y1
	VMOVDQU 128(SI), Y7; VPADDQ 128(DX), Y7, Y7
	VMOVDQU 160(SI), Y2; VPADDQ 160(DX), Y2, Y2
	VMOVDQU 192(SI), Y8; VPADDQ 192(DX), Y8, Y8
	VMOVDQU 224(SI), Y3; VPADDQ 224(DX), Y3, Y3
	VMOVDQU 256(SI), Y9; VPADDQ 256(DX), Y9, Y9
	VMOVDQU 288(SI), Y4; VPADDQ 288(DX), Y4, Y4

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

// func feSub4xAVX2(out, a, b *Fe4x)
TEXT ·feSub4xAVX2(SB), NOSPLIT, $0-24
	MOVQ out+0(FP), DI
	MOVQ a+8(FP), SI
	MOVQ b+16(FP), DX
	VMOVDQU ·fe4xConsts+96(SB), Y12   // 2*p0
	VMOVDQU ·fe4xConsts+128(SB), Y13  // 2*pe
	VMOVDQU ·fe4xConsts+160(SB), Y14  // 2*po

	VMOVDQU 0(SI), Y5;   VPADDQ Y12, Y5, Y5; VPSUBQ 0(DX), Y5, Y5
	VMOVDQU 32(SI), Y0;  VPADDQ Y14, Y0, Y0; VPSUBQ 32(DX), Y0, Y0
	VMOVDQU 64(SI), Y6;  VPADDQ Y13, Y6, Y6; VPSUBQ 64(DX), Y6, Y6
	VMOVDQU 96(SI), Y1;  VPADDQ Y14, Y1, Y1; VPSUBQ 96(DX), Y1, Y1
	VMOVDQU 128(SI), Y7; VPADDQ Y13, Y7, Y7; VPSUBQ 128(DX), Y7, Y7
	VMOVDQU 160(SI), Y2; VPADDQ Y14, Y2, Y2; VPSUBQ 160(DX), Y2, Y2
	VMOVDQU 192(SI), Y8; VPADDQ Y13, Y8, Y8; VPSUBQ 192(DX), Y8, Y8
	VMOVDQU 224(SI), Y3; VPADDQ Y14, Y3, Y3; VPSUBQ 224(DX), Y3, Y3
	VMOVDQU 256(SI), Y9; VPADDQ Y13, Y9, Y9; VPSUBQ 256(DX), Y9, Y9
	VMOVDQU 288(SI), Y4; VPADDQ Y14, Y4, Y4; VPSUBQ 288(DX), Y4, Y4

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

// CARRY_AND_PERM(ptr, dst1, dst2): loads Fe4x R=(E,H,G,F) from ptr, runs 1-pass
// carry in registers Y0..Y9, and directly stores permuted F1=(E,H,G,E) to dst1
// and F2=(F,G,F,H) to dst2 (eliminating 2 full memory passes!).
#define CARRY_AND_PERM(ptr, dst1, dst2) \
	VMOVDQU ·fe4xConsts+32(SB), Y10; \
	VMOVDQU ·fe4xConsts+64(SB), Y11; \
	VMOVDQU 0(ptr), Y5;   VMOVDQU 32(ptr), Y0; \
	VMOVDQU 64(ptr), Y6;  VMOVDQU 96(ptr), Y1; \
	VMOVDQU 128(ptr), Y7; VMOVDQU 160(ptr), Y2; \
	VMOVDQU 192(ptr), Y8; VMOVDQU 224(ptr), Y3; \
	VMOVDQU 256(ptr), Y9; VMOVDQU 288(ptr), Y4; \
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
	VPERMQ $0x24, Y5, Y12; VPERMQ $0x7b, Y5, Y13; VMOVDQU Y12, 0(dst1);   VMOVDQU Y13, 0(dst2); \
	VPERMQ $0x24, Y0, Y14; VPERMQ $0x7b, Y0, Y15; VMOVDQU Y14, 32(dst1);  VMOVDQU Y15, 32(dst2); \
	VPERMQ $0x24, Y6, Y12; VPERMQ $0x7b, Y6, Y13; VMOVDQU Y12, 64(dst1);  VMOVDQU Y13, 64(dst2); \
	VPERMQ $0x24, Y1, Y14; VPERMQ $0x7b, Y1, Y15; VMOVDQU Y14, 96(dst1);  VMOVDQU Y15, 96(dst2); \
	VPERMQ $0x24, Y7, Y12; VPERMQ $0x7b, Y7, Y13; VMOVDQU Y12, 128(dst1); VMOVDQU Y13, 128(dst2); \
	VPERMQ $0x24, Y2, Y14; VPERMQ $0x7b, Y2, Y15; VMOVDQU Y14, 160(dst1); VMOVDQU Y15, 160(dst2); \
	VPERMQ $0x24, Y8, Y12; VPERMQ $0x7b, Y8, Y13; VMOVDQU Y12, 192(dst1); VMOVDQU Y13, 192(dst2); \
	VPERMQ $0x24, Y3, Y14; VPERMQ $0x7b, Y3, Y15; VMOVDQU Y14, 224(dst1); VMOVDQU Y15, 224(dst2); \
	VPERMQ $0x24, Y9, Y12; VPERMQ $0x7b, Y9, Y13; VMOVDQU Y12, 256(dst1); VMOVDQU Y13, 256(dst2); \
	VPERMQ $0x24, Y4, Y14; VPERMQ $0x7b, Y4, Y15; VMOVDQU Y14, 288(dst1); VMOVDQU Y15, 288(dst2)

// Fused 2-round Extended Edwards doubling loop: p = [2^n]p.
// Stack layout (1136 bytes):
//   0(SP)..479(SP):    480-byte mul/sqr scratch (R8)
//   480(SP)..799(SP):  320-byte tmp1 (R9) -> A=(X,Y,Z,X+Y), then R=(E,H,G,F), then F1=(E,H,G,E)
//   800(SP)..1119(SP): 320-byte tmp2 (R10) -> S=(XX,YY,ZZ,XYsq), then F2=(F,G,F,H)
//   1120(SP):          mxcsr slot
//
// func pointDoubleN4xAVX2(p *Fe4x, n int)
TEXT ·pointDoubleN4xAVX2(SB), $1168-16
	FE4X_MXCSR_GUARD(1152(SP), pdbl_flagged)
	MOVQ p+0(FP), R11
	MOVQ n+8(FP), CX
	CMPQ CX, $0
	JLE  pdbl_done

	LEAQ 31(SP), R8
	ANDQ $-32, R8
	LEAQ 480(R8), R9
	LEAQ 800(R8), R10

pdbl_loop:
	// Pre-Round 1: tmp1[k] = (X, Y, Z, X+Y) using 1-cycle in-lane VPSHUFD + 1 VPERMQ
#define DBL_PRE1(off) \
	VMOVDQU  off(R11), Y0; \
	VPSHUFD  $0x4e, Y0, Y1; \
	VPADDQ   Y0, Y1, Y1; \
	VPERMQ   $0x00, Y1, Y1; \
	VPBLENDD $0xc0, Y1, Y0, Y0; \
	VMOVDQU  Y0, off(R9)

	DBL_PRE1(0);   DBL_PRE1(32);  DBL_PRE1(64);  DBL_PRE1(96);  DBL_PRE1(128)
	DBL_PRE1(160); DBL_PRE1(192); DBL_PRE1(224); DBL_PRE1(256); DBL_PRE1(288)

	// Round 1: tmp2 = S = (XX, YY, ZZ, (X+Y)^2)
	MOVQ R9, SI
	MOVQ R10, DI
	CALL feSqr4x_sub<>(SB)

	// Between Rounds: build R = (E, H, G, F) into tmp1 (R9) with only 2 cross-lane permutes:
	//   Y0 = (XX, YY, ZZ, XYsq)
	//   Y1 = VPSHUFD $0x4e, Y0 = (YY, XX, XYsq, ZZ)
	//   Y2 = Y0 + Y1           -> lane 0,1 = XX+YY (= H in lane 1)
	//   Y3 = Y1 + 2p - Y0      -> lane 0 = YY-XX+2p (= G), lane 1 = XX-YY+2p
	//   Y4 = VPERM2I128 $1, Y1 -> lane 0 = XYsq; Y7 = Y4 + 4p - Y2 -> lane 0 = E
	//   Y5 = VPERM2I128 $1, Y3 -> lane 2 = G, lane 3 = XX-YY+2p
	//   Y6 = Y1 + Y1 + Y5      -> lane 3 = 2*ZZ + XX-YY+2p = F
#define DBL_MIX(off, twoP, fourP) \
	VMOVDQU    off(R10), Y0; \
	VPSHUFD    $0x4e, Y0, Y1; \
	VPADDQ     Y0, Y1, Y2; \
	VPADDQ     twoP, Y1, Y3; VPSUBQ Y0, Y3, Y3; \
	VPERM2I128 $0x01, Y1, Y1, Y4; \
	VPADDQ     fourP, Y4, Y7; VPSUBQ Y2, Y7, Y7; \
	VPERM2I128 $0x01, Y3, Y3, Y5; \
	VPADDQ     Y1, Y1, Y6; VPADDQ Y5, Y6, Y6; \
	VPBLENDD   $0x0c, Y2, Y7, Y7; \
	VPBLENDD   $0x30, Y5, Y7, Y7; \
	VPBLENDD   $0xc0, Y6, Y7, Y7; \
	VMOVDQU    Y7, off(R9)

	VMOVDQU ·fe4xConsts+96(SB),  Y8
	VMOVDQU ·fe4xConsts+128(SB), Y9
	VMOVDQU ·fe4xConsts+160(SB), Y10
	VMOVDQU ·fe4xConsts+192(SB), Y11
	VMOVDQU ·fe4xConsts+224(SB), Y12
	VMOVDQU ·fe4xConsts+256(SB), Y13
	DBL_MIX(0,   Y8,  Y11)
	DBL_MIX(32,  Y10, Y13)
	DBL_MIX(64,  Y9,  Y12)
	DBL_MIX(96,  Y10, Y13)
	DBL_MIX(128, Y9,  Y12)
	DBL_MIX(160, Y10, Y13)
	DBL_MIX(192, Y9,  Y12)
	DBL_MIX(224, Y10, Y13)
	DBL_MIX(256, Y9,  Y12)
	DBL_MIX(288, Y10, Y13)

	// Fused carry + permute into F1 (R9) and F2 (R10)
	CARRY_AND_PERM(R9, R9, R10)

	// Round 2: p = F1 * F2 = (E*F, H*G, G*F, E*H)
	MOVQ R9, SI
	MOVQ R10, DX
	MOVQ R11, DI
	CALL ·feMul4x_sub(SB)

	DECQ CX
	JNE  pdbl_loop

pdbl_done:
	VZEROUPPER
	RET

// Fused 2-round Extended Edwards addition: out = p + q
// Uses 1-cycle in-lane VPSHUFD $0x4e instead of 3-cycle VPERMQ in both ADD_PRE1 and ADD_MIX!
//
// func pointAdd4xAVX2(out, p, q *Fe4x)
TEXT ·pointAdd4xAVX2(SB), $1152-24
	MOVQ p+8(FP), SI
	MOVQ q+16(FP), DX
	LEAQ 31(SP), R8
	ANDQ $-32, R8
	LEAQ 480(R8), R9
	LEAQ 800(R8), R10

// ADD_PRE1: Y0=(X1,Y1,Z1,T1), Y1=(Y1,X1,T1,Z1)
//   S = Y0+Y1 = (X1+Y1, Y1+X1, ...) -> lane 0 = Y1+X1
//   D = Y0+2p-Y1 -> lane 1 = Y1+2p-X1
#define ADD_PRE1(off, twoP) \
	VMOVDQU  off(SI), Y0; \
	VPSHUFD  $0x4e, Y0, Y1; \
	VPADDQ   Y1, Y0, Y2; \
	VPADDQ   twoP, Y0, Y3; VPSUBQ Y1, Y3, Y3; \
	VPBLENDD $0x03, Y2, Y0, Y0; \
	VPBLENDD $0x0c, Y3, Y0, Y0; \
	VMOVDQU  Y0, off(R9)

	ADD_PRE1(0,   ·fe4xConsts+96(SB))
	ADD_PRE1(32,  ·fe4xConsts+160(SB))
	ADD_PRE1(64,  ·fe4xConsts+128(SB))
	ADD_PRE1(96,  ·fe4xConsts+160(SB))
	ADD_PRE1(128, ·fe4xConsts+128(SB))
	ADD_PRE1(160, ·fe4xConsts+160(SB))
	ADD_PRE1(192, ·fe4xConsts+128(SB))
	ADD_PRE1(224, ·fe4xConsts+160(SB))
	ADD_PRE1(256, ·fe4xConsts+128(SB))
	ADD_PRE1(288, ·fe4xConsts+160(SB))

	// Round 1: put tightly-carried q in SI and uncarried P1 (< 3p) in DX -> skips CARRY_1PASS_MEM!
	MOVQ DX, SI
	MOVQ R9, DX
	MOVQ R10, DI
	CALL ·feMul4x_sub(SB)

// ADD_MIX: Y0=(PP,MM,ZZ2,TT2d), Y1=(MM,PP,TT2d,ZZ2)
//   S = Y0+Y1 = (H, H, G, G)
//   D = Y0+2p-Y1 = (E, _, F, _)
//   D_rot = VPSHUFD $0x4e, D = (_, E, _, F)
//   R = blend(D, S, 0x3c) -> (E, H, G, _); blend(R, D_rot, 0xc0) -> (E, H, G, F)
#define ADD_MIX(off, twoP) \
	VMOVDQU  off(R10), Y0; \
	VPSHUFD  $0x4e, Y0, Y1; \
	VPADDQ   Y1, Y0, Y2; \
	VPADDQ   twoP, Y0, Y3; VPSUBQ Y1, Y3, Y3; \
	VPSHUFD  $0x4e, Y3, Y4; \
	VPBLENDD $0x3c, Y2, Y3, Y3; \
	VPBLENDD $0xc0, Y4, Y3, Y3; \
	VMOVDQU  Y3, off(R9)

	ADD_MIX(0,   ·fe4xConsts+96(SB))
	ADD_MIX(32,  ·fe4xConsts+160(SB))
	ADD_MIX(64,  ·fe4xConsts+128(SB))
	ADD_MIX(96,  ·fe4xConsts+160(SB))
	ADD_MIX(128, ·fe4xConsts+128(SB))
	ADD_MIX(160, ·fe4xConsts+160(SB))
	ADD_MIX(192, ·fe4xConsts+128(SB))
	ADD_MIX(224, ·fe4xConsts+160(SB))
	ADD_MIX(256, ·fe4xConsts+128(SB))
	ADD_MIX(288, ·fe4xConsts+160(SB))

	CARRY_AND_PERM(R9, R9, R10)

	// Round 2: out = F1 * F2
	MOVQ R9, SI
	MOVQ R10, DX
	MOVQ out+0(FP), DI
	CALL ·feMul4x_sub(SB)
	VZEROUPPER
	RET

// Fused 2-round Extended Edwards subtraction: out = p - q
//
// func pointSub4xAVX2(out, p, q *Fe4x)
TEXT ·pointSub4xAVX2(SB), $1472-24
	MOVQ p+8(FP), SI
	MOVQ q+16(FP), DX
	LEAQ 31(SP), R8
	ANDQ $-32, R8
	LEAQ 480(R8), R9
	LEAQ 800(R8), R10
	LEAQ 1120(R8), R11

// Swap lanes 0 & 1 of q using 1-cycle in-lane VPSHUFD + VPBLENDD (zero VPERMQ!)
#define SWAPQ_LIMB(off) \
	VMOVDQU  off(DX), Y0; \
	VPSHUFD  $0x4e, Y0, Y1; \
	VPBLENDD $0x0f, Y1, Y0, Y0; \
	VMOVDQU  Y0, off(R11)

	SWAPQ_LIMB(0);   SWAPQ_LIMB(32);  SWAPQ_LIMB(64);  SWAPQ_LIMB(96);  SWAPQ_LIMB(128)
	SWAPQ_LIMB(160); SWAPQ_LIMB(192); SWAPQ_LIMB(224); SWAPQ_LIMB(256); SWAPQ_LIMB(288)

	ADD_PRE1(0,   ·fe4xConsts+96(SB))
	ADD_PRE1(32,  ·fe4xConsts+160(SB))
	ADD_PRE1(64,  ·fe4xConsts+128(SB))
	ADD_PRE1(96,  ·fe4xConsts+160(SB))
	ADD_PRE1(128, ·fe4xConsts+128(SB))
	ADD_PRE1(160, ·fe4xConsts+160(SB))
	ADD_PRE1(192, ·fe4xConsts+128(SB))
	ADD_PRE1(224, ·fe4xConsts+160(SB))
	ADD_PRE1(256, ·fe4xConsts+128(SB))
	ADD_PRE1(288, ·fe4xConsts+160(SB))

	// Round 1: tightly-carried q_swapped in SI, uncarried P1 (< 3p) in DX
	MOVQ R11, SI
	MOVQ R9, DX
	MOVQ R10, DI
	CALL ·feMul4x_sub(SB)

// SUB_MIX: Y0=(PP,MM,ZZ2,TT2d), Y1=(MM,PP,TT2d,ZZ2)
//   S = Y0+Y1 = (H, H, F, F)
//   D = Y0+2p-Y1 = (E, _, G, _)
//   R = blend(D, S, 0xcc) -> (E, H, G, F) in ONE SINGLE BLEND!
#define SUB_MIX(off, twoP) \
	VMOVDQU  off(R10), Y0; \
	VPSHUFD  $0x4e, Y0, Y1; \
	VPADDQ   Y1, Y0, Y2; \
	VPADDQ   twoP, Y0, Y3; VPSUBQ Y1, Y3, Y3; \
	VPBLENDD $0xcc, Y2, Y3, Y3; \
	VMOVDQU  Y3, off(R9)

	SUB_MIX(0,   ·fe4xConsts+96(SB))
	SUB_MIX(32,  ·fe4xConsts+160(SB))
	SUB_MIX(64,  ·fe4xConsts+128(SB))
	SUB_MIX(96,  ·fe4xConsts+160(SB))
	SUB_MIX(128, ·fe4xConsts+128(SB))
	SUB_MIX(160, ·fe4xConsts+160(SB))
	SUB_MIX(192, ·fe4xConsts+128(SB))
	SUB_MIX(224, ·fe4xConsts+160(SB))
	SUB_MIX(256, ·fe4xConsts+128(SB))
	SUB_MIX(288, ·fe4xConsts+160(SB))

	CARRY_AND_PERM(R9, R9, R10)

	// Round 2: out = F1 * F2
	MOVQ R9, SI
	MOVQ R10, DX
	MOVQ out+0(FP), DI
	CALL ·feMul4x_sub(SB)
	VZEROUPPER
	RET

// pointToProjCached4xAVX2 converts an Extended point p = (X, Y, Z, T) in Fe4x
// directly into projCached4x = (Y+X, Y-X, 2Z, 2dT) using a single feMul4x_sub
// by mult4 = (1, 1, 2, 2d).
//
// func pointToProjCached4xAVX2(out, p, mult4 *Fe4x)
TEXT ·pointToProjCached4xAVX2(SB), $832-24
	MOVQ p+8(FP), SI
	MOVQ mult4+16(FP), DX
	LEAQ 31(SP), R8
	ANDQ $-32, R8
	LEAQ 480(R8), R9

	ADD_PRE1(0,   ·fe4xConsts+96(SB))
	ADD_PRE1(32,  ·fe4xConsts+160(SB))
	ADD_PRE1(64,  ·fe4xConsts+128(SB))
	ADD_PRE1(96,  ·fe4xConsts+160(SB))
	ADD_PRE1(128, ·fe4xConsts+128(SB))
	ADD_PRE1(160, ·fe4xConsts+160(SB))
	ADD_PRE1(192, ·fe4xConsts+128(SB))
	ADD_PRE1(224, ·fe4xConsts+160(SB))
	ADD_PRE1(256, ·fe4xConsts+128(SB))
	ADD_PRE1(288, ·fe4xConsts+160(SB))

	// out = (1, 1, 2, 2d) * (Y+X, Y-X, Z, T) — tightly-carried mult4 in SI!
	MOVQ DX, SI
	MOVQ R9, DX
	MOVQ out+0(FP), DI
	CALL ·feMul4x_sub(SB)
	VZEROUPPER
	RET

// Internal subroutines for fused multi-step AVX2 point chains (zero VZEROUPPER).
// All preserve BX, R8, R9, R10, R11, R12, R13, R14, R15.

// pointDouble4x_sub doubles (R11) in-place using R8(scratch), R9(tmp1), R10(tmp2).
TEXT ·pointDouble4x_sub(SB), NOSPLIT|NOFRAME, $0
	DBL_PRE1(0);   DBL_PRE1(32);  DBL_PRE1(64);  DBL_PRE1(96);  DBL_PRE1(128)
	DBL_PRE1(160); DBL_PRE1(192); DBL_PRE1(224); DBL_PRE1(256); DBL_PRE1(288)
	MOVQ R9, SI
	MOVQ R10, DI
	CALL feSqr4x_sub<>(SB)
	VMOVDQU ·fe4xConsts+96(SB),  Y8
	VMOVDQU ·fe4xConsts+128(SB), Y9
	VMOVDQU ·fe4xConsts+160(SB), Y10
	VMOVDQU ·fe4xConsts+192(SB), Y11
	VMOVDQU ·fe4xConsts+224(SB), Y12
	VMOVDQU ·fe4xConsts+256(SB), Y13
	DBL_MIX(0,   Y8,  Y11)
	DBL_MIX(32,  Y10, Y13)
	DBL_MIX(64,  Y9,  Y12)
	DBL_MIX(96,  Y10, Y13)
	DBL_MIX(128, Y9,  Y12)
	DBL_MIX(160, Y10, Y13)
	DBL_MIX(192, Y9,  Y12)
	DBL_MIX(224, Y10, Y13)
	DBL_MIX(256, Y9,  Y12)
	DBL_MIX(288, Y10, Y13)
	CARRY_AND_PERM(R9, R9, R10)
	MOVQ R9, SI
	MOVQ R10, DX
	MOVQ R11, DI
	CALL ·feMul4x_sub(SB)
	RET

// pointAdd4x_sub sets (DI) = (SI) + (DX), using R8(scratch), R9(tmp1), R10(tmp2).
TEXT ·pointAdd4x_sub(SB), NOSPLIT|NOFRAME, $0
	MOVQ DI, CX
	VMOVDQU ·fe4xConsts+96(SB),  Y12
	VMOVDQU ·fe4xConsts+128(SB), Y13
	VMOVDQU ·fe4xConsts+160(SB), Y14
	ADD_PRE1(0,   Y12)
	ADD_PRE1(32,  Y14)
	ADD_PRE1(64,  Y13)
	ADD_PRE1(96,  Y14)
	ADD_PRE1(128, Y13)
	ADD_PRE1(160, Y14)
	ADD_PRE1(192, Y13)
	ADD_PRE1(224, Y14)
	ADD_PRE1(256, Y13)
	ADD_PRE1(288, Y14)
	MOVQ DX, SI
	MOVQ R9, DX
	MOVQ R10, DI
	CALL ·feMul4x_sub(SB)
	VMOVDQU ·fe4xConsts+96(SB),  Y12
	VMOVDQU ·fe4xConsts+128(SB), Y13
	VMOVDQU ·fe4xConsts+160(SB), Y14
	ADD_MIX(0,   Y12)
	ADD_MIX(32,  Y14)
	ADD_MIX(64,  Y13)
	ADD_MIX(96,  Y14)
	ADD_MIX(128, Y13)
	ADD_MIX(160, Y14)
	ADD_MIX(192, Y13)
	ADD_MIX(224, Y14)
	ADD_MIX(256, Y13)
	ADD_MIX(288, Y14)
	CARRY_AND_PERM(R9, R9, R10)
	MOVQ R9, SI
	MOVQ R10, DX
	MOVQ CX, DI
	CALL ·feMul4x_sub(SB)
	RET

// pointSub4x_sub sets (DI) = (SI) - (DX), using R8..R10 and R12 (320-byte swap temp).
TEXT pointSub4x_sub<>(SB), NOSPLIT|NOFRAME, $0
	MOVQ DI, CX
#define SWAPQ_R12(off) \
	VMOVDQU  off(DX), Y0; \
	VPSHUFD  $0x4e, Y0, Y1; \
	VPBLENDD $0x0f, Y1, Y0, Y0; \
	VMOVDQU  Y0, off(R12)

	SWAPQ_R12(0);   SWAPQ_R12(32);  SWAPQ_R12(64);  SWAPQ_R12(96);  SWAPQ_R12(128)
	SWAPQ_R12(160); SWAPQ_R12(192); SWAPQ_R12(224); SWAPQ_R12(256); SWAPQ_R12(288)
	ADD_PRE1(0,   ·fe4xConsts+96(SB))
	ADD_PRE1(32,  ·fe4xConsts+160(SB))
	ADD_PRE1(64,  ·fe4xConsts+128(SB))
	ADD_PRE1(96,  ·fe4xConsts+160(SB))
	ADD_PRE1(128, ·fe4xConsts+128(SB))
	ADD_PRE1(160, ·fe4xConsts+160(SB))
	ADD_PRE1(192, ·fe4xConsts+128(SB))
	ADD_PRE1(224, ·fe4xConsts+160(SB))
	ADD_PRE1(256, ·fe4xConsts+128(SB))
	ADD_PRE1(288, ·fe4xConsts+160(SB))
	MOVQ R12, SI
	MOVQ R9, DX
	MOVQ R10, DI
	CALL ·feMul4x_sub(SB)
	SUB_MIX(0,   ·fe4xConsts+96(SB))
	SUB_MIX(32,  ·fe4xConsts+160(SB))
	SUB_MIX(64,  ·fe4xConsts+128(SB))
	SUB_MIX(96,  ·fe4xConsts+160(SB))
	SUB_MIX(128, ·fe4xConsts+128(SB))
	SUB_MIX(160, ·fe4xConsts+160(SB))
	SUB_MIX(192, ·fe4xConsts+128(SB))
	SUB_MIX(224, ·fe4xConsts+160(SB))
	SUB_MIX(256, ·fe4xConsts+128(SB))
	SUB_MIX(288, ·fe4xConsts+160(SB))
	CARRY_AND_PERM(R9, R9, R10)
	MOVQ R9, SI
	MOVQ R10, DX
	MOVQ CX, DI
	CALL ·feMul4x_sub(SB)
	RET

// pointToProjCached4x_sub sets (DI) = toProjCached((SI), (DX)) using R8, R9.
TEXT ·pointToProjCached4x_sub(SB), NOSPLIT|NOFRAME, $0
	ADD_PRE1(0,   ·fe4xConsts+96(SB))
	ADD_PRE1(32,  ·fe4xConsts+160(SB))
	ADD_PRE1(64,  ·fe4xConsts+128(SB))
	ADD_PRE1(96,  ·fe4xConsts+160(SB))
	ADD_PRE1(128, ·fe4xConsts+128(SB))
	ADD_PRE1(160, ·fe4xConsts+160(SB))
	ADD_PRE1(192, ·fe4xConsts+128(SB))
	ADD_PRE1(224, ·fe4xConsts+160(SB))
	ADD_PRE1(256, ·fe4xConsts+128(SB))
	ADD_PRE1(288, ·fe4xConsts+160(SB))
	MOVQ DX, SI
	MOVQ R9, DX
	CALL ·feMul4x_sub(SB)
	RET

// copyFe4x_sub copies 320 bytes from (SI) to (DI).
TEXT copyFe4x_sub<>(SB), NOSPLIT|NOFRAME, $0
	VMOVDQU 0(SI), Y0;   VMOVDQU Y0, 0(DI)
	VMOVDQU 32(SI), Y1;  VMOVDQU Y1, 32(DI)
	VMOVDQU 64(SI), Y2;  VMOVDQU Y2, 64(DI)
	VMOVDQU 96(SI), Y3;  VMOVDQU Y3, 96(DI)
	VMOVDQU 128(SI), Y4; VMOVDQU Y4, 128(DI)
	VMOVDQU 160(SI), Y5; VMOVDQU Y5, 160(DI)
	VMOVDQU 192(SI), Y6; VMOVDQU Y6, 192(DI)
	VMOVDQU 224(SI), Y7; VMOVDQU Y7, 224(DI)
	VMOVDQU 256(SI), Y8; VMOVDQU Y8, 256(DI)
	VMOVDQU 288(SI), Y9; VMOVDQU Y9, 288(DI)
	RET

// strausVerifyAVX2 builds width-4 wNAF tables [1,3,5,7]*pA and [1,3,5,7]*pR
// and executes the entire 128-bit Straus loop folding cols[3..0] into the last
// 4 doublings — all inside a single AVX2 call with zero intermediate VZEROUPPERs.
//
// Stack layout (4960 bytes):
//   0..479(SP):     480-byte mul/sqr scratch (R8)
//   480..799(SP):   320-byte tmp1 (R9)
//   800..1119(SP):  320-byte tmp2 (R10)
//   1120..1439(SP): 320-byte acc (R11)
//   1440..1759(SP): 320-byte qSwap (R12)
//   1760..3039(SP): 4*320 = 1280 bytes aTable[0..3]
//   3040..4319(SP): 4*320 = 1280 bytes rTable[0..3]
//   4320..4639(SP): 320-byte p2Cached
//   4640..4959(SP): 320-byte cur
//
// func strausVerifyAVX2(out, pA, pR, mult4 *Fe4x, cols *[4]Fe4x, uNaf, vNaf *int8, top int)
TEXT ·strausVerifyAVX2(SB), $4992-64
	LEAQ 31(SP), R8
	ANDQ $-32, R8
	LEAQ 480(R8), R9
	LEAQ 800(R8), R10
	LEAQ 1440(R8), R12

	// Helper macro: build 4 odd multiples [1,3,5,7]*srcPtr into tblBase(R8)
#define BUILD_NAF4_TBL(srcPtr, tblOff) \
	MOVQ srcPtr, SI; MOVQ mult4+24(FP), DX; LEAQ (tblOff+0)(R8), DI; CALL ·pointToProjCached4x_sub(SB); \
	MOVQ srcPtr, SI; LEAQ 4640(R8), DI; CALL copyFe4x_sub<>(SB); \
	LEAQ 4640(R8), R11; CALL ·pointDouble4x_sub(SB); \
	LEAQ 4640(R8), SI; MOVQ mult4+24(FP), DX; LEAQ 4320(R8), DI; CALL ·pointToProjCached4x_sub(SB); \
	MOVQ srcPtr, SI; LEAQ 4640(R8), DI; CALL copyFe4x_sub<>(SB); \
	LEAQ 4640(R8), SI; LEAQ 4320(R8), DX; LEAQ 4640(R8), DI; CALL ·pointAdd4x_sub(SB); \
	LEAQ 4640(R8), SI; MOVQ mult4+24(FP), DX; LEAQ (tblOff+320)(R8), DI; CALL ·pointToProjCached4x_sub(SB); \
	LEAQ 4640(R8), SI; LEAQ 4320(R8), DX; LEAQ 4640(R8), DI; CALL ·pointAdd4x_sub(SB); \
	LEAQ 4640(R8), SI; MOVQ mult4+24(FP), DX; LEAQ (tblOff+640)(R8), DI; CALL ·pointToProjCached4x_sub(SB); \
	LEAQ 4640(R8), SI; LEAQ 4320(R8), DX; LEAQ 4640(R8), DI; CALL ·pointAdd4x_sub(SB); \
	LEAQ 4640(R8), SI; MOVQ mult4+24(FP), DX; LEAQ (tblOff+960)(R8), DI; CALL ·pointToProjCached4x_sub(SB)

	BUILD_NAF4_TBL(pA+8(FP), 1760)
	BUILD_NAF4_TBL(pR+16(FP), 3040)

	// Initialize acc (R11) = identity (0, 1, 1, 0)
	LEAQ 1120(R8), R11
	VMOVDQU fe4xIdExt<>(SB), Y0
	VPXOR   X1, X1, X1
	VMOVDQU Y0, 0(R11)
	VMOVDQU Y1, 32(R11);  VMOVDQU Y1, 64(R11);  VMOVDQU Y1, 96(R11)
	VMOVDQU Y1, 128(R11); VMOVDQU Y1, 160(R11); VMOVDQU Y1, 192(R11)
	VMOVDQU Y1, 224(R11); VMOVDQU Y1, 256(R11); VMOVDQU Y1, 288(R11)

	MOVQ uNaf+40(FP), R13
	MOVQ vNaf+48(FP), R14
	XORQ R15, R15           // started = 0
	MOVQ top+56(FP), BX

sv_loop:
	TESTQ R15, R15
	JZ    sv_check_u
	CALL  ·pointDouble4x_sub(SB)

sv_check_u:
	MOVBQSX (R13)(BX*1), AX
	TESTQ   AX, AX
	JZ      sv_check_v
	MOVQ    $1, R15
	JG      sv_u_pos
	NEGQ    AX
	SHRQ    $1, AX
	SHLQ    $6, AX
	LEAQ    (AX)(AX*4), AX
	LEAQ    1760(R8)(AX*1), DX
	MOVQ    R11, SI
	MOVQ    R11, DI
	CALL    pointSub4x_sub<>(SB)
	JMP     sv_check_v
sv_u_pos:
	SHRQ    $1, AX
	SHLQ    $6, AX
	LEAQ    (AX)(AX*4), AX
	LEAQ    1760(R8)(AX*1), DX
	MOVQ    R11, SI
	MOVQ    R11, DI
	CALL    ·pointAdd4x_sub(SB)

sv_check_v:
	MOVBQSX (R14)(BX*1), AX
	TESTQ   AX, AX
	JZ      sv_check_col
	MOVQ    $1, R15
	JG      sv_v_pos
	NEGQ    AX
	SHRQ    $1, AX
	SHLQ    $6, AX
	LEAQ    (AX)(AX*4), AX
	LEAQ    3040(R8)(AX*1), DX
	MOVQ    R11, SI
	MOVQ    R11, DI
	CALL    pointSub4x_sub<>(SB)
	JMP     sv_check_col
sv_v_pos:
	SHRQ    $1, AX
	SHLQ    $6, AX
	LEAQ    (AX)(AX*4), AX
	LEAQ    3040(R8)(AX*1), DX
	MOVQ    R11, SI
	MOVQ    R11, DI
	CALL    ·pointAdd4x_sub(SB)

sv_check_col:
	CMPQ BX, $3
	JG   sv_next
	MOVQ $1, R15
	MOVQ BX, AX
	SHLQ $6, AX
	LEAQ (AX)(AX*4), AX
	ADDQ cols+32(FP), AX
	MOVQ AX, DX
	MOVQ R11, SI
	MOVQ R11, DI
	CALL ·pointAdd4x_sub(SB)

sv_next:
	DECQ BX
	JGE  sv_loop

	MOVQ R11, SI
	MOVQ out+0(FP), DI
	CALL copyFe4x_sub<>(SB)
	VZEROUPPER
	RET

// combineBitAccsAVX2 evaluates sum_{i=0}^{n-1} 2^i * pts[i] + sum_{j=0}^{3} 2^j * cols[j]
// where pts[0..n-1] and cols[0..3] are projCached4x points, inside ONE AVX2 call
// with zero intermediate VZEROUPPERs.
//
// Stack layout (1440 bytes):
//   0..479(SP):     480-byte mul/sqr scratch (R8)
//   480..799(SP):   320-byte tmp1 (R9)
//   800..1119(SP):  320-byte tmp2 (R10)
//   1120..1439(SP): 320-byte acc (R11)
//
// func combineBitAccsAVX2(out *Fe4x, pts *Fe4x, n int, cols *[4]Fe4x)
TEXT ·combineBitAccsAVX2(SB), $1472-32
	LEAQ 31(SP), R8
	ANDQ $-32, R8
	LEAQ 480(R8), R9
	LEAQ 800(R8), R10
	LEAQ 1120(R8), R11

	// Initialize acc = identity (0, 1, 1, 0)
	VMOVDQU fe4xIdExt<>(SB), Y0
	VPXOR   X1, X1, X1
	VMOVDQU Y0, 0(R11)
	VMOVDQU Y1, 32(R11);  VMOVDQU Y1, 64(R11);  VMOVDQU Y1, 96(R11)
	VMOVDQU Y1, 128(R11); VMOVDQU Y1, 160(R11); VMOVDQU Y1, 192(R11)
	VMOVDQU Y1, 224(R11); VMOVDQU Y1, 256(R11); VMOVDQU Y1, 288(R11)

	MOVQ n+16(FP), BX
	DECQ BX
	JL   cba_done
	MOVQ BX, R13            // save n-1
	MOVQ pts+8(FP), R14
	MOVQ cols+24(FP), R15

cba_loop:
	CMPQ BX, R13
	JEQ  cba_no_dbl
	CALL ·pointDouble4x_sub(SB)
cba_no_dbl:
	MOVQ BX, AX
	SHLQ $6, AX
	LEAQ (AX)(AX*4), AX
	LEAQ (R14)(AX*1), DX
	MOVQ R11, SI
	MOVQ R11, DI
	CALL ·pointAdd4x_sub(SB)

	CMPQ BX, $3
	JG   cba_next
	MOVQ BX, AX
	SHLQ $6, AX
	LEAQ (AX)(AX*4), AX
	LEAQ (R15)(AX*1), DX
	MOVQ R11, SI
	MOVQ R11, DI
	CALL ·pointAdd4x_sub(SB)

cba_next:
	DECQ BX
	JGE  cba_loop

cba_done:
	MOVQ R11, SI
	MOVQ out+0(FP), DI
	CALL copyFe4x_sub<>(SB)
	VZEROUPPER
	RET

// fe4xPrefixMulAVX2 computes prefix[0] = z[0], prefix[i] = prefix[i-1] * z[i]
// for i = 1..n-1 inside ONE AVX2 call (zero intermediate VZEROUPPERs / MXCSR guards).
//
// func fe4xPrefixMulAVX2(prefix, z *Fe4x, n int)
TEXT ·fe4xPrefixMulAVX2(SB), $512-24
	MOVQ n+16(FP), CX
	CMPQ CX, $0
	JLE  fpm_done
	MOVQ z+8(FP), SI
	MOVQ prefix+0(FP), DI
	CALL copyFe4x_sub<>(SB)
	DECQ CX
	JEQ  fpm_done

	LEAQ 31(SP), R8
	ANDQ $-32, R8
	MOVQ prefix+0(FP), R9   // prev = &prefix[i-1]
	MOVQ z+8(FP), R10
	ADDQ $320, R10          // curZ = &z[i]
	MOVQ R9, R11
	ADDQ $320, R11          // dst  = &prefix[i]

fpm_loop:
	MOVQ R9, SI
	MOVQ R10, DX
	MOVQ R11, DI
	CALL ·feMul4x_sub(SB)
	ADDQ $320, R9
	ADDQ $320, R10
	ADDQ $320, R11
	DECQ CX
	JNE  fpm_loop

fpm_done:
	VZEROUPPER
	RET

// fe4xBatchToAffineAVX2 runs the entire backward Montgomery batch-inversion sweep
// for n 4-lane Extended points inside ONE AVX2 call (zero intermediate VZEROUPPERs).
//
// Stack layout (1760 bytes):
//   0..479(SP):     480-byte mul scratch (R8)
//   480..799(SP):   320-byte invZ (R9)
//   800..1119(SP):  320-byte ax   (R10)
//   1120..1439(SP): 320-byte ay   (R11)
//   1440..1759(SP): 320-byte axy  (R12)
//
// func fe4xBatchToAffineAVX2(invAcc, d2Four, prefix, tX, tY, tZ, outYpX, outYmX, outT2d, outNegT2d *Fe4x, n int)
TEXT ·fe4xBatchToAffineAVX2(SB), $1792-88
	MOVQ n+80(FP), BX
	DECQ BX
	JL   bta_done

	LEAQ 31(SP), R8
	ANDQ $-32, R8
	LEAQ 480(R8), R9
	LEAQ 800(R8), R10
	LEAQ 1120(R8), R11
	LEAQ 1440(R8), R12

	// R13 = BX * 320
	MOVQ BX, R13
	SHLQ $6, R13
	LEAQ (R13)(R13*4), R13

bta_loop:
	TESTQ BX, BX
	JZ    bta_first
	// invZ = invAcc * prefix[BX-1]; invAcc = invAcc * tZ[BX]
	MOVQ invAcc+0(FP), SI
	MOVQ prefix+16(FP), DX
	LEAQ -320(DX)(R13*1), DX
	MOVQ R9, DI
	CALL ·feMul4x_sub(SB)

	MOVQ invAcc+0(FP), SI
	MOVQ tZ+40(FP), DX
	ADDQ R13, DX
	MOVQ SI, DI
	CALL ·feMul4x_sub(SB)
	JMP  bta_coords

bta_first:
	MOVQ invAcc+0(FP), SI
	MOVQ R9, DI
	CALL copyFe4x_sub<>(SB)

bta_coords:
	// ax = tX[BX] * invZ -> R10
	MOVQ tX+24(FP), SI; ADDQ R13, SI; MOVQ R9, DX; MOVQ R10, DI; CALL ·feMul4x_sub(SB)
	// ay = tY[BX] * invZ -> R11
	MOVQ tY+32(FP), SI; ADDQ R13, SI; MOVQ R9, DX; MOVQ R11, DI; CALL ·feMul4x_sub(SB)

	// outYpX[BX] = carry(ay + ax)
	MOVQ outYpX+48(FP), DI; ADDQ R13, DI
	VMOVDQU 0(R11), Y5;   VPADDQ 0(R10), Y5, Y5
	VMOVDQU 32(R11), Y0;  VPADDQ 32(R10), Y0, Y0
	VMOVDQU 64(R11), Y6;  VPADDQ 64(R10), Y6, Y6
	VMOVDQU 96(R11), Y1;  VPADDQ 96(R10), Y1, Y1
	VMOVDQU 128(R11), Y7; VPADDQ 128(R10), Y7, Y7
	VMOVDQU 160(R11), Y2; VPADDQ 160(R10), Y2, Y2
	VMOVDQU 192(R11), Y8; VPADDQ 192(R10), Y8, Y8
	VMOVDQU 224(R11), Y3; VPADDQ 224(R10), Y3, Y3
	VMOVDQU 256(R11), Y9; VPADDQ 256(R10), Y9, Y9
	VMOVDQU 288(R11), Y4; VPADDQ 288(R10), Y4, Y4
	VMOVDQU ·fe4xConsts+32(SB), Y14
	VMOVDQU ·fe4xConsts+64(SB), Y15
	VPSRLQ $26, Y5, Y12; VPAND Y14, Y5, Y5; VPADDQ Y12, Y0, Y0
	VPSRLQ $26, Y6, Y13; VPAND Y14, Y6, Y6; VPADDQ Y13, Y1, Y1
	VPSRLQ $26, Y7, Y12; VPAND Y14, Y7, Y7; VPADDQ Y12, Y2, Y2
	VPSRLQ $26, Y8, Y13; VPAND Y14, Y8, Y8; VPADDQ Y13, Y3, Y3
	VPSRLQ $26, Y9, Y12; VPAND Y14, Y9, Y9; VPADDQ Y12, Y4, Y4
	VPSRLQ $25, Y0, Y12; VPAND Y15, Y0, Y0; VPADDQ Y12, Y6, Y6
	VPSRLQ $25, Y1, Y13; VPAND Y15, Y1, Y1; VPADDQ Y13, Y7, Y7
	VPSRLQ $25, Y2, Y12; VPAND Y15, Y2, Y2; VPADDQ Y12, Y8, Y8
	VPSRLQ $25, Y3, Y13; VPAND Y15, Y3, Y3; VPADDQ Y13, Y9, Y9
	VPSRLQ $25, Y4, Y12; VPAND Y15, Y4, Y4
	VPSLLQ $4, Y12, Y13; VPADDQ Y12, Y13, Y13; VPSLLQ $1, Y12, Y12; VPADDQ Y12, Y13, Y13; VPADDQ Y13, Y5, Y5
	VMOVDQU Y5, 0(DI);   VMOVDQU Y0, 32(DI)
	VMOVDQU Y6, 64(DI);  VMOVDQU Y1, 96(DI)
	VMOVDQU Y7, 128(DI); VMOVDQU Y2, 160(DI)
	VMOVDQU Y8, 192(DI); VMOVDQU Y3, 224(DI)
	VMOVDQU Y9, 256(DI); VMOVDQU Y4, 288(DI)

	// outYmX[BX] = carry(ay + 2p - ax)
	MOVQ outYmX+56(FP), DI; ADDQ R13, DI
	VMOVDQU ·fe4xConsts+96(SB), Y12
	VMOVDQU ·fe4xConsts+128(SB), Y13
	VMOVDQU ·fe4xConsts+160(SB), Y14
	VMOVDQU 0(R11), Y5;   VPADDQ Y12, Y5, Y5; VPSUBQ 0(R10), Y5, Y5
	VMOVDQU 32(R11), Y0;  VPADDQ Y14, Y0, Y0; VPSUBQ 32(R10), Y0, Y0
	VMOVDQU 64(R11), Y6;  VPADDQ Y13, Y6, Y6; VPSUBQ 64(R10), Y6, Y6
	VMOVDQU 96(R11), Y1;  VPADDQ Y14, Y1, Y1; VPSUBQ 96(R10), Y1, Y1
	VMOVDQU 128(R11), Y7; VPADDQ Y13, Y7, Y7; VPSUBQ 128(R10), Y7, Y7
	VMOVDQU 160(R11), Y2; VPADDQ Y14, Y2, Y2; VPSUBQ 160(R10), Y2, Y2
	VMOVDQU 192(R11), Y8; VPADDQ Y13, Y8, Y8; VPSUBQ 192(R10), Y8, Y8
	VMOVDQU 224(R11), Y3; VPADDQ Y14, Y3, Y3; VPSUBQ 224(R10), Y3, Y3
	VMOVDQU 256(R11), Y9; VPADDQ Y13, Y9, Y9; VPSUBQ 256(R10), Y9, Y9
	VMOVDQU 288(R11), Y4; VPADDQ Y14, Y4, Y4; VPSUBQ 288(R10), Y4, Y4
	VMOVDQU ·fe4xConsts+32(SB), Y14
	VMOVDQU ·fe4xConsts+64(SB), Y15
	VPSRLQ $26, Y5, Y12; VPAND Y14, Y5, Y5; VPADDQ Y12, Y0, Y0
	VPSRLQ $26, Y6, Y13; VPAND Y14, Y6, Y6; VPADDQ Y13, Y1, Y1
	VPSRLQ $26, Y7, Y12; VPAND Y14, Y7, Y7; VPADDQ Y12, Y2, Y2
	VPSRLQ $26, Y8, Y13; VPAND Y14, Y8, Y8; VPADDQ Y13, Y3, Y3
	VPSRLQ $26, Y9, Y12; VPAND Y14, Y9, Y9; VPADDQ Y12, Y4, Y4
	VPSRLQ $25, Y0, Y12; VPAND Y15, Y0, Y0; VPADDQ Y12, Y6, Y6
	VPSRLQ $25, Y1, Y13; VPAND Y15, Y1, Y1; VPADDQ Y13, Y7, Y7
	VPSRLQ $25, Y2, Y12; VPAND Y15, Y2, Y2; VPADDQ Y12, Y8, Y8
	VPSRLQ $25, Y3, Y13; VPAND Y15, Y3, Y3; VPADDQ Y13, Y9, Y9
	VPSRLQ $25, Y4, Y12; VPAND Y15, Y4, Y4
	VPSLLQ $4, Y12, Y13; VPADDQ Y12, Y13, Y13; VPSLLQ $1, Y12, Y12; VPADDQ Y12, Y13, Y13; VPADDQ Y13, Y5, Y5
	VMOVDQU Y5, 0(DI);   VMOVDQU Y0, 32(DI)
	VMOVDQU Y6, 64(DI);  VMOVDQU Y1, 96(DI)
	VMOVDQU Y7, 128(DI); VMOVDQU Y2, 160(DI)
	VMOVDQU Y8, 192(DI); VMOVDQU Y3, 224(DI)
	VMOVDQU Y9, 256(DI); VMOVDQU Y4, 288(DI)

	// axy = ax * ay -> R12; outT2d[BX] = axy * d2Four
	MOVQ R10, SI; MOVQ R11, DX; MOVQ R12, DI; CALL ·feMul4x_sub(SB)
	MOVQ R12, SI; MOVQ d2Four+8(FP), DX; MOVQ outT2d+64(FP), DI; ADDQ R13, DI; CALL ·feMul4x_sub(SB)

	// outNegT2d[BX] = carry(2p - outT2d[BX])
	MOVQ outT2d+64(FP), SI;    ADDQ R13, SI
	MOVQ outNegT2d+72(FP), DI; ADDQ R13, DI
	VMOVDQU ·fe4xConsts+96(SB), Y12
	VMOVDQU ·fe4xConsts+128(SB), Y13
	VMOVDQU ·fe4xConsts+160(SB), Y14
	VPSUBQ 0(SI), Y12, Y5
	VPSUBQ 32(SI), Y14, Y0
	VPSUBQ 64(SI), Y13, Y6
	VPSUBQ 96(SI), Y14, Y1
	VPSUBQ 128(SI), Y13, Y7
	VPSUBQ 160(SI), Y14, Y2
	VPSUBQ 192(SI), Y13, Y8
	VPSUBQ 224(SI), Y14, Y3
	VPSUBQ 256(SI), Y13, Y9
	VPSUBQ 288(SI), Y14, Y4
	VMOVDQU ·fe4xConsts+32(SB), Y14
	VMOVDQU ·fe4xConsts+64(SB), Y15
	VPSRLQ $26, Y5, Y12; VPAND Y14, Y5, Y5; VPADDQ Y12, Y0, Y0
	VPSRLQ $26, Y6, Y13; VPAND Y14, Y6, Y6; VPADDQ Y13, Y1, Y1
	VPSRLQ $26, Y7, Y12; VPAND Y14, Y7, Y7; VPADDQ Y12, Y2, Y2
	VPSRLQ $26, Y8, Y13; VPAND Y14, Y8, Y8; VPADDQ Y13, Y3, Y3
	VPSRLQ $26, Y9, Y12; VPAND Y14, Y9, Y9; VPADDQ Y12, Y4, Y4
	VPSRLQ $25, Y0, Y12; VPAND Y15, Y0, Y0; VPADDQ Y12, Y6, Y6
	VPSRLQ $25, Y1, Y13; VPAND Y15, Y1, Y1; VPADDQ Y13, Y7, Y7
	VPSRLQ $25, Y2, Y12; VPAND Y15, Y2, Y2; VPADDQ Y12, Y8, Y8
	VPSRLQ $25, Y3, Y13; VPAND Y15, Y3, Y3; VPADDQ Y13, Y9, Y9
	VPSRLQ $25, Y4, Y12; VPAND Y15, Y4, Y4
	VPSLLQ $4, Y12, Y13; VPADDQ Y12, Y13, Y13; VPSLLQ $1, Y12, Y12; VPADDQ Y12, Y13, Y13; VPADDQ Y13, Y5, Y5
	VMOVDQU Y5, 0(DI);   VMOVDQU Y0, 32(DI)
	VMOVDQU Y6, 64(DI);  VMOVDQU Y1, 96(DI)
	VMOVDQU Y7, 128(DI); VMOVDQU Y2, 160(DI)
	VMOVDQU Y8, 192(DI); VMOVDQU Y3, 224(DI)
	VMOVDQU Y9, 256(DI); VMOVDQU Y4, 288(DI)

	SUBQ $320, R13
	DECQ BX
	JGE  bta_loop

bta_done:
	VZEROUPPER
	RET
