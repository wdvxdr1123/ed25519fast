// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build amd64 && !purego

#include "textflag.h"

// AVX2-interleaved period-three divstep inversion modulo p = 2^255 - 19
// (Chapter 7 of anthropics/crypto-notes/000002-fast-p521-p384).
//
// Struct division30 offsets:
//   below:  0   (32 bytes)
//   x:      32  (10 * 32 = 320 bytes: 9 limbs of 30 bits + 1 sign limb)
//   m:      352 (10 * 32 = 320 bytes)
//   matrix: 672 (2 * 32 = 64 bytes)
//   inv:    736 (32 bytes)

// Constant vectors for division30 (32-byte aligned in RODATA).
// +0:   2^62 - 2^32 (bias for signed-to-unsigned 30-bit shift)
// +32:  mask30 = 2^30 - 1
// +64:  2^32 (carry raise)
// +96:  lanes of d and e (0, 0, -1, -1)
// +128: two (2, 2, 2, 2)
// +160: rounding = 1 << 37 (rounds v and r out of top bits)
DATA div30consts<>+0(SB)/8,   $0x3fffffff00000000
DATA div30consts<>+8(SB)/8,   $0x3fffffff00000000
DATA div30consts<>+16(SB)/8,  $0x3fffffff00000000
DATA div30consts<>+24(SB)/8,  $0x3fffffff00000000
DATA div30consts<>+32(SB)/8,  $0x000000003fffffff
DATA div30consts<>+40(SB)/8,  $0x000000003fffffff
DATA div30consts<>+48(SB)/8,  $0x000000003fffffff
DATA div30consts<>+56(SB)/8,  $0x000000003fffffff
DATA div30consts<>+64(SB)/8,  $0x0000000100000000
DATA div30consts<>+72(SB)/8,  $0x0000000100000000
DATA div30consts<>+80(SB)/8,  $0x0000000100000000
DATA div30consts<>+88(SB)/8,  $0x0000000100000000
DATA div30consts<>+96(SB)/8,  $0x0000000000000000
DATA div30consts<>+104(SB)/8, $0x0000000000000000
DATA div30consts<>+112(SB)/8, $0xffffffffffffffff
DATA div30consts<>+120(SB)/8, $0xffffffffffffffff
DATA div30consts<>+128(SB)/8, $0x0000000000000002
DATA div30consts<>+136(SB)/8, $0x0000000000000002
DATA div30consts<>+144(SB)/8, $0x0000000000000002
DATA div30consts<>+152(SB)/8, $0x0000000000000002
DATA div30consts<>+160(SB)/8, $0x0000002000000000
DATA div30consts<>+168(SB)/8, $0x0000002000000000
DATA div30consts<>+176(SB)/8, $0x0000002000000000
DATA div30consts<>+184(SB)/8, $0x0000002000000000
GLOBL div30consts<>(SB), RODATA|NOPTR, $192

#define LIMB30 \
	VMOVDQU  32(R8), Y0; \
	VPSHUFD  $0x4e, Y0, Y1; \
	VPMULDQ  Y2, Y0, Y0; \
	VPMULDQ  Y3, Y1, Y1; \
	VPADDQ   Y1, Y0, Y0; \
	VPMULUDQ 352(R8), Y4, Y1; \
	VPADDQ   div30consts<>+0(SB), Y1, Y1; \
	VPADDQ   Y1, Y0, Y0; \
	VPADDQ   Y0, Y5, Y5; \
	VPAND    div30consts<>+32(SB), Y5, Y0; \
	VPSRLQ   $0x1e, Y5, Y5; \
	VMOVDQU  Y0, (R8); \
	VPOR     Y0, Y6, Y6; \
	ADDQ     $0x20, R8

// MXCSR guard (Chapter 13): ensure all 6 exception flags are set so Intel vector
// integer multipliers exhibit data-independent timing.
#define SET_MXCSR_FLAGS(label) \
	MOVL    $0x00001fbf, (SP); \
	STMXCSR (SP); \
	MOVL    (SP), AX; \
	ORL     $0x3f, (SP); \
	CMPL    AX, (SP); \
	JEQ     label; \
	LDMXCSR (SP); \
	LFENCE; \
label:

// func update30(s *division30, least uint64)
TEXT ·update30(SB), NOSPLIT, $8-16
	SET_MXCSR_FLAGS(upd30_flagged)
	MOVQ    s+0(FP), R8
	VMOVDQU 672(R8), Y2
	VMOVDQU 704(R8), Y3

	// begin30
	VMOVDQU  32(R8), Y0
	VPSHUFD  $0x4e, Y0, Y1
	VPMULDQ  Y2, Y0, Y0
	VPMULDQ  Y3, Y1, Y1
	VPADDQ   Y1, Y0, Y0
	VPMULUDQ 736(R8), Y0, Y4
	VMOVDQU  div30consts<>+64(SB), Y5
	VPXOR    X6, X6, X6

	VPBROADCASTQ least+8(FP), Y7
	VPAND        div30consts<>+96(SB), Y7, Y7
	VPSUBQ       Y7, Y4, Y4
	VPAND        div30consts<>+32(SB), Y4, Y4
	VPADDQ       Y7, Y4, Y4

	MOVL $10, CX
upd30_loop:
	LIMB30
	DECL CX
	JNE  upd30_loop

	// end30
	VPSUBQ  div30consts<>+64(SB), Y5, Y5
	VMOVDQU Y5, (R8)
	VPOR    Y5, Y6, Y6
	SUBQ    $320, R8
	VZEROUPPER
	RET

// func divide30(s *division30, passes, public int)
TEXT ·divide30(SB), NOSPLIT, $16-24
	SET_MXCSR_FLAGS(div30_flagged)
	MOVQ    s+0(FP), R8
	VMOVDQU 672(R8), Y2
	VMOVDQU 704(R8), Y3

	MOVQ $0, 8(SP)          // waiting (counter overflow beyond byte)
	MOVQ passes+8(FP), R13
	MOVQ public+16(FP), CX
	LEAQ (CX)(R13*2), R13   // R13 = 2*passes + public

	// Initial wordF = f0 << 6, wordG = (g0 << 7) | (1 << 62)
	VMOVDQU 32(R8), X10
	VMOVQ   X10, SI
	VPEXTRQ $1, X10, DI
	SHLQ    $6, SI
	SHLQ    $7, DI
	ANDL    $0x3fffffff, SI
	ANDL    $0x7fffffff, DI
	BTSQ    $62, DI

	MOVL $128, AX           // counter byte = 128 - c (c = 0)
	MOVL $1, R9             // constant 1 for SARXQ
	MOVQ $-1, R10           // constant all-ones for ANDNQ

div30_pass:
	// begin30
	VMOVDQU  32(R8), Y0
	VPSHUFD  $0x4e, Y0, Y1
	VPMULDQ  Y2, Y0, Y0
	VPMULDQ  Y3, Y1, Y1
	VPADDQ   Y1, Y0, Y0
	VPMULUDQ 736(R8), Y0, Y4
	VMOVDQU  div30consts<>+64(SB), Y5
	VPXOR    X6, X6, X6
	VPAND    div30consts<>+32(SB), Y4, Y4

	// First 3 limbs: clear limb 0, extract bits 24..53 of new (f, g) into Y7 (window).
	LIMB30
	LIMB30
	VPSRLQ $24, Y0, Y7
	LIMB30
	VPSLLQ $6, Y0, Y10
	VPOR   Y10, Y7, Y7

	// 1/f0 mod 2^32 via Newton iteration in AVX2
	VMOVQ        SI, X10
	VPBROADCASTQ X10, Y10
	VPSRLQ       $6, Y10, Y10
	VPADDQ       Y10, Y10, Y9
	VPADDQ       Y10, Y9, Y9
	VMOVDQU      div30consts<>+128(SB), Y8
	VPXOR        Y8, Y9, Y9     // 3*f0 xor 2 (5 bits)

	VPMULUDQ Y10, Y9, Y11
	VPSUBQ   Y11, Y8, Y11
	VPMULUDQ Y11, Y9, Y9        // 10 bits

	VPMULUDQ Y10, Y9, Y11
	VPSUBQ   Y11, Y8, Y11
	VPMULUDQ Y11, Y9, Y9        // 20 bits

	VPMULUDQ Y10, Y9, Y11
	VPSUBQ   Y11, Y8, Y11
	VPMULUDQ Y11, Y9, Y9        // 32 bits

	// gamma = (gh - fh * g0 / f0) << 6 in R12
	VMOVQ        DI, X8
	VPBROADCASTQ X8, Y8
	VPSRLQ       $7, Y8, Y8
	VPMULUDQ     Y8, Y9, Y10
	VPMULUDQ     Y7, Y10, Y10
	VPSHUFD      $0x4e, Y7, Y11
	VPSUBQ       Y10, Y11, Y11
	VPSLLQ       $6, Y11, Y11
	VMOVQ        X11, R12

	// 7 turns of (3 period-three divsteps interleaved with 1 limb30) = 21 steps + 7 limbs
	MOVL $7, R11

div30_steps:
	// Step 0 (sign -1, inc 0)
	BZHIQ   DI, SI, BX
	SARXQ   R9, DI, DX
	ANDNQ   R10, AX, CX
	CMPB    DI, AL
	LEAQ    -1(AX), AX
	CMOVQCC DX, SI
	CMOVQCC CX, AX
	SUBQ    BX, DX

	// Step 1 (sign -1, inc 1)
	BZHIQ   DX, SI, BX
	SARXQ   R9, DX, DI
	CMPB    AL, DL
	LEAQ    -1(AX), AX
	CMOVQCS DI, SI
	CMOVQCS CX, AX
	SUBQ    BX, DI

	// Interleaved AVX2 limb update (hidden behind scalar step dependency chain)
	LIMB30

	// Step 2 (sign +1, inc 1)
	BZHIQ   DI, SI, BX
	SARXQ   R9, DI, DX
	ANDNQ   R10, AX, CX
	CMPB    AL, DI
	CMOVQCS DX, SI
	CMOVQCS CX, AX
	ADDQ    BX, DX

	MOVQ DX, DI
	DECL R11
	JNE  div30_steps

	// 8th group of 3 steps (completing 24 steps; all 10 limbs are already updated)
	BZHIQ   DI, SI, BX
	SARXQ   R9, DI, DX
	ANDNQ   R10, AX, CX
	CMPB    DI, AL
	LEAQ    -1(AX), AX
	CMOVQCC DX, SI
	CMOVQCC CX, AX
	SUBQ    BX, DX

	BZHIQ   DX, SI, BX
	SARXQ   R9, DX, DI
	CMPB    AL, DL
	LEAQ    -1(AX), AX
	CMOVQCS DI, SI
	CMOVQCS CX, AX
	SUBQ    BX, DI

	BZHIQ   DI, SI, BX
	SARXQ   R9, DI, DX
	ANDNQ   R10, AX, CX
	CMPB    AL, DI
	CMOVQCS DX, SI
	CMOVQCS CX, AX
	ADDQ    BX, DX
	MOVQ    DX, DI

	// end30: write sign limb x[9] and reset R8
	VPSUBQ  div30consts<>+64(SB), Y5, Y5
	VMOVDQU Y5, (R8)
	VPOR    Y5, Y6, Y6
	SUBQ    $320, R8

	// Hand-over: extract (v, r) and compute next (wordF, wordG)
	LEAQ        (SI)(SI*1), CX
	VMOVQ       CX, X10
	VPINSRQ     $1, DI, X10, X10
	VINSERTI128 $1, X10, Y10, Y10
	MOVQ        $0x0000001000000000, CX
	LEAQ        (SI)(CX*1), BX
	LEAQ        (DI)(CX*2), DX
	SARQ        $37, BX
	SARQ        $38, DX
	IMULL       R12, BX
	IMULL       R12, DX
	ADDL        BX, SI
	LEAL        (DI)(DX*2), DI
	ANDL        $0x3fffffff, SI
	ANDL        $0x7fffffff, DI
	BTSQ        $62, DI

	// Recover (u, q) = (2^24*(f', g') - (v, r)*g0) / f0 mod 2^32, scaled by 64.
	VPADDQ   div30consts<>+160(SB), Y10, Y11
	VPSRAD   $6, Y11, Y11
	VPSRLQ   $32, Y11, Y11
	VPSRLQ   $7, Y10, Y10
	VPSLLQ   $24, Y10, Y10
	VPMULUDQ Y11, Y8, Y8
	VPSUBQ   Y8, Y10, Y10
	VPMULUDQ Y9, Y10, Y10
	VPSLLD   $6, Y10, Y10
	VPSLLD   $6, Y11, Y11
	VPBLENDD $0xcc, Y11, Y10, Y2
	VPBLENDD $0xcc, Y10, Y11, Y3

	// Clamp byte counter into [64, 191], spilling excess into 8(SP).
	MOVBQSX AL, AX
	MOVQ    AX, CX
	SARQ    $63, CX
	XORQ    CX, AX
	ADDQ    8(SP), AX
	MOVQ    AX, BX
	MOVL    $64, DX
	CMPQ    AX, DX
	CMOVQLT DX, AX
	SUBQ    AX, BX
	MOVQ    BX, 8(SP)
	XORQ    CX, AX

	// Optional early exit for public inputs
	TESTL   $1, R13
	JEQ     div30_secret
	VPEXTRQ $1, X6, BX
	TESTQ   BX, BX
	JEQ     div30_done

div30_secret:
	SUBQ $2, R13
	CMPQ R13, $2
	JAE  div30_pass

div30_done:
	VMOVDQU Y2, 672(R8)
	VMOVDQU Y3, 704(R8)
	MOVQ    $0, 8(SP)
	VZEROUPPER
	RET

// Variable-time 62-bit Pornin binary GCD modular inversion modulo p = 2^255 - 19
// for PUBLIC inputs only (BMI1 TZCNTQ + BMI2 MULXQ/SHRXQ/SHLXQ/BZHIQ).
//
// Input:  canonical 0 < a < p in (a0, a1, a2, a3).
// Output: out4 = [4]uint64 v in [0, 2p) such that a^-1 == v * 2^(-64*k64) (mod p),
//         returning k64 = totalShifts >> 6.
//
// Stack layout (224 bytes):
//   0..24(SP):    a[0..3]
//   32..56(SP):   b[0..3]
//   64..88(SP):   u[0..3]
//   96..120(SP):  v[0..3]
//   128(SP):      f0
//   136(SP):      g0
//   144(SP):      f1
//   152(SP):      g1
//   160(SP):      kTotal
//   168(SP):      tCur
//   176(SP):      negA
//   184(SP):      negB
//   192..216(SP): tmp[0..3] (newA / newU)

// func feInvertPublicBGCD(out4 *[4]uint64, a0, a1, a2, a3 uint64) uint64
TEXT ·feInvertPublicBGCD(SB), NOSPLIT, $240-48

// Branchless signed linear combination: r = (f * a + g * b) >> t into dstOff(SP),
// negating r if negative and writing 1 (else 0) to negOff(SP).
#define AB_LINCOMB(fOff, gOff, dstOff, negOff) \
	/* 1. P = f * a (signed 5-limb in R8..R12, branchless sign handling) */ \
	MOVQ  fOff(SP), DX; \
	MOVQ  DX, R15; \
	SARQ  $63, R15; \
	XORQ  R15, DX; \
	SUBQ  R15, DX; \
	MULXQ 0(SP), R8, R9; \
	MULXQ 8(SP), AX, R10;  ADDQ AX, R9;  ADCQ $0, R10; \
	MULXQ 16(SP), AX, R11; ADDQ AX, R10; ADCQ $0, R11; \
	MULXQ 24(SP), AX, R12; ADDQ AX, R11; ADCQ $0, R12; \
	XORQ  R15, R8; XORQ R15, R9; XORQ R15, R10; XORQ R15, R11; XORQ R15, R12; \
	NEGQ  R15; \
	ADDQ  R15, R8; ADCQ $0, R9; ADCQ $0, R10; ADCQ $0, R11; ADCQ $0, R12; \
	/* 2. Q = g * b (signed 5-limb in SI, DI, BX, R13, R14, branchless) */ \
	MOVQ  gOff(SP), DX; \
	MOVQ  DX, R15; \
	SARQ  $63, R15; \
	XORQ  R15, DX; \
	SUBQ  R15, DX; \
	MULXQ 32(SP), SI, DI; \
	MULXQ 40(SP), AX, BX;  ADDQ AX, DI;  ADCQ $0, BX; \
	MULXQ 48(SP), AX, R13; ADDQ AX, BX;  ADCQ $0, R13; \
	MULXQ 56(SP), AX, R14; ADDQ AX, R13; ADCQ $0, R14; \
	XORQ  R15, SI; XORQ R15, DI; XORQ R15, BX; XORQ R15, R13; XORQ R15, R14; \
	NEGQ  R15; \
	ADDQ  R15, SI; ADCQ $0, DI; ADCQ $0, BX; ADCQ $0, R13; ADCQ $0, R14; \
	/* 3. P + Q, then arithmetic right shift by t = 168(SP) */ \
	ADDQ  SI, R8; ADCQ DI, R9; ADCQ BX, R10; ADCQ R13, R11; ADCQ R14, R12; \
	MOVQ  168(SP), CX; \
	SHRQ  CL, R9, R8; \
	SHRQ  CL, R10, R9; \
	SHRQ  CL, R11, R10; \
	SHRQ  CL, R12, R11; \
	/* 4. Branchless abs(R8..R11) and record negOff */ \
	MOVQ  R11, AX; \
	SARQ  $63, AX; \
	XORQ  AX, R8; XORQ AX, R9; XORQ AX, R10; XORQ AX, R11; \
	NEGQ  AX; \
	ADDQ  AX, R8; ADCQ $0, R9; ADCQ $0, R10; ADCQ $0, R11; \
	MOVQ  AX, negOff(SP); \
	MOVQ  R8, (dstOff+0)(SP); \
	MOVQ  R9, (dstOff+8)(SP); \
	MOVQ  R10, (dstOff+16)(SP); \
	MOVQ  R11, (dstOff+24)(SP)

// 3-limb branchless AB_LINCOMB (when a[3]==b[3]==0).
#define AB_LINCOMB3(fOff, gOff, dstOff, negOff) \
	MOVQ  fOff(SP), DX; \
	MOVQ  DX, R15; SARQ $63, R15; XORQ R15, DX; SUBQ R15, DX; \
	MULXQ 0(SP), R8, R9; \
	MULXQ 8(SP), AX, R10;  ADDQ AX, R9;  ADCQ $0, R10; \
	MULXQ 16(SP), AX, R11; ADDQ AX, R10; ADCQ $0, R11; \
	XORQ  R15, R8; XORQ R15, R9; XORQ R15, R10; XORQ R15, R11; \
	NEGQ  R15; \
	ADDQ  R15, R8; ADCQ $0, R9; ADCQ $0, R10; ADCQ $0, R11; \
	MOVQ  gOff(SP), DX; \
	MOVQ  DX, R15; SARQ $63, R15; XORQ R15, DX; SUBQ R15, DX; \
	MULXQ 32(SP), SI, DI; \
	MULXQ 40(SP), AX, BX;  ADDQ AX, DI;  ADCQ $0, BX; \
	MULXQ 48(SP), AX, R13; ADDQ AX, BX;  ADCQ $0, R13; \
	XORQ  R15, SI; XORQ R15, DI; XORQ R15, BX; XORQ R15, R13; \
	NEGQ  R15; \
	ADDQ  R15, SI; ADCQ $0, DI; ADCQ $0, BX; ADCQ $0, R13; \
	ADDQ  SI, R8; ADCQ DI, R9; ADCQ BX, R10; ADCQ R13, R11; \
	MOVQ  168(SP), CX; \
	SHRQ  CL, R9, R8; \
	SHRQ  CL, R10, R9; \
	SHRQ  CL, R11, R10; \
	MOVQ  R10, AX; SARQ $63, AX; \
	XORQ  AX, R8; XORQ AX, R9; XORQ AX, R10; \
	NEGQ  AX; \
	ADDQ  AX, R8; ADCQ $0, R9; ADCQ $0, R10; \
	MOVQ  AX, negOff(SP); \
	MOVQ  R8, (dstOff+0)(SP); \
	MOVQ  R9, (dstOff+8)(SP); \
	MOVQ  R10, (dstOff+16)(SP); \
	MOVQ  $0, (dstOff+24)(SP)

// 2-limb branchless AB_LINCOMB (when a[2..3]==b[2..3]==0).
#define AB_LINCOMB2(fOff, gOff, dstOff, negOff) \
	MOVQ  fOff(SP), DX; \
	MOVQ  DX, R15; SARQ $63, R15; XORQ R15, DX; SUBQ R15, DX; \
	MULXQ 0(SP), R8, R9; \
	MULXQ 8(SP), AX, R10; ADDQ AX, R9; ADCQ $0, R10; \
	XORQ  R15, R8; XORQ R15, R9; XORQ R15, R10; \
	NEGQ  R15; \
	ADDQ  R15, R8; ADCQ $0, R9; ADCQ $0, R10; \
	MOVQ  gOff(SP), DX; \
	MOVQ  DX, R15; SARQ $63, R15; XORQ R15, DX; SUBQ R15, DX; \
	MULXQ 32(SP), SI, DI; \
	MULXQ 40(SP), AX, BX; ADDQ AX, DI; ADCQ $0, BX; \
	XORQ  R15, SI; XORQ R15, DI; XORQ R15, BX; \
	NEGQ  R15; \
	ADDQ  R15, SI; ADCQ $0, DI; ADCQ $0, BX; \
	ADDQ  SI, R8; ADCQ DI, R9; ADCQ BX, R10; \
	MOVQ  168(SP), CX; \
	SHRQ  CL, R9, R8; \
	SHRQ  CL, R10, R9; \
	MOVQ  R9, AX; SARQ $63, AX; \
	XORQ  AX, R8; XORQ AX, R9; \
	NEGQ  AX; \
	ADDQ  AX, R8; ADCQ $0, R9; \
	MOVQ  AX, negOff(SP); \
	MOVQ  R8, (dstOff+0)(SP); \
	MOVQ  R9, (dstOff+8)(SP); \
	MOVQ  $0, (dstOff+16)(SP); \
	MOVQ  $0, (dstOff+24)(SP)

// Signed 2-limb UV_LINCOMB2: |u|,|v| <= 2^124 => |w| <= 2^186 < 2^191 (sign-extended to 4 limbs).
#define UV_LINCOMB2(fOff, gOff, negOff, dstOff) \
	MOVQ  negOff(SP), CX; NEGQ CX; \
	MOVQ  fOff(SP), DX;   XORQ CX, DX;  SUBQ CX, DX; \
	MOVQ  gOff(SP), R15;  XORQ CX, R15; SUBQ CX, R15; \
	/* P = f_eff * u (signed 2-limb u -> signed 3-limb P in R8..R10) */ \
	MOVQ  64(SP), SI; MOVQ 72(SP), DI; \
	MOVQ  DI, R14; SARQ $63, R14; \
	XORQ  R14, SI; XORQ R14, DI; MOVQ R14, AX; NEGQ AX; ADDQ AX, SI; ADCQ $0, DI; \
	MOVQ  DX, CX;  SARQ $63, CX; \
	XORQ  CX, DX;  SUBQ CX, DX; \
	XORQ  CX, R14; /* signP */ \
	MULXQ SI, R8, R9; \
	MULXQ DI, AX, R10; ADDQ AX, R9; ADCQ $0, R10; \
	XORQ  R14, R8; XORQ R14, R9; XORQ R14, R10; \
	NEGQ  R14; ADDQ R14, R8; ADCQ $0, R9; ADCQ $0, R10; \
	/* Q = g_eff * v (signed 2-limb v -> signed 3-limb Q in R11..R13) */ \
	MOVQ  96(SP), SI; MOVQ 104(SP), DI; \
	MOVQ  DI, R14; SARQ $63, R14; \
	XORQ  R14, SI; XORQ R14, DI; MOVQ R14, AX; NEGQ AX; ADDQ AX, SI; ADCQ $0, DI; \
	MOVQ  R15, DX; MOVQ R15, CX; SARQ $63, CX; \
	XORQ  CX, DX;  SUBQ CX, DX; \
	XORQ  CX, R14; /* signQ */ \
	MULXQ SI, R11, R12; \
	MULXQ DI, AX, R13; ADDQ AX, R12; ADCQ $0, R13; \
	XORQ  R14, R11; XORQ R14, R12; XORQ R14, R13; \
	NEGQ  R14; ADDQ R14, R11; ADCQ $0, R12; ADCQ $0, R13; \
	ADDQ  R11, R8; ADCQ R12, R9; ADCQ R13, R10; \
	MOVQ  R10, R11; SARQ $63, R11; \
	MOVQ  R8, (dstOff+0)(SP); MOVQ R9, (dstOff+8)(SP); \
	MOVQ  R10, (dstOff+16)(SP); MOVQ R11, (dstOff+24)(SP)

// Signed 3-limb UV_LINCOMB3: |u|,|v| <= 2^186 => |w| <= 2^248 < p, wrapped to [0, 2p).
#define UV_LINCOMB3(fOff, gOff, negOff, dstOff) \
	MOVQ  negOff(SP), CX; NEGQ CX; \
	MOVQ  fOff(SP), DX;   XORQ CX, DX;  SUBQ CX, DX; \
	MOVQ  gOff(SP), R15;  XORQ CX, R15; SUBQ CX, R15; \
	/* P = f_eff * u (signed 3-limb u -> signed 4-limb P in R8..R11) */ \
	MOVQ  64(SP), SI; MOVQ 72(SP), DI; MOVQ 80(SP), BX; \
	MOVQ  BX, R14; SARQ $63, R14; \
	XORQ  R14, SI; XORQ R14, DI; XORQ R14, BX; \
	MOVQ  R14, AX; NEGQ AX; ADDQ AX, SI; ADCQ $0, DI; ADCQ $0, BX; \
	MOVQ  DX, CX;  SARQ $63, CX; \
	XORQ  CX, DX;  SUBQ CX, DX; \
	XORQ  CX, R14; /* signP */ \
	MULXQ SI, R8, R9; \
	MULXQ DI, AX, R10; ADDQ AX, R9;  ADCQ $0, R10; \
	MULXQ BX, AX, R11; ADDQ AX, R10; ADCQ $0, R11; \
	XORQ  R14, R8; XORQ R14, R9; XORQ R14, R10; XORQ R14, R11; \
	NEGQ  R14; ADDQ R14, R8; ADCQ $0, R9; ADCQ $0, R10; ADCQ $0, R11; \
	/* Q = g_eff * v (signed 3-limb v -> signed 4-limb Q in R12, R13, BX, SI) */ \
	MOVQ  96(SP), SI; MOVQ 104(SP), DI; MOVQ 112(SP), BX; \
	MOVQ  BX, R14; SARQ $63, R14; \
	XORQ  R14, SI; XORQ R14, DI; XORQ R14, BX; \
	MOVQ  R14, AX; NEGQ AX; ADDQ AX, SI; ADCQ $0, DI; ADCQ $0, BX; \
	MOVQ  R15, DX; MOVQ R15, CX; SARQ $63, CX; \
	XORQ  CX, DX;  SUBQ CX, DX; \
	XORQ  CX, R14; /* signQ */ \
	MULXQ SI, R12, R13; \
	MULXQ DI, AX, CX;  ADDQ AX, R13; ADCQ $0, CX; \
	MULXQ BX, AX, SI;  ADDQ AX, CX;  ADCQ $0, SI; \
	XORQ  R14, R12; XORQ R14, R13; XORQ R14, CX; XORQ R14, SI; \
	NEGQ  R14; ADDQ R14, R12; ADCQ $0, R13; ADCQ $0, CX; ADCQ $0, SI; \
	ADDQ  R12, R8; ADCQ R13, R9; ADCQ CX, R10; ADCQ SI, R11; \
	/* Convert signed |w| < p into [0, 2p) by adding 2p if negative */ \
	MOVQ  R11, DX; SARQ $63, DX; \
	MOVQ  $-38, AX; ANDQ DX, AX; \
	ADDQ  AX, R8; ADCQ DX, R9; ADCQ DX, R10; ADCQ DX, R11; \
	MOVQ  R8, (dstOff+0)(SP); MOVQ R9, (dstOff+8)(SP); \
	MOVQ  R10, (dstOff+16)(SP); MOVQ R11, (dstOff+24)(SP)

// Branchless modular linear combination: w = (f_eff * u + g_eff * v) mod p in [0, 2p),
// where (f_eff, g_eff) = -(f, g) if negOff(SP) != 0.
#define UV_LINCOMB(fOff, gOff, negOff, dstOff) \
	MOVQ  negOff(SP), CX; \
	NEGQ  CX;                     /* 0 or -1 */ \
	MOVQ  fOff(SP), DX; \
	XORQ  CX, DX; SUBQ CX, DX;   /* f_eff */ \
	MOVQ  gOff(SP), R15; \
	XORQ  CX, R15; SUBQ CX, R15; /* g_eff */ \
	/* Branchless u_eff = (f_eff < 0) ? (2p - u) : u */ \
	MOVQ  64(SP), SI; \
	MOVQ  72(SP), DI; \
	MOVQ  80(SP), BX; \
	MOVQ  88(SP), R13; \
	MOVQ  $-38, R8;  SUBQ SI, R8; \
	MOVQ  $-1,  R9;  SBBQ DI, R9; \
	MOVQ  $-1,  R10; SBBQ BX, R10; \
	MOVQ  $-1,  R11; SBBQ R13, R11; \
	MOVQ  DX, R14; \
	SARQ  $63, R14; \
	XORQ  R14, DX; SUBQ R14, DX; /* |f_eff| */ \
	TESTQ R14, R14; \
	CMOVQNE R8, SI; \
	CMOVQNE R9, DI; \
	CMOVQNE R10, BX; \
	CMOVQNE R11, R13; \
	MULXQ SI, R8, R9; \
	MULXQ DI, AX, R10;  ADDQ AX, R9;  ADCQ $0, R10; \
	MULXQ BX, AX, R11;  ADDQ AX, R10; ADCQ $0, R11; \
	MULXQ R13, AX, R12; ADDQ AX, R11; ADCQ $0, R12; \
	/* Branchless v_eff = (g_eff < 0) ? (2p - v) : v */ \
	MOVQ  96(SP), SI; \
	MOVQ  104(SP), DI; \
	MOVQ  112(SP), BX; \
	MOVQ  120(SP), R13; \
	MOVQ  $-38, AX; SUBQ SI, AX; \
	MOVQ  $-1,  CX; SBBQ DI, CX; \
	MOVQ  $-1,  DX; SBBQ BX, DX; \
	MOVQ  $-1,  R14; SBBQ R13, R14; \
	TESTQ R15, R15; \
	CMOVQMI AX, SI; \
	CMOVQMI CX, DI; \
	CMOVQMI DX, BX; \
	CMOVQMI R14, R13; \
	MOVQ  R15, DX; \
	SARQ  $63, R15; \
	XORQ  R15, DX; SUBQ R15, DX; /* |g_eff| */ \
	MULXQ SI, R14, R15; \
	MULXQ DI, AX, CX;  ADDQ AX, R15; ADCQ $0, CX; \
	MULXQ BX, AX, DI;  ADDQ AX, CX;  ADCQ $0, DI; \
	MULXQ R13, AX, BX; ADDQ AX, DI;  ADCQ $0, BX; \
	ADDQ  R14, R8; \
	ADCQ  R15, R9; \
	ADCQ  CX, R10; \
	ADCQ  DI, R11; \
	ADCQ  BX, R12; \
	SHLQ  $1, R11, R12; \
	BTRQ  $63, R11; \
	MOVQ  $19, DX; \
	MULXQ R12, AX, CX; \
	ADDQ  AX, R8; \
	ADCQ  CX, R9; \
	ADCQ  $0, R10; \
	ADCQ  $0, R11; \
	MOVQ  R8, (dstOff+0)(SP); \
	MOVQ  R9, (dstOff+8)(SP); \
	MOVQ  R10, (dstOff+16)(SP); \
	MOVQ  R11, (dstOff+24)(SP)

	// a = (a0, a1, a2, a3)
	MOVQ a0+8(FP), AX;  MOVQ AX, 0(SP)
	MOVQ a1+16(FP), AX; MOVQ AX, 8(SP)
	MOVQ a2+24(FP), AX; MOVQ AX, 16(SP)
	MOVQ a3+32(FP), AX; MOVQ AX, 24(SP)

	// b = p = 2^255 - 19
	MOVQ $-19, AX;                MOVQ AX, 32(SP)
	MOVQ $-1, AX;                 MOVQ AX, 40(SP)
	MOVQ AX, 48(SP)
	MOVQ $0x7fffffffffffffff, AX; MOVQ AX, 56(SP)

	// u = 1, v = 0, kTotal = 0, iterCount = 0
	MOVQ $1, 64(SP)
	MOVQ $0, 72(SP)
	MOVQ $0, 80(SP)
	MOVQ $0, 88(SP)
	MOVQ $0, 96(SP)
	MOVQ $0, 104(SP)
	MOVQ $0, 112(SP)
	MOVQ $0, 120(SP)
	MOVQ $0, 160(SP)
	MOVQ $0, 224(SP)

bgcd_outer:
	// Check if a == 0 (if so, b == 1 and we are done)
	MOVQ 0(SP), AX
	MOVQ 8(SP), CX
	ORQ  AX, CX
	ORQ  16(SP), CX
	ORQ  24(SP), CX
	JZ   bgcd_done

	MOVQ 32(SP), BX

	// Determine highest non-zero limb of (a | b) and extract top 64 bits (SI=a_hi, DI=b_hi)
	MOVQ 24(SP), DX
	ORQ  56(SP), DX
	JNZ  bgcd_top3

	MOVQ 16(SP), DX
	ORQ  48(SP), DX
	JNZ  bgcd_top2

	MOVQ 8(SP), DX
	ORQ  40(SP), DX
	JNZ  bgcd_top1

	// --- Final 64-bit exact fast path: a = AX, b = BX ---
	MOVQ $1, R8
	XORQ R9, R9
	XORQ R10, R10
	MOVQ $1, R11
	MOVQ $62, R12

	// Initial trailing-zero shift of AX
	TZCNTQ  AX, CX
	SUBQ    CX, R12
	JLE     bgcd_fin64_clamp
	SHRXQ   CX, AX, AX
	SHLXQ   CX, R10, R10
	SHLXQ   CX, R11, R11

bgcd_fin64_loop:
	MOVQ    BX, R13; SUBQ AX, R13
	MOVQ    AX, R15; SUBQ BX, R15   // R15 = AX - BX (same tzcnt as R13; untouched by CMOV!)
	JZ      bgcd_fin64_eq           // AX == BX => a becomes 0, DONE!
	CMOVQCS AX, BX
	MOVQ    R15, AX
	CMOVQCS R13, AX

	MOVQ    R8, DX;  CMOVQCS R10, R8;  CMOVQCS DX, R10
	MOVQ    R9, R13; CMOVQCS R11, R9;  CMOVQCS R13, R11
	SUBQ    R10, R8
	SUBQ    R11, R9

	// TZCNTQ writes CX (never touched by R8/R9 swap, avoiding false dep on CX!)
	TZCNTQ  R15, CX
	SUBQ    CX, R12
	JLE     bgcd_fin64_clamp
	SHRXQ   CX, AX, AX
	SHLXQ   CX, R10, R10
	SHLXQ   CX, R11, R11
	JMP     bgcd_fin64_loop

bgcd_fin64_eq:
	XORQ    AX, AX
	SUBQ    R10, R8
	SUBQ    R11, R9
	JMP     bgcd_fin64_done

bgcd_fin64_clamp:
	ADDQ    R12, CX
	SHRXQ   CX, AX, AX
	SHLXQ   CX, R10, R10
	SHLXQ   CX, R11, R11
	XORQ    R12, R12

bgcd_fin64_done:
	MOVQ    AX, 0(SP)
	MOVQ    BX, 32(SP)
	MOVQ    R8, 128(SP)
	MOVQ    R9, 136(SP)
	MOVQ    R10, 144(SP)
	MOVQ    R11, 152(SP)
	MOVQ    $62, CX
	SUBQ    R12, CX
	ADDQ    CX, 160(SP)
	MOVQ    $0, 176(SP)
	MOVQ    $0, 184(SP)

	// If iterCount < 4 (small input), convert signed (u, v) to [0, 2p) before UV_LINCOMB.
	CMPQ    224(SP), $4
	JGE     bgcd_fin64_uv_ready
	MOVQ    88(SP), DX; SARQ $63, DX; MOVQ $-38, R8; ANDQ DX, R8
	ADDQ    R8, 64(SP); ADCQ DX, 72(SP); ADCQ DX, 80(SP); ADCQ DX, 88(SP)
	MOVQ    120(SP), DX; SARQ $63, DX; MOVQ $-38, R8; ANDQ DX, R8
	ADDQ    R8, 96(SP); ADCQ DX, 104(SP); ADCQ DX, 112(SP); ADCQ DX, 120(SP)
	MOVQ    $4, 224(SP)

bgcd_fin64_uv_ready:
	TESTQ   AX, AX
	JZ      bgcd_fin64_only_v

	UV_LINCOMB(128, 136, 176, 192)
	UV_LINCOMB(144, 152, 184, 96)
	MOVQ 192(SP), AX; MOVQ AX, 64(SP)
	MOVQ 200(SP), AX; MOVQ AX, 72(SP)
	MOVQ 208(SP), AX; MOVQ AX, 80(SP)
	MOVQ 216(SP), AX; MOVQ AX, 88(SP)
	JMP  bgcd_outer

bgcd_fin64_only_v:
	UV_LINCOMB(144, 152, 184, 96)
	JMP  bgcd_done

bgcd_top3:
	BSRQ DX, CX
	XORQ $63, CX
	MOVQ 24(SP), SI; MOVQ 16(SP), R13; SHLQ CL, R13, SI
	MOVQ 56(SP), DI; MOVQ 48(SP), R14; SHLQ CL, R14, DI
	MOVQ $3, 184(SP)              // save limb mode (3 = 4-limb)
	JMP  bgcd_inner_start

bgcd_top2:
	BSRQ DX, CX
	XORQ $63, CX
	MOVQ 16(SP), SI; MOVQ 8(SP), R13;  SHLQ CL, R13, SI
	MOVQ 48(SP), DI; MOVQ 40(SP), R14; SHLQ CL, R14, DI
	MOVQ $2, 184(SP)              // save limb mode (2 = 3-limb)
	JMP  bgcd_inner_start

bgcd_top1:
	BSRQ DX, CX
	XORQ $63, CX
	MOVQ 8(SP), SI;  MOVQ 0(SP), R13;  SHLQ CL, R13, SI
	MOVQ 40(SP), DI; MOVQ 32(SP), R14; SHLQ CL, R14, DI
	MOVQ $1, 184(SP)              // save limb mode (1 = 2-limb)

bgcd_inner_start:
	MOVQ $1, R8
	XORQ R9, R9
	XORQ R10, R10
	MOVQ $1, R11
	MOVQ $62, R12

	// Initial trailing-zero shift of AX
	TZCNTQ  AX, CX
	SUBQ    CX, R12
	JLE     bgcd_inner_clamp
	SHRXQ   CX, AX, AX
	SHRXQ   CX, SI, SI
	SHLXQ   CX, R10, R10
	SHLXQ   CX, R11, R11

bgcd_inner_loop:
	MOVQ    AX, R15; SUBQ BX, R15   // R15 = a_lo - b_lo (exact same tzcnt as R14; untouched by CMOV!)
	MOVQ    BX, R14; SUBQ AX, R14   // R14 = b_lo - a_lo
	MOVQ    DI, R13; SUBQ SI, R13   // R13 = b_hi - a_hi
	MOVQ    SI, DX;  SUBQ DI, DX    // DX  = a_hi - b_hi, CF = (a_hi < b_hi)

	CMOVQCS SI, DI
	CMOVQCS R13, DX
	MOVQ    DX, SI
	CMOVQCS AX, BX
	MOVQ    R15, AX
	CMOVQCS R14, AX

	MOVQ    R8, R13; CMOVQCS R10, R8;  CMOVQCS R13, R10
	MOVQ    R9, R14; CMOVQCS R11, R9;  CMOVQCS R14, R11
	SUBQ    R10, R8
	SUBQ    R11, R9

	// TZCNTQ writes CX (never touched by R8/R9 swap, avoiding false dep on CX!)
	TZCNTQ  R15, CX
	SUBQ    CX, R12
	JLE     bgcd_inner_clamp
	SHRXQ   CX, AX, AX
	SHRXQ   CX, SI, SI
	SHLXQ   CX, R10, R10
	SHLXQ   CX, R11, R11
	JMP     bgcd_inner_loop

bgcd_inner_clamp:
	ADDQ    R12, CX
	SHLXQ   CX, R10, R10
	SHLXQ   CX, R11, R11
	XORQ    R12, R12

bgcd_inner_done:
	MOVQ R8, 128(SP)
	MOVQ R9, 136(SP)
	MOVQ R10, 144(SP)
	MOVQ R11, 152(SP)
	MOVQ $62, CX
	SUBQ R12, CX
	MOVQ CX, 168(SP)

	// Dispatch limb-specialized AB_LINCOMB (4, 3, or 2 limbs)
	MOVQ 184(SP), AX
	CMPQ AX, $2
	JEQ  bgcd_ab3
	JL   bgcd_ab2

	AB_LINCOMB(128, 136, 192, 176)
	AB_LINCOMB(144, 152, 32,  184)
	JMP  bgcd_ab_copy

bgcd_ab3:
	AB_LINCOMB3(128, 136, 192, 176)
	AB_LINCOMB3(144, 152, 32,  184)
	JMP  bgcd_ab_copy

bgcd_ab2:
	AB_LINCOMB2(128, 136, 192, 176)
	AB_LINCOMB2(144, 152, 32,  184)

bgcd_ab_copy:
	MOVQ 192(SP), AX; MOVQ AX, 0(SP)
	MOVQ 200(SP), AX; MOVQ AX, 8(SP)
	MOVQ 208(SP), AX; MOVQ AX, 16(SP)
	MOVQ 216(SP), AX; MOVQ AX, 24(SP)

	// Update kTotal and dispatch fast signed UV updates for iterations 1..4
	MOVQ 168(SP), CX
	ADDQ CX, 160(SP)
	MOVQ 224(SP), AX
	CMPQ AX, $4
	JGE  bgcd_uv_full
	CMPQ AX, $2
	JEQ  bgcd_uv_iter3
	JG   bgcd_uv_iter4
	TESTQ AX, AX
	JNZ  bgcd_uv_iter2

	// Iter 1 (u=1, v=0): signed 1-limb u' = f0_eff, v' = f1_eff (ZERO multiplications!)
	MOVQ 176(SP), CX; NEGQ CX
	MOVQ 128(SP), AX; XORQ CX, AX; SUBQ CX, AX
	MOVQ AX, DX; SARQ $63, DX
	MOVQ AX, 64(SP); MOVQ DX, 72(SP); MOVQ DX, 80(SP); MOVQ DX, 88(SP)
	MOVQ 184(SP), CX; NEGQ CX
	MOVQ 144(SP), AX; XORQ CX, AX; SUBQ CX, AX
	MOVQ AX, DX; SARQ $63, DX
	MOVQ AX, 96(SP); MOVQ DX, 104(SP); MOVQ DX, 112(SP); MOVQ DX, 120(SP)
	MOVQ $1, 224(SP)
	JMP  bgcd_outer

bgcd_uv_iter2:
	// Iter 2 (|u|,|v| <= 2^62): 4 signed IMULQs -> signed 2-limb |u'|,|v'| <= 2^124!
	MOVQ 64(SP), SI
	MOVQ 96(SP), DI
	// u' = f0_eff * u + g0_eff * v
	MOVQ 176(SP), CX; NEGQ CX
	MOVQ 128(SP), AX; XORQ CX, AX; SUBQ CX, AX
	IMULQ SI                     // (DX:AX) = f0_eff * u
	MOVQ AX, R8; MOVQ DX, R9
	MOVQ 136(SP), AX; XORQ CX, AX; SUBQ CX, AX
	IMULQ DI                     // (DX:AX) = g0_eff * v
	ADDQ AX, R8; ADCQ DX, R9
	MOVQ R9, R10; SARQ $63, R10
	// v' = f1_eff * u + g1_eff * v
	MOVQ 184(SP), CX; NEGQ CX
	MOVQ 144(SP), AX; XORQ CX, AX; SUBQ CX, AX
	IMULQ SI
	MOVQ AX, R11; MOVQ DX, R12
	MOVQ 152(SP), AX; XORQ CX, AX; SUBQ CX, AX
	IMULQ DI
	ADDQ AX, R11; ADCQ DX, R12
	MOVQ R12, R13; SARQ $63, R13
	MOVQ R8, 64(SP);  MOVQ R9, 72(SP);   MOVQ R10, 80(SP); MOVQ R10, 88(SP)
	MOVQ R11, 96(SP); MOVQ R12, 104(SP); MOVQ R13, 112(SP); MOVQ R13, 120(SP)
	MOVQ $2, 224(SP)
	JMP  bgcd_outer

bgcd_uv_iter3:
	// Iter 3 (|u|,|v| <= 2^124): 8 MULXQs -> signed 3-limb |u'|,|v'| <= 2^186!
	UV_LINCOMB2(128, 136, 176, 192)
	UV_LINCOMB2(144, 152, 184, 96)
	MOVQ 192(SP), AX; MOVQ AX, 64(SP)
	MOVQ 200(SP), AX; MOVQ AX, 72(SP)
	MOVQ 208(SP), AX; MOVQ AX, 80(SP)
	MOVQ 216(SP), AX; MOVQ AX, 88(SP)
	MOVQ $3, 224(SP)
	JMP  bgcd_outer

bgcd_uv_iter4:
	// Iter 4 (|u|,|v| <= 2^186): 12 MULXQs -> |u'|,|v'| <= 2^248 < p, wrapped to [0, 2p)!
	UV_LINCOMB3(128, 136, 176, 192)
	UV_LINCOMB3(144, 152, 184, 96)
	MOVQ 192(SP), AX; MOVQ AX, 64(SP)
	MOVQ 200(SP), AX; MOVQ AX, 72(SP)
	MOVQ 208(SP), AX; MOVQ AX, 80(SP)
	MOVQ 216(SP), AX; MOVQ AX, 88(SP)
	MOVQ $4, 224(SP)
	JMP  bgcd_outer

bgcd_uv_full:
	// Iter 5+: full modular 4-limb UV_LINCOMB in [0, 2p)
	UV_LINCOMB(128, 136, 176, 192)
	UV_LINCOMB(144, 152, 184, 96)
	MOVQ 192(SP), AX; MOVQ AX, 64(SP)
	MOVQ 200(SP), AX; MOVQ AX, 72(SP)
	MOVQ 208(SP), AX; MOVQ AX, 80(SP)
	MOVQ 216(SP), AX; MOVQ AX, 88(SP)
	JMP  bgcd_outer

bgcd_done:
	// Final shift by s = kTotal & 63: v = (v + m*p) >> s where m = (v0 * pInv64) mod 2^s
	MOVQ 96(SP), R8
	MOVQ 104(SP), R9
	MOVQ 112(SP), R10
	MOVQ 120(SP), R11
	CMPQ 224(SP), $4
	JGE  bgcd_v_ready
	MOVQ R11, DX; SARQ $63, DX; MOVQ $-38, AX; ANDQ DX, AX
	ADDQ AX, R8; ADCQ DX, R9; ADCQ DX, R10; ADCQ DX, R11
bgcd_v_ready:
	MOVQ 160(SP), R13
	MOVQ R13, CX
	ANDQ $63, CX
	JZ   bgcd_store

	MOVQ  $0x86bca1af286bca1b, AX
	IMULQ R8, AX
	BZHIQ CX, AX, AX          // m = (v0 * pInv64) mod 2^s
	MOVQ  AX, R12
	SHRQ  $1, R12             // m >> 1
	MOVQ  AX, DX
	SHLQ  $63, DX             // m << 63
	ADDQ  DX, R11
	ADCQ  $0, R12
	MOVQ  $19, DX
	MULXQ AX, SI, DI          // (DI:SI) = 19 * m
	SUBQ  SI, R8
	SBBQ  DI, R9
	SBBQ  $0, R10
	SBBQ  $0, R11
	SBBQ  $0, R12
	SHRQ  CL, R9, R8
	SHRQ  CL, R10, R9
	SHRQ  CL, R11, R10
	SHRQ  CL, R12, R11

bgcd_store:
	MOVQ out4+0(FP), DI
	MOVQ R8, 0(DI)
	MOVQ R9, 8(DI)
	MOVQ R10, 16(DI)
	MOVQ R11, 24(DI)
	SHRQ $6, R13
	MOVQ R13, ret+40(FP)
	RET
