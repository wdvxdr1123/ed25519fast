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
