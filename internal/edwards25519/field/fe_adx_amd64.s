// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build amd64 && !purego

#include "textflag.h"

// feSquareBMI2 computes out = a^2 mod (2^255 - 19) on 5x51-bit Elements using
// 15 BMI2 MULXQ instructions.
//
// func feSquareBMI2(out *Element, a *Element)
TEXT ·feSquareBMI2(SB), NOSPLIT, $0-16
	MOVQ a+8(FP), CX

	// r0 = l0*l0 + 38*l1*l4 + 38*l2*l3
	// r1 = 2*l0*l1 + 38*l2*l4 + 19*l3*l3
	// r2 = 2*l0*l2 + l1*l1 + 38*l3*l4
	// r3 = 2*l0*l3 + 2*l1*l2 + 19*l4*l4
	// r4 = 2*l0*l4 + 2*l1*l3 + l2*l2

	// DX = l0: r0 = l0*l0
	MOVQ (CX), DX
	MULXQ DX, DI, SI

	// DX = 2*l0: initialize r1..r4
	ADDQ DX, DX
	MULXQ 8(CX), R9, R8      // r1 = 2*l0*l1
	MULXQ 16(CX), R11, R10   // r2 = 2*l0*l2
	MULXQ 24(CX), R13, R12   // r3 = 2*l0*l3
	MULXQ 32(CX), R15, R14   // r4 = 2*l0*l4

	// DX = l1: r2 += l1*l1
	MOVQ 8(CX), DX
	MULXQ DX, AX, BX
	ADDQ AX, R11
	ADCQ BX, R10

	// DX = 2*l1: r3 += 2*l1*l2, r4 += 2*l1*l3
	ADDQ DX, DX
	MULXQ 16(CX), AX, BX
	ADDQ AX, R13
	ADCQ BX, R12
	MULXQ 24(CX), AX, BX
	ADDQ AX, R15
	ADCQ BX, R14

	// DX = l2: r4 += l2*l2
	MOVQ 16(CX), DX
	MULXQ DX, AX, BX
	ADDQ AX, R15
	ADCQ BX, R14

	// DX = 19*l3: r1 += 19*l3*l3
	MOVQ 24(CX), AX
	IMUL3Q $19, AX, DX
	MULXQ 24(CX), AX, BX
	ADDQ AX, R9
	ADCQ BX, R8

	// DX = 38*l3: r0 += 38*l2*l3
	ADDQ DX, DX
	MULXQ 16(CX), AX, BX
	ADDQ AX, DI
	ADCQ BX, SI

	// DX = 19*l4: r3 += 19*l4*l4
	MOVQ 32(CX), AX
	IMUL3Q $19, AX, DX
	MULXQ 32(CX), AX, BX
	ADDQ AX, R13
	ADCQ BX, R12

	// DX = 38*l4: r0 += 38*l1*l4, r1 += 38*l2*l4, r2 += 38*l3*l4
	ADDQ DX, DX
	MULXQ 8(CX), AX, BX
	ADDQ AX, DI
	ADCQ BX, SI
	MULXQ 16(CX), AX, BX
	ADDQ AX, R9
	ADCQ BX, R8
	MULXQ 24(CX), AX, BX
	ADDQ AX, R11
	ADCQ BX, R10

	// First reduction chain
	MOVQ   $0x0007ffffffffffff, AX
	SHLQ   $0x0d, DI, SI
	SHLQ   $0x0d, R9, R8
	SHLQ   $0x0d, R11, R10
	SHLQ   $0x0d, R13, R12
	SHLQ   $0x0d, R15, R14
	ANDQ   AX, DI
	IMUL3Q $19, R14, R14
	ADDQ   R14, DI
	ANDQ   AX, R9
	ADDQ   SI, R9
	ANDQ   AX, R11
	ADDQ   R8, R11
	ANDQ   AX, R13
	ADDQ   R10, R13
	ANDQ   AX, R15
	ADDQ   R12, R15

	// Second reduction chain (carryPropagate)
	MOVQ   DI, SI
	SHRQ   $0x33, SI
	MOVQ   R9, R8
	SHRQ   $0x33, R8
	MOVQ   R11, R10
	SHRQ   $0x33, R10
	MOVQ   R13, R12
	SHRQ   $0x33, R12
	MOVQ   R15, R14
	SHRQ   $0x33, R14
	ANDQ   AX, DI
	IMUL3Q $19, R14, R14
	ADDQ   R14, DI
	ANDQ   AX, R9
	ADDQ   SI, R9
	ANDQ   AX, R11
	ADDQ   R8, R11
	ANDQ   AX, R13
	ADDQ   R10, R13
	ANDQ   AX, R15
	ADDQ   R12, R15

	// Store output
	MOVQ out+0(FP), AX
	MOVQ DI, (AX)
	MOVQ R9, 8(AX)
	MOVQ R11, 16(AX)
	MOVQ R13, 24(AX)
	MOVQ R15, 32(AX)
	RET

// feSquareNBMI2 computes out = a^(2^n) mod (2^255 - 19) on 5x51-bit Elements
// using 15 BMI2 MULXQ instructions per squaring with full 5-column ILP.
//
// func feSquareNBMI2(out *Element, a *Element, n int)
TEXT ·feSquareNBMI2(SB), NOSPLIT, $48-24
	MOVQ a+8(FP), CX
	MOVQ 0(CX), DI
	MOVQ 8(CX), R9
	MOVQ 16(CX), R11
	MOVQ 24(CX), R13
	MOVQ 32(CX), R15

	MOVQ n+16(FP), AX
	CMPQ AX, $0
	JLE  feSquareNBMI2_done
	MOVQ AX, 40(SP)

feSquareNBMI2_loop:
	MOVQ DI, 0(SP)
	MOVQ R9, 8(SP)
	MOVQ R11, 16(SP)
	MOVQ R13, 24(SP)
	MOVQ R15, 32(SP)

	// DX = l0: r0 = l0*l0
	MOVQ DI, DX
	MULXQ DX, DI, SI

	// DX = 2*l0: r1..r4
	ADDQ DX, DX
	MULXQ 8(SP), R9, R8
	MULXQ 16(SP), R11, R10
	MULXQ 24(SP), R13, R12
	MULXQ 32(SP), R15, R14

	// DX = l1: r2 += l1*l1
	MOVQ 8(SP), DX
	MULXQ DX, AX, BX
	ADDQ AX, R11
	ADCQ BX, R10

	// DX = 2*l1: r3 += 2*l1*l2, r4 += 2*l1*l3
	ADDQ DX, DX
	MULXQ 16(SP), AX, BX
	ADDQ AX, R13
	ADCQ BX, R12
	MULXQ 24(SP), AX, BX
	ADDQ AX, R15
	ADCQ BX, R14

	// DX = l2: r4 += l2*l2
	MOVQ 16(SP), DX
	MULXQ DX, AX, BX
	ADDQ AX, R15
	ADCQ BX, R14

	// DX = 19*l3: r1 += 19*l3*l3
	MOVQ 24(SP), AX
	IMUL3Q $19, AX, DX
	MULXQ 24(SP), AX, BX
	ADDQ AX, R9
	ADCQ BX, R8

	// DX = 38*l3: r0 += 38*l2*l3
	ADDQ DX, DX
	MULXQ 16(SP), AX, BX
	ADDQ AX, DI
	ADCQ BX, SI

	// DX = 19*l4: r3 += 19*l4*l4
	MOVQ 32(SP), AX
	IMUL3Q $19, AX, DX
	MULXQ 32(SP), AX, BX
	ADDQ AX, R13
	ADCQ BX, R12

	// DX = 38*l4: r0 += 38*l1*l4, r1 += 38*l2*l4, r2 += 38*l3*l4
	ADDQ DX, DX
	MULXQ 8(SP), AX, BX
	ADDQ AX, DI
	ADCQ BX, SI
	MULXQ 16(SP), AX, BX
	ADDQ AX, R9
	ADCQ BX, R8
	MULXQ 24(SP), AX, BX
	ADDQ AX, R11
	ADCQ BX, R10

	// First reduction chain
	MOVQ   $0x0007ffffffffffff, AX
	SHLQ   $0x0d, DI, SI
	SHLQ   $0x0d, R9, R8
	SHLQ   $0x0d, R11, R10
	SHLQ   $0x0d, R13, R12
	SHLQ   $0x0d, R15, R14
	ANDQ   AX, DI
	IMUL3Q $19, R14, R14
	ADDQ   R14, DI
	ANDQ   AX, R9
	ADDQ   SI, R9
	ANDQ   AX, R11
	ADDQ   R8, R11
	ANDQ   AX, R13
	ADDQ   R10, R13
	ANDQ   AX, R15
	ADDQ   R12, R15

	// Second reduction chain (carryPropagate)
	MOVQ   DI, SI
	SHRQ   $0x33, SI
	MOVQ   R9, R8
	SHRQ   $0x33, R8
	MOVQ   R11, R10
	SHRQ   $0x33, R10
	MOVQ   R13, R12
	SHRQ   $0x33, R12
	MOVQ   R15, R14
	SHRQ   $0x33, R14
	ANDQ   AX, DI
	IMUL3Q $19, R14, R14
	ADDQ   R14, DI
	ANDQ   AX, R9
	ADDQ   SI, R9
	ANDQ   AX, R11
	ADDQ   R8, R11
	ANDQ   AX, R13
	ADDQ   R10, R13
	ANDQ   AX, R15
	ADDQ   R12, R15

	DECQ 40(SP)
	JNE  feSquareNBMI2_loop

feSquareNBMI2_done:
	MOVQ out+0(FP), AX
	MOVQ DI, 0(AX)
	MOVQ R9, 8(AX)
	MOVQ R11, 16(AX)
	MOVQ R13, 24(AX)
	MOVQ R15, 32(AX)
	RET
