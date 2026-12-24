// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ed25519fast

import (
	"crypto"
	stded25519 "crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"testing"
)

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func TestPreparedPublicKey(t *testing.T) {
	for i := range 8 {
		pub, priv, err := GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		prep, err := NewPreparedPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		msg := []byte(fmt.Sprintf("prepared message #%d", i))
		sig := Sign(priv, msg)
		if !prep.Verify(msg, sig) || !stded25519.Verify(stded25519.PublicKey(pub), msg, sig) {
			t.Fatalf("case %d: valid signature rejected", i)
		}

		badSig := append([]byte(nil), sig...)
		badSig[0] ^= 0x80
		if prep.Verify(msg, badSig) {
			t.Fatalf("case %d: corrupted R accepted", i)
		}
		badSig[0] ^= 0x80
		badSig[40] ^= 0x01
		if prep.Verify(msg, badSig) {
			t.Fatalf("case %d: corrupted S accepted", i)
		}

		ctxOpts := &Options{Context: "test-ctx"}
		sigCtx, err := priv.Sign(nil, msg, ctxOpts)
		if err != nil {
			t.Fatal(err)
		}
		if err := prep.VerifyWithOptions(msg, sigCtx, ctxOpts); err != nil {
			t.Fatalf("case %d: Ed25519ctx failed: %v", i, err)
		}

		h := sha512.Sum512(msg)
		phOpts := &Options{Hash: crypto.SHA512, Context: "ph-ctx"}
		sigPh, err := priv.Sign(nil, h[:], phOpts)
		if err != nil {
			t.Fatal(err)
		}
		if err := prep.VerifyWithOptions(h[:], sigPh, phOpts); err != nil {
			t.Fatalf("case %d: Ed25519ph failed: %v", i, err)
		}
	}
}

func TestVerifyBatch(t *testing.T) {
	if !VerifyBatch(nil, nil, nil) {
		t.Fatal("empty batch should return true")
	}
	if VerifyBatch(make([]PublicKey, 1), nil, nil) {
		t.Fatal("mismatched lengths should return false")
	}

	for _, n := range []int{1, 4, 16, 64} {
		pubs := make([]PublicKey, n)
		msgs := make([][]byte, n)
		sigs := make([][]byte, n)
		for i := range n {
			pub, priv, err := GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			msg := []byte(fmt.Sprintf("batch-%d-%d", n, i))
			pubs[i] = pub
			msgs[i] = msg
			sigs[i] = Sign(priv, msg)
		}
		if !VerifyBatch(pubs, msgs, sigs) {
			t.Fatalf("n=%d: valid batch rejected", n)
		}

		// Corrupt last entry's S, R, and message.
		badSigs := append([][]byte(nil), sigs...)
		badSigs[n-1] = append([]byte(nil), sigs[n-1]...)
		badSigs[n-1][35] ^= 0x04
		if VerifyBatch(pubs, msgs, badSigs) {
			t.Fatalf("n=%d: corrupted S accepted", n)
		}

		badSigs[n-1] = append([]byte(nil), sigs[n-1]...)
		badSigs[n-1][10] ^= 0x01
		if VerifyBatch(pubs, msgs, badSigs) {
			t.Fatalf("n=%d: corrupted R accepted", n)
		}

		badMsgs := append([][]byte(nil), msgs...)
		badMsgs[n-1] = []byte("wrong")
		if VerifyBatch(pubs, badMsgs, sigs) {
			t.Fatalf("n=%d: wrong message accepted", n)
		}
	}
}

func TestVerifyEdgeCaseParityWithStdlib(t *testing.T) {
	edgePoints := []string{
		"0100000000000000000000000000000000000000000000000000000000000000", // identity
		"0100000000000000000000000000000000000000000000000000000000000080", // identity neg-zero
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // order 2
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // order 2 neg-zero
		"0000000000000000000000000000000000000000000000000000000000000000", // order 4
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // non-canonical p
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // non-canonical p+1
		"0200000000000000000000000000000000000000000000000000000000000000", // not on curve
	}
	edgeScalars := []string{
		"0000000000000000000000000000000000000000000000000000000000000000", // 0
		"0100000000000000000000000000000000000000000000000000000000000000", // 1
		"0000000000000000000000000000000000000000000000000000000000000010", // 2^252 (even, bit 252)
		"0100000000000000000000000000000000000000000000000000000000000010", // 2^252 + 1 (odd, bit 252)
		"ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010", // l - 1
		"edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010", // l
	}
	msg := []byte("ed25519 torsion edge test")

	for _, aHex := range edgePoints {
		pub := PublicKey(mustDecodeHex(t, aHex))
		prep, prepErr := NewPreparedPublicKey(pub)
		for _, rHex := range edgePoints {
			rBytes := mustDecodeHex(t, rHex)
			for _, sHex := range edgeScalars {
				sig := append(append([]byte(nil), rBytes...), mustDecodeHex(t, sHex)...)
				want := stded25519.Verify(stded25519.PublicKey(pub), msg, sig)
				if got := Verify(pub, msg, sig); got != want {
					t.Fatalf("Verify mismatch: A=%s R=%s S=%s got=%v want=%v", aHex[:8], rHex[:8], sHex[:8], got, want)
				}
				if prepErr == nil {
					if got := prep.Verify(msg, sig); got != want {
						t.Fatalf("PreparedPublicKey.Verify mismatch: A=%s R=%s S=%s got=%v want=%v", aHex[:8], rHex[:8], sHex[:8], got, want)
					}
				}
				if got := VerifyBatch([]PublicKey{pub}, [][]byte{msg}, [][]byte{sig}); got != want {
					t.Fatalf("VerifyBatch(1) mismatch: A=%s R=%s S=%s got=%v want=%v", aHex[:8], rHex[:8], sHex[:8], got, want)
				}
			}
		}
	}
}
