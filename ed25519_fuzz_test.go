// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ed25519fast

import (
	"bytes"
	"crypto"
	stded25519 "crypto/ed25519"
	"crypto/sha512"
	"encoding/hex"
	"testing"
)

func fuzzMustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// FuzzExportedAPI differentially tests all exported signing, key-derivation,
// and verification APIs (including Ed25519ctx/Ed25519ph and error paths)
// against Go stdlib crypto/ed25519.
func FuzzExportedAPI(f *testing.F) {
	f.Add(make([]byte, 32), []byte("hello"), []byte("ctx"), uint8(0), uint8(0))
	f.Add(bytes.Repeat([]byte{0xab}, 32), bytes.Repeat([]byte{0xcd}, 64), []byte{}, uint8(1), uint8(1))
	f.Add(bytes.Repeat([]byte{0xff}, 32), []byte{}, bytes.Repeat([]byte{'a'}, 256), uint8(2), uint8(3))

	f.Fuzz(func(t *testing.T, seedRaw, msg, ctxRaw []byte, modeByte, mutByte uint8) {
		var seed [SeedSize]byte
		copy(seed[:], seedRaw)

		stdPub, stdPriv, err1 := stded25519.GenerateKey(bytes.NewReader(seed[:]))
		fastPub, fastPriv, err2 := GenerateKey(bytes.NewReader(seed[:]))
		if err1 != nil || err2 != nil || !bytes.Equal(fastPub, stdPub) || !bytes.Equal(fastPriv, stdPriv) {
			t.Fatalf("GenerateKey mismatch: err=(%v,%v)", err1, err2)
		}
		if !bytes.Equal(NewKeyFromSeed(seed[:]), stdPriv) {
			t.Fatal("NewKeyFromSeed mismatch")
		}

		var stdOpts *stded25519.Options
		var fastOpts *Options
		switch modeByte % 5 {
		case 0:
			stdOpts = &stded25519.Options{}
			fastOpts = &Options{}
		case 1:
			stdOpts = &stded25519.Options{Context: string(ctxRaw)}
			fastOpts = &Options{Context: string(ctxRaw)}
		case 2:
			h := sha512.Sum512(msg)
			msg = h[:]
			stdOpts = &stded25519.Options{Hash: crypto.SHA512, Context: string(ctxRaw)}
			fastOpts = &Options{Hash: crypto.SHA512, Context: string(ctxRaw)}
		case 3:
			stdOpts = &stded25519.Options{Hash: crypto.SHA512, Context: string(ctxRaw)}
			fastOpts = &Options{Hash: crypto.SHA512, Context: string(ctxRaw)}
		case 4:
			stdOpts = &stded25519.Options{Hash: crypto.SHA256}
			fastOpts = &Options{Hash: crypto.SHA256}
		}

		stdSig, stdErr := stdPriv.Sign(nil, msg, stdOpts)
		fastSig, fastErr := fastPriv.Sign(nil, msg, fastOpts)
		if (stdErr == nil) != (fastErr == nil) {
			t.Fatalf("Sign error mismatch: fast=%v std=%v", fastErr, stdErr)
		}
		prep, err := NewPreparedPublicKey(fastPub)
		if err != nil {
			t.Fatalf("NewPreparedPublicKey failed: %v", err)
		}
		if stdErr != nil {
			dummySig := make([]byte, SignatureSize)
			wantErr := stded25519.VerifyWithOptions(stdPub, msg, dummySig, stdOpts)
			if (VerifyWithOptions(fastPub, msg, dummySig, fastOpts) == nil) != (wantErr == nil) ||
				(prep.VerifyWithOptions(msg, dummySig, fastOpts) == nil) != (wantErr == nil) {
				t.Fatal("VerifyWithOptions error parity mismatch")
			}
			return
		}
		if !bytes.Equal(fastSig, stdSig) {
			t.Fatal("Sign output mismatch")
		}

		verSig := append([]byte(nil), fastSig...)
		verMsg := append([]byte(nil), msg...)
		switch mutByte % 5 {
		case 1:
			verSig[int(mutByte)%32] ^= 1 << (mutByte & 7)
		case 2:
			verSig[32+int(mutByte)%32] ^= 1 << (mutByte & 7)
		case 3:
			if len(verMsg) > 0 {
				verMsg[int(mutByte)%len(verMsg)] ^= 0x01
			} else {
				verMsg = []byte{1}
			}
		case 4:
			verSig = verSig[:63]
		}

		wantErr := stded25519.VerifyWithOptions(stdPub, verMsg, verSig, stdOpts)
		if (VerifyWithOptions(fastPub, verMsg, verSig, fastOpts) == nil) != (wantErr == nil) {
			t.Fatalf("VerifyWithOptions mismatch (mode=%d mut=%d)", modeByte%5, mutByte%5)
		}
		if (prep.VerifyWithOptions(verMsg, verSig, fastOpts) == nil) != (wantErr == nil) {
			t.Fatalf("PreparedPublicKey.VerifyWithOptions mismatch (mode=%d mut=%d)", modeByte%5, mutByte%5)
		}
		if modeByte%5 == 0 {
			wantOK := wantErr == nil
			if Verify(fastPub, verMsg, verSig) != wantOK ||
				prep.Verify(verMsg, verSig) != wantOK ||
				VerifyBatch([]PublicKey{fastPub}, [][]byte{verMsg}, [][]byte{verSig}) != wantOK {
				t.Fatalf("Verify parity mismatch (mut=%d)", mutByte%5)
			}
		}
	})
}

// FuzzVerify differentially tests arbitrary (pub, sig, msg) triples — including
// torsion points, non-canonical encodings, and malleable S — against stdlib.
func FuzzVerify(f *testing.F) {
	priv := stded25519.NewKeyFromSeed(make([]byte, 32))
	pub := priv.Public().(stded25519.PublicKey)
	msg := []byte("Hello, world!")
	sig := stded25519.Sign(priv, msg)
	f.Add([]byte(pub), sig, msg)

	id := fuzzMustHex("0100000000000000000000000000000000000000000000000000000000000000")
	ord8 := fuzzMustHex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
	nonCanonP := fuzzMustHex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
	sZero := make([]byte, 32)
	sL := fuzzMustHex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")

	f.Add(id, append(append([]byte(nil), id...), sZero...), []byte("a"))
	f.Add(ord8, append(append([]byte(nil), ord8...), sZero...), []byte("a"))
	f.Add(nonCanonP, append(append([]byte(nil), nonCanonP...), sZero...), []byte("a"))
	f.Add([]byte(pub), append(append([]byte(nil), sig[:32]...), sL...), msg)
	f.Add([]byte(pub), sig[:63], msg)

	f.Fuzz(func(t *testing.T, pubBytes, sigBytes, message []byte) {
		var pubArr [PublicKeySize]byte
		copy(pubArr[:], pubBytes)
		stdPub := stded25519.PublicKey(pubArr[:])
		fastPub := PublicKey(pubArr[:])

		want := stded25519.Verify(stdPub, message, sigBytes)
		if Verify(fastPub, message, sigBytes) != want {
			t.Fatalf("Verify mismatch: pub=%x sig=%x want=%v", fastPub, sigBytes, want)
		}
		if prep, err := NewPreparedPublicKey(fastPub); err != nil {
			if want {
				t.Fatalf("NewPreparedPublicKey rejected pub accepted by stdlib: %v", err)
			}
		} else if prep.Verify(message, sigBytes) != want {
			t.Fatalf("PreparedPublicKey.Verify mismatch: pub=%x sig=%x want=%v", fastPub, sigBytes, want)
		}
		if VerifyBatch([]PublicKey{fastPub}, [][]byte{message}, [][]byte{sigBytes}) != want {
			t.Fatalf("VerifyBatch(1) mismatch: pub=%x sig=%x want=%v", fastPub, sigBytes, want)
		}
	})
}

// FuzzVerifyBatch differentially tests variable-size batches (including
// repeated keys and single-entry corruptions) against stdlib Verify.
func FuzzVerifyBatch(f *testing.F) {
	f.Add([]byte{1, 2, 3, 4}, uint8(4), uint8(0), uint8(0))
	f.Add([]byte{9, 8, 7, 6}, uint8(16), uint8(1), uint8(5))

	f.Fuzz(func(t *testing.T, entropy []byte, countRaw, corruptKind, corruptIdxRaw uint8) {
		n := int(countRaw%18) + 1
		pubs := make([]PublicKey, n)
		msgs := make([][]byte, n)
		sigs := make([][]byte, n)

		for i := range n {
			h := sha512.New()
			h.Write(entropy)
			h.Write([]byte{byte(i), 0x11})
			digest := h.Sum(nil)

			var priv PrivateKey
			if i > 0 && digest[63]&7 == 0 {
				hPrev := sha512.New()
				hPrev.Write(entropy)
				hPrev.Write([]byte{byte(i - 1), 0x11})
				priv = NewKeyFromSeed(hPrev.Sum(nil)[:32])
			} else {
				priv = NewKeyFromSeed(digest[:32])
			}
			pubs[i] = priv.Public().(PublicKey)
			msgs[i] = digest[32 : 32+int(digest[62]%31)]
			sigs[i] = Sign(priv, msgs[i])
		}

		idx := int(corruptIdxRaw) % n
		switch corruptKind % 6 {
		case 1:
			sigs[idx] = append([]byte(nil), sigs[idx]...)
			sigs[idx][32+int(corruptIdxRaw%32)] ^= 1 << (corruptIdxRaw & 7)
		case 2:
			sigs[idx] = append([]byte(nil), sigs[idx]...)
			sigs[idx][int(corruptIdxRaw%32)] ^= 1 << (corruptIdxRaw & 7)
		case 3:
			sigs[idx] = append([]byte(nil), sigs[idx]...)
			copy(sigs[idx][:32], fuzzMustHex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"))
		case 4:
			pubs[idx] = PublicKey(fuzzMustHex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"))
		case 5:
			msgs[idx] = append(append([]byte(nil), msgs[idx]...), 0x01)
		}

		want := true
		for i := range n {
			if !stded25519.Verify(stded25519.PublicKey(pubs[i]), msgs[i], sigs[i]) {
				want = false
				break
			}
		}
		if VerifyBatch(pubs, msgs, sigs) != want {
			t.Fatalf("VerifyBatch(n=%d, kind=%d, idx=%d) mismatch: want=%v", n, corruptKind%6, idx, want)
		}
	})
}
