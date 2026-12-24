// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ed25519fast

import (
	stded25519 "crypto/ed25519"
	"crypto/rand"
	"fmt"
	"testing"
)

func BenchmarkCompare(b *testing.B) {
	var zero zeroReader
	stdPub, stdPriv, _ := stded25519.GenerateKey(zero)
	fastPub, fastPriv, _ := GenerateKey(zero)
	seed := fastPriv.Seed()
	msg := []byte("Hello, world!")
	stdSig := stded25519.Sign(stdPriv, msg)
	fastSig := Sign(fastPriv, msg)
	prepPub, err := NewPreparedPublicKey(fastPub)
	if err != nil {
		b.Fatal(err)
	}

	b.Run("NewKeyFromSeed/stdlib", func(b *testing.B) {
		for b.Loop() {
			_ = stded25519.NewKeyFromSeed(seed)
		}
	})
	b.Run("NewKeyFromSeed/fast", func(b *testing.B) {
		for b.Loop() {
			_ = NewKeyFromSeed(seed)
		}
	})

	b.Run("Sign/stdlib", func(b *testing.B) {
		for b.Loop() {
			_ = stded25519.Sign(stdPriv, msg)
		}
	})
	b.Run("Sign/fast", func(b *testing.B) {
		for b.Loop() {
			_ = Sign(fastPriv, msg)
		}
	})

	b.Run("Verify/stdlib", func(b *testing.B) {
		for b.Loop() {
			if !stded25519.Verify(stdPub, msg, stdSig) {
				b.Fatal("verify failed")
			}
		}
	})
	b.Run("Verify/fast", func(b *testing.B) {
		for b.Loop() {
			if !Verify(fastPub, msg, fastSig) {
				b.Fatal("verify failed")
			}
		}
	})
	b.Run("Verify/prepared", func(b *testing.B) {
		for b.Loop() {
			if !prepPub.Verify(msg, fastSig) {
				b.Fatal("prepared verify failed")
			}
		}
	})
}

func BenchmarkCompare_VerifyBatch(b *testing.B) {
	benchBatch := func(b *testing.B, name string, n int, sameKey bool) {
		pubs := make([]PublicKey, n)
		stdPubs := make([]stded25519.PublicKey, n)
		msgs := make([][]byte, n)
		sigs := make([][]byte, n)
		var sharedPub PublicKey
		var sharedPriv PrivateKey
		if sameKey {
			sharedPub, sharedPriv, _ = GenerateKey(rand.Reader)
		}
		for i := range n {
			pub, priv := sharedPub, sharedPriv
			if !sameKey {
				pub, priv, _ = GenerateKey(rand.Reader)
			}
			msg := []byte(fmt.Sprintf("batch-%d", i))
			pubs[i] = pub
			stdPubs[i] = stded25519.PublicKey(pub)
			msgs[i] = msg
			sigs[i] = Sign(priv, msg)
		}

		if !sameKey {
			b.Run("stdlib_"+name, func(b *testing.B) {
				for b.Loop() {
					for i := range n {
						if !stded25519.Verify(stdPubs[i], msgs[i], sigs[i]) {
							b.Fatal("verify failed")
						}
					}
				}
				b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*n), "ns/sig")
			})
		}
		b.Run("fast_"+name, func(b *testing.B) {
			for b.Loop() {
				if !VerifyBatch(pubs, msgs, sigs) {
					b.Fatal("batch verify failed")
				}
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*n), "ns/sig")
		})
	}

	benchBatch(b, "16", 16, false)
	benchBatch(b, "64", 64, false)
	benchBatch(b, "64_samekey", 64, true)
}
