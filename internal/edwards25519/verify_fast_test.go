// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards25519

import (
	"crypto/sha512"
	"testing"
)

func TestReduceLattice8L(t *testing.T) {
	const N = 500
	for i := range N {
		h := sha512.Sum512([]byte{byte(i), byte(i >> 8), 0x42, 0x99})
		var k Scalar
		if _, err := k.SetUniformBytes(h[:]); err != nil {
			t.Fatal(err)
		}
		v, uMag, _, ok := reduceLattice8L(&k)
		if !ok {
			t.Fatalf("iter %d: reduceLattice8L failed for k=%x", i, k.Bytes())
		}
		if v[0]&1 == 0 {
			t.Fatalf("iter %d: v is even: %x", i, v)
		}
		if !u256Fits140(v) || !u256Fits140(uMag) {
			t.Fatalf("iter %d: v or u exceeds 140 bits: v=%x u=%x", i, v, uMag)
		}
	}
}
