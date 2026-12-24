// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ed25519fast

import (
	"crypto"
	cryptorand "crypto/rand"
	"crypto/sha512"
	"github.com/wdvxdr1123/ed25519fast/internal/edwards25519"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"strconv"
	"sync"
)

// PreparedPublicKey holds precomputed per-key public comb tables for a recurring
// Ed25519 public key (Chapter 8: "Per-key tables"). It eliminates public key
// decompression and all point doublings for A, giving a large speedup when
// verifying multiple signatures under the same key.
type PreparedPublicKey struct {
	pub   [PublicKeySize]byte
	combA *edwards25519.PublicComb // comb for -A
}

// NewPreparedPublicKey decodes publicKey and precomputes its public comb tables.
func NewPreparedPublicKey(publicKey PublicKey) (*PreparedPublicKey, error) {
	if l := len(publicKey); l != PublicKeySize {
		return nil, errors.New("ed25519: bad public key length: " + strconv.Itoa(l))
	}
	var A, minusA edwards25519.Point
	if _, err := A.SetBytes(publicKey); err != nil {
		return nil, errors.New("ed25519: bad public key")
	}
	minusA.Negate(&A)
	p := &PreparedPublicKey{
		combA: edwards25519.NewPublicComb(&minusA),
	}
	copy(p.pub[:], publicKey)
	return p, nil
}

// Verify verifies sig for message using the precomputed per-key tables.
func (p *PreparedPublicKey) Verify(message, sig []byte) bool {
	if len(sig) != SignatureSize || !isCanonicalScalarBytes(sig[32:]) {
		return false
	}
	var hramDigest [sha512Size]byte
	if len(message) <= 192 {
		var buf [256]byte
		copy(buf[:32], sig[:32])
		copy(buf[32:64], p.pub[:])
		copy(buf[64:], message)
		hramDigest = sha512.Sum512(buf[:64+len(message)])
	} else {
		kh := sha512.New()
		kh.Write(sig[:32])
		kh.Write(p.pub[:])
		kh.Write(message)
		kh.Sum(hramDigest[:0])
	}
	return edwards25519.VerifyPreparedFast(sig[:32], sig[32:], &hramDigest, p.combA)
}

// VerifyWithOptions verifies sig for message with Ed25519/Ed25519ph/Ed25519ctx options
// using the precomputed per-key tables.
func (p *PreparedPublicKey) VerifyWithOptions(message, sig []byte, opts *Options) error {
	switch {
	case opts.Hash == crypto.SHA512:
		if l := len(message); l != sha512Size {
			return errors.New("ed25519: bad Ed25519ph message hash length: " + strconv.Itoa(l))
		}
		if l := len(opts.Context); l > 255 {
			return errors.New("ed25519: bad Ed25519ph context length: " + strconv.Itoa(l))
		}
		return p.verifyWithDom(message, sig, domPrefixPh, opts.Context)
	case opts.Hash == crypto.Hash(0) && opts.Context != "":
		if l := len(opts.Context); l > 255 {
			return errors.New("ed25519: bad Ed25519ctx context length: " + strconv.Itoa(l))
		}
		return p.verifyWithDom(message, sig, domPrefixCtx, opts.Context)
	case opts.Hash == crypto.Hash(0):
		return p.verifyWithDom(message, sig, domPrefixPure, "")
	default:
		return errors.New("ed25519: expected opts.Hash zero (unhashed message, for standard Ed25519) or SHA-512 (for Ed25519ph)")
	}
}

// isCanonicalScalarBytes reports whether b (32 bytes, little-endian) is strictly less than l.
func isCanonicalScalarBytes(b []byte) bool {
	if len(b) != 32 || b[31]&224 != 0 {
		return false
	}
	u0 := binary.LittleEndian.Uint64(b[0:8])
	u1 := binary.LittleEndian.Uint64(b[8:16])
	u2 := binary.LittleEndian.Uint64(b[16:24])
	u3 := binary.LittleEndian.Uint64(b[24:32])
	_, borrow := bits.Sub64(u0, 0x5812631a5cf5d3ed, 0)
	_, borrow = bits.Sub64(u1, 0x14def9dea2f79cd6, borrow)
	_, borrow = bits.Sub64(u2, 0x0000000000000000, borrow)
	_, borrow = bits.Sub64(u3, 0x1000000000000000, borrow)
	return borrow == 1
}

func (p *PreparedPublicKey) verifyWithDom(message, sig []byte, domPrefix, context string) error {
	if l := len(sig); l != SignatureSize {
		return errors.New("ed25519: bad signature length: " + strconv.Itoa(l))
	}
	if !isCanonicalScalarBytes(sig[32:]) {
		return errors.New("ed25519: invalid signature")
	}

	var hramDigest [sha512Size]byte
	if domPrefix == domPrefixPure && len(message) <= 192 {
		var buf [256]byte
		copy(buf[:32], sig[:32])
		copy(buf[32:64], p.pub[:])
		copy(buf[64:], message)
		hramDigest = sha512.Sum512(buf[:64+len(message)])
	} else {
		kh := sha512.New()
		if domPrefix != domPrefixPure {
			kh.Write([]byte(domPrefix))
			kh.Write([]byte{byte(len(context))})
			kh.Write([]byte(context))
		}
		kh.Write(sig[:32])
		kh.Write(p.pub[:])
		kh.Write(message)
		kh.Sum(hramDigest[:0])
	}

	if !edwards25519.VerifyPreparedFast(sig[:32], sig[32:], &hramDigest, p.combA) {
		return errors.New("ed25519: invalid signature")
	}
	return nil
}

type verifyBatchBuf struct {
	pubBytes  [][]byte
	sigRs     [][]byte
	ks        []*edwards25519.Scalar
	Ss        []*edwards25519.Scalar
	kArr      []edwards25519.Scalar
	sArr      []edwards25519.Scalar
	randBytes []byte
	zLo       []uint64
	zHi       []uint64
}

var verifyBatchPool = sync.Pool{
	New: func() any { return new(verifyBatchBuf) },
}

// VerifyBatch verifies a batch of Ed25519 signatures simultaneously using fresh
// random 128-bit weights, 4-lane parallel AVX2 decompression, public comb for B,
// and Chapter 8 signed-sum table 4-lane horizontal AVX2 MSM.
// Returns true iff every signature in the batch is valid.
func VerifyBatch(publicKeys []PublicKey, messages, signatures [][]byte) bool {
	n := len(publicKeys)
	if len(messages) != n || len(signatures) != n {
		return false
	}
	if n == 0 {
		return true
	}
	if n == 1 {
		return Verify(publicKeys[0], messages[0], signatures[0])
	}

	buf := verifyBatchPool.Get().(*verifyBatchBuf)
	defer verifyBatchPool.Put(buf)

	if cap(buf.kArr) < n {
		buf.pubBytes = make([][]byte, n)
		buf.sigRs = make([][]byte, n)
		buf.ks = make([]*edwards25519.Scalar, n)
		buf.Ss = make([]*edwards25519.Scalar, n)
		buf.kArr = make([]edwards25519.Scalar, n)
		buf.sArr = make([]edwards25519.Scalar, n)
		buf.randBytes = make([]byte, 16*n)
		buf.zLo = make([]uint64, n)
		buf.zHi = make([]uint64, n)
	}
	pubBytes := buf.pubBytes[:n]
	sigRs := buf.sigRs[:n]
	ks := buf.ks[:n]
	Ss := buf.Ss[:n]
	kArr := buf.kArr[:n]
	sArr := buf.sArr[:n]
	randBytes := buf.randBytes[:16*n]
	zLo := buf.zLo[:n]
	zHi := buf.zHi[:n]

	kh := sha512.New()
	var hramDigest [sha512Size]byte
	for i := range n {
		if len(publicKeys[i]) != PublicKeySize || len(signatures[i]) != SignatureSize {
			return false
		}
		if signatures[i][63]&224 != 0 {
			return false
		}
		if _, err := sArr[i].SetCanonicalBytes(signatures[i][32:]); err != nil {
			return false
		}
		kh.Reset()
		kh.Write(signatures[i][:32])
		kh.Write(publicKeys[i])
		kh.Write(messages[i])
		kh.Sum(hramDigest[:0])
		if _, err := kArr[i].SetUniformBytes(hramDigest[:]); err != nil {
			return false
		}
		pubBytes[i] = publicKeys[i]
		sigRs[i] = signatures[i][:32]
		ks[i] = &kArr[i]
		Ss[i] = &sArr[i]
	}

	// Draw fresh random 128-bit weights z_i (odd => non-zero, 127 bits entropy).
	if _, err := io.ReadFull(cryptorand.Reader, randBytes); err != nil {
		return false
	}
	for i := range n {
		zLo[i] = binary.LittleEndian.Uint64(randBytes[16*i:16*i+8]) | 1
		zHi[i] = binary.LittleEndian.Uint64(randBytes[16*i+8 : 16*i+16])
	}

	return edwards25519.VerifyBatchFast(pubBytes, sigRs, ks, Ss, zLo, zHi)
}
