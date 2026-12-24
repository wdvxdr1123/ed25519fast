// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package ed25519fast implements the Ed25519 signature algorithm (RFC 8032),
// initialized as a faithful copy of Go's standard library crypto/ed25519 and
// optimized with techniques from anthropics/crypto-notes 000002-fast-p521-p384.
package ed25519fast

import (
	"crypto"
	cryptorand "crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"github.com/wdvxdr1123/ed25519fast/internal/edwards25519"
	"errors"
	"io"
	"strconv"
	"sync"
	"weak"
)

const (
	PublicKeySize  = 32
	PrivateKeySize = 64
	SignatureSize  = 64
	SeedSize       = 32
	sha512Size     = 64
)

// Domain separation prefixes used to disambiguate Ed25519/Ed25519ph/Ed25519ctx.
const (
	domPrefixPure = ""
	domPrefixPh   = "SigEd25519 no Ed25519 collisions\x01"
	domPrefixCtx  = "SigEd25519 no Ed25519 collisions\x00"
)

type PublicKey []byte

func (pub PublicKey) Equal(x crypto.PublicKey) bool {
	xx, ok := x.(PublicKey)
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare(pub, xx) == 1
}

type PrivateKey []byte

func (priv PrivateKey) Public() crypto.PublicKey {
	publicKey := make([]byte, PublicKeySize)
	copy(publicKey, priv[32:])
	return PublicKey(publicKey)
}

func (priv PrivateKey) Equal(x crypto.PrivateKey) bool {
	xx, ok := x.(PrivateKey)
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare(priv, xx) == 1
}

func (priv PrivateKey) Seed() []byte {
	return append(make([]byte, 0, SeedSize), priv[:SeedSize]...)
}

type Options struct {
	Hash    crypto.Hash
	Context string
}

func (o *Options) HashFunc() crypto.Hash { return o.Hash }

type cachedPrivateKey struct {
	seed   [SeedSize]byte
	pub    [PublicKeySize]byte
	s      edwards25519.Scalar
	prefix [sha512Size / 2]byte
}

func (priv *cachedPrivateKey) matches(raw []byte) bool {
	if len(raw) != PrivateKeySize {
		return false
	}
	return subtle.ConstantTimeCompare(raw[:32], priv.seed[:]) == 1 &&
		subtle.ConstantTimeCompare(raw[32:], priv.pub[:]) == 1
}

var privateKeyCache sync.Map // map[weak.Pointer[byte]]*cachedPrivateKey

func getCachedPrivateKey(raw PrivateKey) (*cachedPrivateKey, error) {
	if l := len(raw); l != PrivateKeySize {
		return nil, errors.New("ed25519: bad private key length: " + strconv.Itoa(l))
	}
	key := weak.Make(&raw[0])
	if v, ok := privateKeyCache.Load(key); ok {
		k := v.(*cachedPrivateKey)
		if k.matches(raw) {
			return k, nil
		}
	}
	k := newCachedPrivateKey(raw)
	privateKeyCache.Store(key, k)
	return k, nil
}

func newCachedPrivateKey(raw []byte) *cachedPrivateKey {
	k := &cachedPrivateKey{}
	copy(k.seed[:], raw[:32])
	h := sha512.Sum512(k.seed[:])
	if _, err := k.s.SetBytesWithClamping(h[:32]); err != nil {
		panic("ed25519: internal error: setting scalar failed")
	}
	copy(k.pub[:], raw[32:])
	copy(k.prefix[:], h[32:])
	return k
}

func GenerateKey(random io.Reader) (PublicKey, PrivateKey, error) {
	if random == nil {
		random = cryptorand.Reader
	}
	seed := make([]byte, SeedSize)
	if _, err := io.ReadFull(random, seed); err != nil {
		return nil, nil, err
	}
	privateKey := NewKeyFromSeed(seed)
	publicKey := make([]byte, PublicKeySize)
	copy(publicKey, privateKey[32:])
	return PublicKey(publicKey), privateKey, nil
}

func NewKeyFromSeed(seed []byte) PrivateKey {
	privateKey := make([]byte, PrivateKeySize)
	newKeyFromSeed(privateKey, seed)
	return privateKey
}

func newKeyFromSeed(privateKey, seed []byte) {
	if l := len(seed); l != SeedSize {
		panic("ed25519: bad seed length: " + strconv.Itoa(l))
	}
	h := sha512.Sum512(seed)
	var s edwards25519.Scalar
	if _, err := s.SetBytesWithClamping(h[:32]); err != nil {
		panic("ed25519: internal error: setting scalar failed")
	}
	var A edwards25519.Point
	A.ScalarBaseMult(&s)
	copy(privateKey[:32], seed)
	copy(privateKey[32:], A.Bytes())
}

func (priv PrivateKey) Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	k, err := getCachedPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	hash := opts.HashFunc()
	context := ""
	if opts, ok := opts.(*Options); ok {
		context = opts.Context
	}
	switch {
	case hash == crypto.SHA512:
		if l := len(message); l != sha512Size {
			return nil, errors.New("ed25519: bad Ed25519ph message hash length: " + strconv.Itoa(l))
		}
		if l := len(context); l > 255 {
			return nil, errors.New("ed25519: bad Ed25519ph context length: " + strconv.Itoa(l))
		}
		sig := make([]byte, SignatureSize)
		return signWithDom(sig, k, message, domPrefixPh, context), nil
	case hash == crypto.Hash(0) && context != "":
		if l := len(context); l > 255 {
			return nil, errors.New("ed25519: bad Ed25519ctx context length: " + strconv.Itoa(l))
		}
		sig := make([]byte, SignatureSize)
		return signWithDom(sig, k, message, domPrefixCtx, context), nil
	case hash == crypto.Hash(0):
		sig := make([]byte, SignatureSize)
		return signWithDom(sig, k, message, domPrefixPure, ""), nil
	default:
		return nil, errors.New("ed25519: expected opts.HashFunc() zero (unhashed message, for standard Ed25519) or SHA-512 (for Ed25519ph)")
	}
}

func Sign(privateKey PrivateKey, message []byte) []byte {
	signature := make([]byte, SignatureSize)
	sign(signature, privateKey, message)
	return signature
}

func sign(signature []byte, privateKey PrivateKey, message []byte) {
	k, err := getCachedPrivateKey(privateKey)
	if err != nil {
		panic("ed25519: bad private key: " + err.Error())
	}
	signWithDom(signature, k, message, domPrefixPure, "")
}

func signWithDom(signature []byte, priv *cachedPrivateKey, message []byte, domPrefix, context string) []byte {
	mh := sha512.New()
	if domPrefix != domPrefixPure {
		mh.Write([]byte(domPrefix))
		mh.Write([]byte{byte(len(context))})
		mh.Write([]byte(context))
	}
	mh.Write(priv.prefix[:])
	mh.Write(message)
	var messageDigest [sha512Size]byte
	mh.Sum(messageDigest[:0])

	var r edwards25519.Scalar
	if _, err := r.SetUniformBytes(messageDigest[:]); err != nil {
		panic("ed25519: internal error: setting scalar failed")
	}

	var R edwards25519.Point
	R.ScalarBaseMult(&r)
	encodedR := R.Bytes()

	kh := sha512.New()
	if domPrefix != domPrefixPure {
		kh.Write([]byte(domPrefix))
		kh.Write([]byte{byte(len(context))})
		kh.Write([]byte(context))
	}
	kh.Write(encodedR)
	kh.Write(priv.pub[:])
	kh.Write(message)
	var hramDigest [sha512Size]byte
	kh.Sum(hramDigest[:0])

	var k edwards25519.Scalar
	if _, err := k.SetUniformBytes(hramDigest[:]); err != nil {
		panic("ed25519: internal error: setting scalar failed")
	}

	var S edwards25519.Scalar
	S.MultiplyAdd(&k, &priv.s, &r)

	copy(signature[:32], encodedR)
	copy(signature[32:], S.Bytes())
	return signature
}

func Verify(publicKey PublicKey, message, sig []byte) bool {
	return VerifyWithOptions(publicKey, message, sig, &Options{Hash: crypto.Hash(0)}) == nil
}

func VerifyWithOptions(publicKey PublicKey, message, sig []byte, opts *Options) error {
	if l := len(publicKey); l != PublicKeySize {
		panic("ed25519: bad public key length: " + strconv.Itoa(l))
	}
	switch {
	case opts.Hash == crypto.SHA512:
		if l := len(message); l != sha512Size {
			return errors.New("ed25519: bad Ed25519ph message hash length: " + strconv.Itoa(l))
		}
		if l := len(opts.Context); l > 255 {
			return errors.New("ed25519: bad Ed25519ph context length: " + strconv.Itoa(l))
		}
		return verifyWithDom(publicKey, message, sig, domPrefixPh, opts.Context)
	case opts.Hash == crypto.Hash(0) && opts.Context != "":
		if l := len(opts.Context); l > 255 {
			return errors.New("ed25519: bad Ed25519ctx context length: " + strconv.Itoa(l))
		}
		return verifyWithDom(publicKey, message, sig, domPrefixCtx, opts.Context)
	case opts.Hash == crypto.Hash(0):
		return verifyWithDom(publicKey, message, sig, domPrefixPure, "")
	default:
		return errors.New("ed25519: expected opts.Hash zero (unhashed message, for standard Ed25519) or SHA-512 (for Ed25519ph)")
	}
}

func verifyWithDom(publicKey PublicKey, message, sig []byte, domPrefix, context string) error {
	if l := len(sig); l != SignatureSize {
		return errors.New("ed25519: bad signature length: " + strconv.Itoa(l))
	}
	if sig[63]&224 != 0 {
		return errors.New("ed25519: invalid signature")
	}

	var S edwards25519.Scalar
	if _, err := S.SetCanonicalBytes(sig[32:]); err != nil {
		return errors.New("ed25519: invalid signature")
	}

	kh := sha512.New()
	if domPrefix != domPrefixPure {
		kh.Write([]byte(domPrefix))
		kh.Write([]byte{byte(len(context))})
		kh.Write([]byte(context))
	}
	kh.Write(sig[:32])
	kh.Write(publicKey)
	kh.Write(message)
	var hramDigest [sha512Size]byte
	kh.Sum(hramDigest[:0])

	var k edwards25519.Scalar
	if _, err := k.SetUniformBytes(hramDigest[:]); err != nil {
		panic("ed25519: internal error: setting scalar failed")
	}

	if !edwards25519.VerifySignatureFast(publicKey, sig[:32], &k, &S) {
		return errors.New("ed25519: invalid signature")
	}
	return nil
}
