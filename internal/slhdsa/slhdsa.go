// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package slhdsa has the SLH-DSA operations the service needs: pure
// SLH-DSA-SHA2-256f (FIPS 205) with an empty context string, raw public
// keys, and the service's private key as a PKCS#8 PEM file.
package slhdsa

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	circl "github.com/cloudflare/circl/sign/slhdsa"
)

const (
	// PublicKeySize is the length of a public key: PK.seed, then PK.root.
	PublicKeySize = 64
	// SignatureSize is the length of a signature.
	SignatureSize = 49856

	// privateKeySize is SK.seed, SK.prf, PK.seed and PK.root.
	privateKeySize = 128

	parameters = circl.SHA2_256f
)

// oid is id-slh-dsa-sha2-256f.
var oid = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 25}

// PrivateKey is a private key. It is safe for concurrent use.
type PrivateKey struct {
	key circl.PrivateKey
	raw []byte
}

// Generate makes a new private key.
func Generate() (*PrivateKey, error) {
	_, key, err := circl.GenerateKey(rand.Reader, parameters)
	if err != nil {
		return nil, err
	}
	raw, err := key.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return newPrivateKey(raw)
}

// newPrivateKey parses a raw private key and checks that its halves
// belong together: signatures by a damaged key would verify nowhere, and
// phones that pin the key could not reach the service any more.
func newPrivateKey(raw []byte) (*PrivateKey, error) {
	if len(raw) != privateKeySize {
		return nil, fmt.Errorf("SLH-DSA-SHA2-256f private key has %d bytes, not %d", len(raw), privateKeySize)
	}
	k := &PrivateKey{key: circl.PrivateKey{ID: parameters}, raw: bytes.Clone(raw)}
	if err := k.key.UnmarshalBinary(k.raw); err != nil {
		return nil, err
	}
	test := []byte("eap-enroll key check")
	sig, err := k.Sign(test)
	if err != nil {
		return nil, err
	}
	if err := Verify(k.Public(), test, sig); err != nil {
		return nil, errors.New("SLH-DSA private and public key don't match")
	}
	return k, nil
}

// Public is the raw public key.
func (k *PrivateKey) Public() []byte {
	return bytes.Clone(k.raw[privateKeySize-PublicKeySize:])
}

// Sign makes a randomised (hedged) signature.
func (k *PrivateKey) Sign(message []byte) ([]byte, error) {
	return circl.SignRandomized(&k.key, rand.Reader, circl.NewMessage(message), nil)
}

// Verify checks a signature by the raw public key.
func Verify(public, message, signature []byte) error {
	if len(public) != PublicKeySize {
		return fmt.Errorf("SLH-DSA-SHA2-256f public key has %d bytes, not %d", len(public), PublicKeySize)
	}
	if len(signature) != SignatureSize {
		return fmt.Errorf("SLH-DSA-SHA2-256f signature has %d bytes, not %d", len(signature), SignatureSize)
	}
	key := circl.PublicKey{ID: parameters}
	if err := key.UnmarshalBinary(public); err != nil {
		return err
	}
	if !circl.Verify(&key, circl.NewMessage(message), signature, nil) {
		return errors.New("invalid SLH-DSA signature")
	}
	return nil
}

// Fingerprint is the lowercase hex SHA-256 of a raw public key, which the
// phones pin.
func Fingerprint(public []byte) string {
	sum := sha256.Sum256(public)
	return hex.EncodeToString(sum[:])
}

// pkcs8 is a PKCS#8 PrivateKeyInfo. The private key is the raw key, not
// wrapped in another OCTET STRING (RFC 9909), as OpenSSL writes it.
type pkcs8 struct {
	Version    int
	Algorithm  struct{ Algorithm asn1.ObjectIdentifier }
	PrivateKey []byte
}

const pemType = "PRIVATE KEY"

// PEM encodes the private key as PKCS#8.
func (k *PrivateKey) PEM() ([]byte, error) {
	info := pkcs8{PrivateKey: k.raw}
	info.Algorithm.Algorithm = oid
	der, err := asn1.Marshal(info)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der}), nil
}

// ParsePEM parses a PEM file with one PKCS#8 private key and nothing else.
func ParsePEM(data []byte) (*PrivateKey, error) {
	data = bytes.TrimSpace(data)
	block, rest := pem.Decode(data)
	if block == nil || !bytes.HasPrefix(data, []byte("-----BEGIN ")) ||
		bytes.Count(data, []byte("-----BEGIN")) != 1 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("not a single PEM block")
	}
	if len(block.Headers) != 0 {
		return nil, errors.New("unexpected PEM headers")
	}
	if block.Type != pemType {
		return nil, fmt.Errorf("PEM block is %q, not %q", block.Type, pemType)
	}
	var info pkcs8
	if rest, err := asn1.Unmarshal(block.Bytes, &info); err != nil || len(rest) != 0 {
		return nil, errors.New("not a PKCS#8 private key")
	}
	if info.Version != 0 {
		return nil, errors.New("unsupported PKCS#8 private key version")
	}
	if !info.Algorithm.Algorithm.Equal(oid) {
		return nil, fmt.Errorf("private key algorithm is %v, not SLH-DSA-SHA2-256f", info.Algorithm.Algorithm)
	}
	return newPrivateKey(info.PrivateKey)
}

// ReadFile reads a private key file.
func ReadFile(path string) (*PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := ParsePEM(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// CreateFile writes a private key to a new file, readable by its owner
// only. An existing file is an error: overwriting a key that phones pin
// would lock them out.
func CreateFile(path string, k *PrivateKey) error {
	data, err := k.PEM()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}
