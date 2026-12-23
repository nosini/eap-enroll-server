// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package slhdsa

import (
	"bytes"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	circl "github.com/cloudflare/circl/sign/slhdsa"
)

// vectorKey is the key of the protocol's test vectors: SK.seed, SK.prf
// and PK.seed are the bytes 00 to 5f.
func vectorKey(t *testing.T) *PrivateKey {
	t.Helper()
	seeds := make([]byte, 96)
	for i := range seeds {
		seeds[i] = byte(i)
	}
	_, key, err := circl.GenerateKey(bytes.NewReader(seeds), parameters)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := key.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	k, err := newPrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// The expected values come from OpenSSL 3.5.
func TestKnownAnswer(t *testing.T) {
	k := vectorKey(t)
	const root = "42cffe64ddbd6731063752684df77c8b58c225dc6b491208916b654ea1393176"
	if got := hex.EncodeToString(k.Public()[32:]); got != root {
		t.Errorf("PK.root %s, want %s", got, root)
	}
	sig, err := circl.SignDeterministic(&k.key, circl.NewMessage([]byte("eap-enroll SLH-DSA test")), []byte("eap-enroll test"))
	if err != nil {
		t.Fatal(err)
	}
	const want = "922f75abc8918d8c0fbd93f8dd25f138c22c8fc037c2741cc01171161f6979ad"
	if sum := sha256.Sum256(sig); hex.EncodeToString(sum[:]) != want {
		t.Errorf("signature hash %x, want %s", sum, want)
	}
}

func TestSignVerify(t *testing.T) {
	k := vectorKey(t)
	msg := []byte("message")
	sig, err := k.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(k.Public(), msg, sig); err != nil {
		t.Error(err)
	}
	if again, _ := k.Sign(msg); bytes.Equal(sig, again) {
		t.Error("two signatures are the same; they must be randomised")
	}
	other, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Clone(sig)
	changed[SignatureSize-1] ^= 1
	for name, err := range map[string]error{
		"other message":     Verify(k.Public(), []byte("other"), sig),
		"other key":         Verify(other.Public(), msg, sig),
		"changed signature": Verify(k.Public(), msg, changed),
		"short signature":   Verify(k.Public(), msg, sig[:SignatureSize-1]),
		"long signature":    Verify(k.Public(), msg, append(bytes.Clone(sig), 0)),
		"empty signature":   Verify(k.Public(), msg, nil),
		"short key":         Verify(k.Public()[:63], msg, sig),
		"empty key":         Verify(nil, msg, sig),
	} {
		if err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}

func TestKeyFile(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := CreateFile(path, k); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v %v, want 0600", st.Mode(), err)
	}
	got, err := ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.raw, k.raw) {
		t.Error("the key read isn't the key written")
	}
	if err := CreateFile(path, k); err == nil {
		t.Error("an existing file was overwritten")
	}

	data, _ := os.ReadFile(path)
	block, _ := pem.Decode(data)
	info := pkcs8{Version: 1, PrivateKey: k.raw}
	info.Algorithm.Algorithm = oid
	wrongVersion, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	damaged := bytes.Clone(block.Bytes)
	damaged[len(damaged)-1] ^= 1 // PK.root
	wrongAlg := bytes.Replace(block.Bytes, []byte{0x04, 0x03, 0x19}, []byte{0x04, 0x03, 0x18}, 1)
	encode := func(typ string, der []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	}
	for name, data := range map[string][]byte{
		"empty":               nil,
		"not PEM":             []byte("key"),
		"text before":         append([]byte("key\n"), data...),
		"corrupt first block": append([]byte("-----BEGIN PRIVATE KEY-----\n!\n-----END PRIVATE KEY-----\n"), data...),
		"PEM headers":         pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: block.Bytes, Headers: map[string]string{"Comment": "key"}}),
		"wrong version":       encode(pemType, wrongVersion),
		"two keys":            append(bytes.Clone(data), data...),
		"other type":          encode("PUBLIC KEY", block.Bytes),
		"trailing data":       encode(pemType, append(bytes.Clone(block.Bytes), 0)),
		"damaged key":         encode(pemType, damaged),
		"other algorithm":     encode(pemType, wrongAlg),
	} {
		if _, err := ParsePEM(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
