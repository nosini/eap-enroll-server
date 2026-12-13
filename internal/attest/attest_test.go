// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package attest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func testKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func testSerial(t *testing.T) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func newTestCA(t *testing.T, parent *testCA, name string, extras []pkix.Extension) *testCA {
	t.Helper()
	return newTestCAWith(t, parent, name, func(c *x509.Certificate) { c.ExtraExtensions = extras })
}

// newTestCAWith is newTestCA with change applied to the template.
func newTestCAWith(t *testing.T, parent *testCA, name string, change func(*x509.Certificate)) *testCA {
	t.Helper()
	key := testKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          testSerial(t),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if change != nil {
		change(tmpl)
	}
	signerCert, signerKey := tmpl, crypto.Signer(key)
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, key.Public(), signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key}
}

func newLeaf(t *testing.T, issuer *testCA, pub crypto.PublicKey, kd []byte) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: testSerial(t),
		Subject:      pkix.Name{CommonName: "Android key attestation"},
		// Android's leaf dates are unreliable; Verify must ignore them.
		NotBefore: time.Now().Add(-48 * time.Hour),
		NotAfter:  time.Now().Add(-24 * time.Hour),
		ExtraExtensions: []pkix.Extension{{
			Id: oidKeyDescription, Value: kd,
		}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer.cert, pub, issuer.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func derLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte(n)}, b...)
		n >>= 8
	}
	return append([]byte{0x80 | byte(len(b))}, b...)
}

func tlv(first byte, content []byte) []byte {
	return append([]byte{first}, append(derLength(len(content)), content...)...)
}

func sequence(parts ...[]byte) []byte {
	return tlv(0x30, bytes.Join(parts, nil))
}

func setOf(parts ...[]byte) []byte {
	return tlv(0x31, bytes.Join(parts, nil))
}

func octets(b []byte) []byte {
	return tlv(0x04, b)
}

func integer(n int) []byte {
	b, _ := asn1.Marshal(n)
	return b
}

func integer64(n int64) []byte {
	b, _ := asn1.Marshal(n)
	return b
}

func enumerated(n int) []byte {
	b, _ := asn1.Marshal(asn1.Enumerated(n))
	return b
}

func boolean(v bool) []byte {
	b, _ := asn1.Marshal(v)
	return b
}

// contextField encodes an EXPLICIT context-specific tagged field, using
// the high-tag-number form above 30.
func contextField(tag int, inner []byte) []byte {
	var header []byte
	if tag < 31 {
		header = []byte{0xa0 | byte(tag)}
	} else {
		header = []byte{0xbf}
		var enc []byte
		for n := tag; ; n >>= 7 {
			enc = append([]byte{byte(n & 0x7f)}, enc...)
			if n < 0x80 {
				break
			}
		}
		for i := 0; i < len(enc)-1; i++ {
			enc[i] |= 0x80
		}
		header = append(header, enc...)
	}
	return append(header, append(derLength(len(inner)), inner...)...)
}

type field struct {
	tag   int
	value []byte // DER of the field's value, without the explicit tag
}

func authorizationList(fields ...field) []byte {
	var parts [][]byte
	for _, f := range fields {
		parts = append(parts, contextField(f.tag, f.value))
	}
	return sequence(parts...)
}

func rootOfTrustDER(key []byte, locked bool, state int) []byte {
	return sequence(octets(key), boolean(locked), enumerated(state))
}

func applicationIDDER(pkg string, version int64, digests ...[]byte) []byte {
	var signatures [][]byte
	for _, d := range digests {
		signatures = append(signatures, octets(d))
	}
	return sequence(
		setOf(sequence(octets([]byte(pkg)), integer64(version))),
		setOf(signatures...),
	)
}

type keyDesc struct {
	attestationVersion int
	attestationLevel   int
	keyMintVersion     int
	keyMintLevel       int
	challenge          []byte
	uniqueID           []byte
	software           []field
	hardware           []field
}

func (k keyDesc) encode() []byte {
	return sequence(
		integer(k.attestationVersion),
		enumerated(k.attestationLevel),
		integer(k.keyMintVersion),
		enumerated(k.keyMintLevel),
		octets(k.challenge),
		octets(k.uniqueID),
		authorizationList(k.software...),
		authorizationList(k.hardware...),
	)
}

var testBootKey = bytes.Repeat([]byte{0x42}, 32)

func goodDescription(challenge []byte) keyDesc {
	return keyDesc{
		attestationVersion: 200,
		attestationLevel:   securityTrustedEnvironment,
		keyMintVersion:     300,
		keyMintLevel:       securityTrustedEnvironment,
		challenge:          challenge,
		uniqueID:           []byte{},
		hardware: []field{
			{authPurpose, setOf(integer(purposeSign))},
			{authOrigin, integer(originCreated)},
			{authRootOfTrust, rootOfTrustDER(testBootKey, true, bootSelfSigned)},
		},
	}
}

func setField(fields []field, tag int, value []byte) []field {
	for i := range fields {
		if fields[i].tag == tag {
			fields[i].value = value
			return fields
		}
	}
	return append(fields, field{tag, value})
}

func removeField(fields []field, tag int) []field {
	var out []field
	for _, f := range fields {
		if f.tag != tag {
			out = append(out, f)
		}
	}
	return out
}

type fixture struct {
	root   *testCA
	inter  *testCA
	key    *ecdsa.PrivateKey
	chain  []*x509.Certificate
	policy Policy
}

func newFixture(t *testing.T, kd keyDesc) fixture {
	t.Helper()
	root := newTestCA(t, nil, "Attestation Root", nil)
	inter := newTestCA(t, root, "Attestation Intermediate", nil)
	key := testKey(t)
	leaf := newLeaf(t, inter, key.Public(), kd.encode())
	return fixture{
		root: root, inter: inter, key: key,
		chain:  []*x509.Certificate{leaf, inter.cert, root.cert},
		policy: Policy{Roots: []*x509.Certificate{root.cert}, VerifiedBootKeys: []string{hex.EncodeToString(testBootKey)}},
	}
}

// reissue returns another self-signed certificate for root's subject and
// key. Devices keep the attestation chain from the factory, which can end
// in an older certificate for the same root key, as Google's RSA root was
// reissued with the same key.
func reissue(t *testing.T, root *testCA, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: testSerial(t), Subject: root.cert.Subject,
		NotBefore: notBefore, NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, root.key.Public(), root.key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestVerifyValid(t *testing.T) {
	challenge := sha256.Sum256([]byte("one-time code"))
	f := newFixture(t, goodDescription(challenge[:]))
	res, err := Verify(f.chain, f.key.Public(), challenge[:], f.policy, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if res.SecurityLevel != "TrustedEnvironment" || res.VerifiedBootState != "SelfSigned" ||
		!res.DeviceLocked || res.VerifiedBootKey != hex.EncodeToString(testBootKey) ||
		res.AttestationVersion != 200 {
		t.Errorf("result %+v", res)
	}
}

func TestVerifyPolicy(t *testing.T) {
	challenge := []byte("expected challenge")
	appDigest := sha256.Sum256([]byte("app signing certificate"))
	otherDigest := sha256.Sum256([]byte("another app signing certificate"))
	cases := []struct {
		name   string
		want   string
		change func(*keyDesc, *Policy)
	}{
		{"StrongBox required but TEE", "StrongBox is required", func(_ *keyDesc, p *Policy) { p.RequireStrongBox = true }},
		{"software attestation level", "TEE or StrongBox", func(k *keyDesc, _ *Policy) { k.attestationLevel = securitySoftware }},
		{"software KeyMint level", "TEE or StrongBox", func(k *keyDesc, _ *Policy) { k.keyMintLevel = securitySoftware }},
		{"unknown attestation level", "TEE or StrongBox", func(k *keyDesc, _ *Policy) { k.attestationLevel = 99 }},
		{"unknown KeyMint level", "TEE or StrongBox", func(k *keyDesc, _ *Policy) { k.keyMintLevel = 3 }},
		{"wrong challenge", "challenge", func(k *keyDesc, _ *Policy) { k.challenge = []byte("old challenge") }},
		{"imported origin", "not GENERATED", func(k *keyDesc, _ *Policy) {
			k.hardware = setField(k.hardware, authOrigin, integer(1))
		}},
		{"missing origin", "origin is missing", func(k *keyDesc, _ *Policy) {
			k.hardware = removeField(k.hardware, authOrigin)
		}},
		{"no SIGN purpose, DECRYPT instead", "includes DECRYPT", func(k *keyDesc, _ *Policy) {
			k.hardware = setField(k.hardware, authPurpose, setOf(integer(1)))
		}},
		{"missing purpose", "purpose is missing", func(k *keyDesc, _ *Policy) {
			k.hardware = removeField(k.hardware, authPurpose)
		}},
		{"unlocked", "not locked", func(k *keyDesc, _ *Policy) {
			k.hardware = setField(k.hardware, authRootOfTrust, rootOfTrustDER(testBootKey, false, bootSelfSigned))
		}},
		{"unverified boot", "not Verified or SelfSigned", func(k *keyDesc, _ *Policy) {
			k.hardware = setField(k.hardware, authRootOfTrust, rootOfTrustDER(testBootKey, true, bootUnverified))
		}},
		{"boot key not pinned", "is not pinned", func(_ *keyDesc, p *Policy) {
			p.VerifiedBootKeys = []string{hex.EncodeToString(bytes.Repeat([]byte{0x24}, 32))}
		}},
		{"SelfSigned without pinned keys", "is not pinned", func(_ *keyDesc, p *Policy) {
			p.VerifiedBootKeys = nil
		}},
		{"app package match but digest mismatch", "no pinned signing certificate", func(k *keyDesc, p *Policy) {
			k.software = setField(k.software, authAttestationApplication,
				octets(applicationIDDER("org.example.eapenroll", 1, appDigest[:])))
			p.AppPackage = "org.example.eapenroll"
			p.AppSigningCerts = []string{hex.EncodeToString(otherDigest[:])}
		}},
		{"app package mismatch", "does not contain package", func(k *keyDesc, p *Policy) {
			k.software = setField(k.software, authAttestationApplication,
				octets(applicationIDDER("org.example.eapenroll", 1, appDigest[:])))
			p.AppPackage = "org.example.other"
			p.AppSigningCerts = []string{hex.EncodeToString(appDigest[:])}
		}},
		{"app ID missing", "application ID is missing", func(_ *keyDesc, p *Policy) {
			p.AppPackage = "org.example.eapenroll"
			p.AppSigningCerts = []string{hex.EncodeToString(appDigest[:])}
		}},
		// A second copy of a field mustn't replace the first.
		{"duplicate origin", "field 702 appears twice", func(k *keyDesc, _ *Policy) {
			k.hardware = setField(k.hardware, authOrigin, integer(1))
			k.hardware = append(k.hardware, field{authOrigin, integer(originCreated)})
		}},
		{"primitive purpose SET", "not a SET OF INTEGER", func(k *keyDesc, _ *Policy) {
			k.hardware = setField(k.hardware, authPurpose, tlv(0x11, integer(purposeSign)))
		}},
		{"app IDs differ", "application IDs differ", func(k *keyDesc, p *Policy) {
			k.software = setField(k.software, authAttestationApplication,
				octets(applicationIDDER("org.example.eapenroll", 1, appDigest[:])))
			k.hardware = setField(k.hardware, authAttestationApplication,
				octets(applicationIDDER("org.example.other", 1, otherDigest[:])))
			p.AppPackage = "org.example.eapenroll"
			p.AppSigningCerts = []string{hex.EncodeToString(appDigest[:])}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kd := goodDescription(challenge)
			policy := Policy{VerifiedBootKeys: []string{hex.EncodeToString(testBootKey)}}
			tc.change(&kd, &policy)
			f := newFixture(t, kd)
			policy.Roots = f.policy.Roots
			_, err := Verify(f.chain, f.key.Public(), challenge, policy, nil, time.Now())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want %q", err, tc.want)
			}
		})
	}

	// StrongBox end to end, and an application ID in hardwareEnforced.
	t.Run("StrongBox and app match", func(t *testing.T) {
		kd := goodDescription(challenge)
		kd.attestationLevel = securityStrongBox
		kd.keyMintLevel = securityStrongBox
		kd.hardware = setField(kd.hardware, authAttestationApplication,
			octets(applicationIDDER("org.example.eapenroll", 1, appDigest[:])))
		f := newFixture(t, kd)
		f.policy.RequireStrongBox = true
		f.policy.AppPackage = "org.example.eapenroll"
		f.policy.AppSigningCerts = []string{strings.ToUpper(hex.EncodeToString(appDigest[:]))}
		res, err := Verify(f.chain, f.key.Public(), challenge, f.policy, nil, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if res.SecurityLevel != "StrongBox" {
			t.Errorf("security level %q", res.SecurityLevel)
		}
	})

	// A version code with versionCodeMajor set needs more than 32 bits,
	// also on a 32-bit server.
	t.Run("64-bit app version", func(t *testing.T) {
		kd := goodDescription(challenge)
		kd.software = setField(kd.software, authAttestationApplication,
			octets(applicationIDDER("org.example.eapenroll", 1<<32|1, appDigest[:])))
		f := newFixture(t, kd)
		f.policy.AppPackage = "org.example.eapenroll"
		f.policy.AppSigningCerts = []string{hex.EncodeToString(appDigest[:])}
		if _, err := Verify(f.chain, f.key.Public(), challenge, f.policy, nil, time.Now()); err != nil {
			t.Error(err)
		}
	})

	// The same application ID in both lists is fine.
	t.Run("app ID in both lists", func(t *testing.T) {
		kd := goodDescription(challenge)
		app := octets(applicationIDDER("org.example.eapenroll", 1, appDigest[:]))
		kd.software = setField(kd.software, authAttestationApplication, app)
		kd.hardware = setField(kd.hardware, authAttestationApplication, app)
		f := newFixture(t, kd)
		f.policy.AppPackage = "org.example.eapenroll"
		f.policy.AppSigningCerts = []string{hex.EncodeToString(appDigest[:])}
		if _, err := Verify(f.chain, f.key.Public(), challenge, f.policy, nil, time.Now()); err != nil {
			t.Error(err)
		}
	})

	// Pinned boot key, case-insensitive.
	t.Run("pinned boot key", func(t *testing.T) {
		f := newFixture(t, goodDescription(challenge))
		f.policy.VerifiedBootKeys = []string{strings.ToUpper(hex.EncodeToString(testBootKey))}
		if _, err := Verify(f.chain, f.key.Public(), challenge, f.policy, nil, time.Now()); err != nil {
			t.Error(err)
		}
	})

	// Verified boot passes whether or not keys are pinned: the list is
	// only for SelfSigned.
	for name, keys := range map[string][]string{
		"none":  nil,
		"other": {hex.EncodeToString(bytes.Repeat([]byte{0x24}, 32))},
	} {
		t.Run("Verified boot, pinned keys "+name, func(t *testing.T) {
			kd := goodDescription(challenge)
			kd.hardware = setField(kd.hardware, authRootOfTrust, rootOfTrustDER(testBootKey, true, bootVerified))
			f := newFixture(t, kd)
			f.policy.VerifiedBootKeys = keys
			res, err := Verify(f.chain, f.key.Public(), challenge, f.policy, nil, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if res.VerifiedBootState != "Verified" {
				t.Errorf("boot state %q", res.VerifiedBootState)
			}
		})
	}
}

// The hardware-enforced purposes must be a non-empty subset of
// {SIGN, VERIFY} including SIGN. Verify is the one check behind both
// the EC device-key and the ML-DSA-key attestation paths in the enroll
// service, so the cases below cover both through it.
func TestVerifyPurposes(t *testing.T) {
	challenge := []byte("challenge")
	withPurposes := func(purposes ...int) keyDesc {
		kd := goodDescription(challenge)
		var parts [][]byte
		for _, p := range purposes {
			parts = append(parts, integer(p))
		}
		kd.hardware = setField(kd.hardware, authPurpose, setOf(parts...))
		return kd
	}
	for _, purposes := range [][]int{{purposeSign}, {purposeSign, purposeVerify}, {purposeVerify, purposeSign}} {
		f := newFixture(t, withPurposes(purposes...))
		if _, err := Verify(f.chain, f.key.Public(), challenge, f.policy, nil, time.Now()); err != nil {
			t.Errorf("purposes %v refused: %v", purposes, err)
		}
	}
	refused := map[string]struct {
		purposes []int
		want     string
	}{
		"VERIFY only":          {[]int{purposeVerify}, "does not include SIGN"},
		"empty":                {nil, "purpose is empty"},
		"ENCRYPT only":         {[]int{0}, "includes ENCRYPT"},
		"DECRYPT only":         {[]int{1}, "includes DECRYPT"},
		"SIGN and ENCRYPT":     {[]int{purposeSign, 0}, "includes ENCRYPT"},
		"SIGN and DECRYPT":     {[]int{purposeSign, 1}, "includes DECRYPT"},
		"SIGN and WRAP_KEY":    {[]int{purposeSign, 5}, "includes WRAP_KEY"},
		"SIGN and AGREE_KEY":   {[]int{purposeSign, 6}, "includes AGREE_KEY"},
		"SIGN and ATTEST_KEY":  {[]int{purposeSign, 7}, "includes ATTEST_KEY"},
		"SIGN and purpose 4":   {[]int{purposeSign, 4}, "includes unknown 4"},
		"SIGN and purpose 99":  {[]int{purposeSign, 99}, "includes unknown 99"},
		"VERIFY and AGREE_KEY": {[]int{purposeVerify, 6}, "includes AGREE_KEY"},
	}
	for name, tc := range refused {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, withPurposes(tc.purposes...))
			_, err := Verify(f.chain, f.key.Public(), challenge, f.policy, nil, time.Now())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("purposes %v: error %v, want %q", tc.purposes, err, tc.want)
			}
		})
	}

	// The same refusal for a key whose public key is ML-DSA: the leaf
	// attests an ML-DSA key, signed here by the fixture intermediate.
	t.Run("ML-DSA key with ENCRYPT purpose", func(t *testing.T) {
		f := newFixture(t, withPurposes(purposeSign, 0))
		attKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			t.Fatal(err)
		}
		leaf := newLeaf(t, f.inter, attKey.Public(), withPurposes(purposeSign, 0).encode())
		chain := []*x509.Certificate{leaf, f.inter.cert, f.root.cert}
		_, err = Verify(chain, attKey.Public(), challenge, f.policy, nil, time.Now())
		if err == nil || !strings.Contains(err.Error(), "includes ENCRYPT") {
			t.Errorf("ML-DSA key attestation: %v, want an ENCRYPT refusal", err)
		}
	})
}

func TestVerifyPatchLevel(t *testing.T) {
	challenge := []byte("challenge")
	// The fixture's certificates are valid around time.Now, so the levels
	// are relative to it. A month-only level counts from the first, so
	// two months back is at most 92 days old and four months back at
	// least 120.
	now := time.Now().UTC()
	const maxAge = 100 * 24 * time.Hour
	ym := func(d time.Time) int { return d.Year()*100 + int(d.Month()) }
	ymd := func(d time.Time) int { return ym(d)*100 + d.Day() }
	cur, twoBack, fourBack := now, now.AddDate(0, -2, 0), now.AddDate(0, -4, 0)
	withLevels := func(os, vendor, boot int) keyDesc {
		kd := goodDescription(challenge)
		kd.hardware = setField(kd.hardware, authOSVersion, integer(160000))
		for _, l := range []struct{ tag, value int }{
			{authOSPatchLevel, os}, {authVendorPatchLevel, vendor}, {authBootPatchLevel, boot},
		} {
			if l.value >= 0 {
				kd.hardware = setField(kd.hardware, l.tag, integer(l.value))
			}
		}
		return kd
	}
	cases := []struct {
		name   string
		kd     keyDesc
		maxAge time.Duration
		want   string // "" for success
	}{
		{"current levels", withLevels(ym(cur), ymd(cur), ymd(cur)), maxAge, ""},
		{"two months back", withLevels(ym(twoBack), ymd(twoBack), ymd(twoBack)), maxAge, ""},
		{"day 00", withLevels(ym(cur), ym(cur)*100, ym(cur)*100), maxAge, ""},
		{"month-only vendor patch level", withLevels(ym(cur), ym(cur), -1), maxAge, ""},
		{"vendor and boot levels optional", withLevels(ym(cur), -1, -1), maxAge, ""},
		{"old OS patch level", withLevels(ym(fourBack), ymd(cur), ymd(cur)), maxAge, "OS patch level"},
		{"old vendor patch level", withLevels(ym(cur), ymd(fourBack), ymd(cur)), maxAge, "vendor patch level"},
		{"old boot patch level", withLevels(ym(cur), ymd(cur), ymd(fourBack)), maxAge, "boot patch level"},
		{"missing OS patch level", withLevels(-1, ymd(cur), ymd(cur)), maxAge, "OS patch level is missing"},
		{"zero OS patch level", withLevels(0, -1, -1), maxAge, "is not YYYYMM or YYYYMMDD"},
		{"invalid month", withLevels(ym(cur)/100*100+13, -1, -1), maxAge, "not a valid date"},
		{"old levels without a maximum age", withLevels(202001, 20200101, 20200101), 0, ""},
		{"no levels without a maximum age", goodDescription(challenge), 0, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, tc.kd)
			f.policy.MaxPatchAge = tc.maxAge
			_, err := Verify(f.chain, f.key.Public(), challenge, f.policy, nil, now)
			if tc.want == "" {
				if err != nil {
					t.Error(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want %q", err, tc.want)
			}
		})
	}

	t.Run("result", func(t *testing.T) {
		f := newFixture(t, withLevels(202611, 20261105, 20261101))
		res, err := Verify(f.chain, f.key.Public(), challenge, f.policy, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		if res.OSVersion != 160000 || res.OSPatchLevel != 202611 ||
			res.VendorPatchLevel != 20261105 || res.BootPatchLevel != 20261101 {
			t.Errorf("result %+v", res)
		}
	})
}

func TestPatchDate(t *testing.T) {
	for level, want := range map[int]string{
		202611:   "2026-11-01",
		20261105: "2026-11-05",
		20261100: "2026-11-01",
		20240229: "2024-02-29",
	} {
		got, err := patchDate(level)
		if err != nil || got.Format(time.DateOnly) != want {
			t.Errorf("patchDate(%d) = %v, %v; want %s", level, got, err, want)
		}
	}
	for _, level := range []int{0, 2026, 202600, 202613, 20261131, 20250229, 2026110, 202611051} {
		if _, err := patchDate(level); err == nil {
			t.Errorf("patchDate(%d) accepted", level)
		}
	}
}

func TestVerifyChain(t *testing.T) {
	challenge := []byte("challenge")

	t.Run("unpinned root", func(t *testing.T) {
		f := newFixture(t, goodDescription(challenge))
		other := newTestCA(t, nil, "Other Root", nil)
		f.policy.Roots = []*x509.Certificate{other.cert}
		if _, err := Verify(f.chain, f.key.Public(), challenge, f.policy, nil, time.Now()); err == nil ||
			!strings.Contains(err.Error(), "pinned root") {
			t.Errorf("error %v", err)
		}
	})

	t.Run("chain ends at a pinned root signed by it", func(t *testing.T) {
		f := newFixture(t, goodDescription(challenge))
		// Drop the root from the chain: the intermediate is signed by the
		// pinned root.
		chain := f.chain[:2]
		if _, err := Verify(chain, f.key.Public(), challenge, f.policy, nil, time.Now()); err != nil {
			t.Error(err)
		}
	})

	t.Run("extension on intermediate", func(t *testing.T) {
		root := newTestCA(t, nil, "Attestation Root", nil)
		inter := newTestCA(t, root, "Attestation Intermediate", []pkix.Extension{{
			Id: oidKeyDescription, Value: goodDescription(challenge).encode(),
		}})
		key := testKey(t)
		leaf := newLeaf(t, inter, key.Public(), goodDescription(challenge).encode())
		chain := []*x509.Certificate{leaf, inter.cert, root.cert}
		_, err := Verify(chain, key.Public(), challenge, Policy{Roots: []*x509.Certificate{root.cert}}, nil, time.Now())
		if err == nil || !strings.Contains(err.Error(), "only the leaf") {
			t.Errorf("error %v", err)
		}
	})

	t.Run("leaf key is not the CSR key", func(t *testing.T) {
		f := newFixture(t, goodDescription(challenge))
		other := testKey(t)
		if _, err := Verify(f.chain, other.Public(), challenge, f.policy, nil, time.Now()); err == nil ||
			!strings.Contains(err.Error(), "does not match the CSR key") {
			t.Errorf("error %v", err)
		}
	})

	t.Run("chain ends in an expired copy of a pinned root", func(t *testing.T) {
		f := newFixture(t, goodDescription(challenge))
		old := reissue(t, f.root, time.Now().Add(-10*24*time.Hour), time.Now().Add(-24*time.Hour))
		chain := []*x509.Certificate{f.chain[0], f.inter.cert, old}
		if _, err := Verify(chain, f.key.Public(), challenge, f.policy, nil, time.Now()); err != nil {
			t.Errorf("chain with an expired copy of the pinned root: %v", err)
		}
		// Anything after the root is ignored.
		other := newTestCA(t, nil, "Other Root", nil)
		chain = []*x509.Certificate{f.chain[0], f.inter.cert, f.root.cert, other.cert}
		if _, err := Verify(chain, f.key.Public(), challenge, f.policy, nil, time.Now()); err != nil {
			t.Errorf("certificates after the root: %v", err)
		}
		// Only the pinned root's own validity counts.
		pinnedOld := Policy{Roots: []*x509.Certificate{old}}
		if _, err := Verify(f.chain, f.key.Public(), challenge, pinnedOld, nil, time.Now()); err == nil ||
			!strings.Contains(err.Error(), "expired") {
			t.Errorf("expired pinned root: %v", err)
		}
		// A certificate with the root's subject but another key is no root.
		impostor := newTestCA(t, nil, f.root.cert.Subject.CommonName, nil)
		chain = []*x509.Certificate{f.chain[0], f.inter.cert, impostor.cert}
		if _, err := Verify(chain, f.key.Public(), challenge, f.policy, nil, time.Now()); err == nil {
			t.Error("chain ending in another key with the root's name accepted")
		}
	})

	t.Run("leaf is a pinned root", func(t *testing.T) {
		f := newFixture(t, goodDescription(challenge))
		if _, err := Verify(f.chain[2:], f.key.Public(), challenge, f.policy, nil, time.Now()); err == nil {
			t.Error("root as leaf accepted")
		}
	})

	t.Run("broken link", func(t *testing.T) {
		f := newFixture(t, goodDescription(challenge))
		other := newTestCA(t, f.root, "Other Intermediate", nil)
		chain := []*x509.Certificate{f.chain[0], other.cert, f.root.cert}
		if _, err := Verify(chain, f.key.Public(), challenge, f.policy, nil, time.Now()); err == nil ||
			!strings.Contains(err.Error(), "not signed by certificate") {
			t.Errorf("error %v", err)
		}
	})

	t.Run("expired intermediate or root", func(t *testing.T) {
		f := newFixture(t, goodDescription(challenge))
		if _, err := Verify(f.chain, f.key.Public(), challenge, f.policy, nil, time.Now().Add(72*time.Hour)); err == nil ||
			!strings.Contains(err.Error(), "expired") {
			t.Errorf("error %v", err)
		}
	})

	t.Run("SHA-1 in the chain", func(t *testing.T) {
		challenge := []byte("challenge")
		rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		rootTmpl := &x509.Certificate{
			SerialNumber: testSerial(t), Subject: pkix.Name{CommonName: "RSA Root"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, SignatureAlgorithm: x509.SHA256WithRSA,
		}
		der, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootKey.Public(), rootKey)
		if err != nil {
			t.Fatal(err)
		}
		root, _ := x509.ParseCertificate(der)
		interKey := testKey(t)
		interTmpl := &x509.Certificate{
			SerialNumber: testSerial(t), Subject: pkix.Name{CommonName: "SHA-1 Intermediate"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, SignatureAlgorithm: x509.SHA1WithRSA,
		}
		der, err = x509.CreateCertificate(rand.Reader, interTmpl, root, interKey.Public(), rootKey)
		if err != nil {
			t.Skipf("this Go can't create SHA-1 certificates: %v", err)
		}
		inter, _ := x509.ParseCertificate(der)
		key := testKey(t)
		leaf := newLeaf(t, &testCA{cert: inter, key: interKey}, key.Public(), goodDescription(challenge).encode())
		_, err = Verify([]*x509.Certificate{leaf, inter, root}, key.Public(), challenge,
			Policy{Roots: []*x509.Certificate{root}}, nil, time.Now())
		if err == nil || !strings.Contains(err.Error(), "SHA1") {
			t.Errorf("SHA-1 signed intermediate: %v", err)
		}
	})

	t.Run("too many certificates", func(t *testing.T) {
		f := newFixture(t, goodDescription(challenge))
		for len(f.chain) <= maxChainLength {
			f.chain = append(f.chain, f.root.cert)
		}
		if _, err := Verify(f.chain, f.key.Public(), challenge, f.policy, nil, time.Now()); err == nil ||
			!strings.Contains(err.Error(), "expected 1..") {
			t.Errorf("error %v", err)
		}
	})
}

func TestVerifyRevocation(t *testing.T) {
	challenge := []byte("challenge")
	now := time.Now()
	status := func(entries map[string]string, loaded bool, fetched time.Time) *StatusList {
		return &StatusList{
			url:     "https://android.googleapis.com/attestation/status",
			entries: entries, loaded: loaded, fetched: fetched,
		}
	}

	for _, tc := range []struct {
		name   string
		serial func(fixture) string
	}{
		{"leaf", func(f fixture) string { return f.chain[0].SerialNumber.Text(16) }},
		{"intermediate", func(f fixture) string { return f.chain[1].SerialNumber.Text(16) }},
	} {
		t.Run("revoked "+tc.name, func(t *testing.T) {
			f := newFixture(t, goodDescription(challenge))
			entries := map[string]string{tc.serial(f): "REVOKED"}
			_, err := Verify(f.chain, f.key.Public(), challenge, f.policy, status(entries, true, now), now)
			if err == nil || !strings.Contains(err.Error(), "is revoked") {
				t.Errorf("error %v", err)
			}
		})
	}

	// The root counts too: the pinned one whether or not the chain
	// includes it, and the chain's older copy of it.
	t.Run("revoked root", func(t *testing.T) {
		f := newFixture(t, goodDescription(challenge))
		entries := map[string]string{f.root.cert.SerialNumber.Text(16): "REVOKED"}
		for name, chain := range map[string][]*x509.Certificate{"with root": f.chain, "without root": f.chain[:2]} {
			_, err := Verify(chain, f.key.Public(), challenge, f.policy, status(entries, true, now), now)
			if err == nil || !strings.Contains(err.Error(), "is revoked") {
				t.Errorf("%s: error %v", name, err)
			}
		}
		// Not listed: accepted.
		if _, err := Verify(f.chain, f.key.Public(), challenge, f.policy, status(map[string]string{"1": "REVOKED"}, true, now), now); err != nil {
			t.Errorf("unlisted root: %v", err)
		}
	})
	t.Run("revoked copy of the root", func(t *testing.T) {
		f := newFixture(t, goodDescription(challenge))
		old := reissue(t, f.root, now.Add(-10*24*time.Hour), now.Add(-24*time.Hour))
		entries := map[string]string{old.SerialNumber.Text(16): "SUSPENDED"}
		chain := []*x509.Certificate{f.chain[0], f.inter.cert, old}
		_, err := Verify(chain, f.key.Public(), challenge, f.policy, status(entries, true, now), now)
		if err == nil || !strings.Contains(err.Error(), "is suspended") {
			t.Errorf("error %v", err)
		}
	})

	t.Run("suspended leaf", func(t *testing.T) {
		f := newFixture(t, goodDescription(challenge))
		entries := map[string]string{f.chain[0].SerialNumber.Text(16): "SUSPENDED"}
		_, err := Verify(f.chain, f.key.Public(), challenge, f.policy, status(entries, true, now), now)
		if err == nil || !strings.Contains(err.Error(), "is suspended") {
			t.Errorf("error %v", err)
		}
	})

	t.Run("missing list", func(t *testing.T) {
		f := newFixture(t, goodDescription(challenge))
		_, err := Verify(f.chain, f.key.Public(), challenge, f.policy, status(nil, false, time.Time{}), now)
		if !errors.Is(err, ErrStatusUnavailable) {
			t.Errorf("error %v", err)
		}
	})

	t.Run("stale list", func(t *testing.T) {
		f := newFixture(t, goodDescription(challenge))
		_, err := Verify(f.chain, f.key.Public(), challenge, f.policy, status(nil, true, now.Add(-8*24*time.Hour)), now)
		if !errors.Is(err, ErrStatusUnavailable) {
			t.Errorf("error %v", err)
		}
	})
}

// Issuers above the leaf's issuer must not say they can't issue; the
// leaf's issuer may be an end-entity certificate, as factory attestation
// (batch) key certificates are.
func TestVerifyCAConstraints(t *testing.T) {
	challenge := []byte("challenge")
	endEntity := func(c *x509.Certificate) {
		c.IsCA, c.KeyUsage = false, x509.KeyUsageDigitalSignature
	}
	noFlags := func(c *x509.Certificate) {
		c.BasicConstraintsValid, c.IsCA, c.KeyUsage = false, false, 0
	}
	pathLenZero := func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = 0, true }
	verify := func(t *testing.T, root *testCA, issuers ...*testCA) error {
		t.Helper()
		f := newFixture(t, goodDescription(challenge))
		chain := []*x509.Certificate{newLeaf(t, issuers[0], f.key.Public(), goodDescription(challenge).encode())}
		for _, ca := range issuers {
			chain = append(chain, ca.cert)
		}
		chain = append(chain, root.cert)
		p := f.policy
		p.Roots = []*x509.Certificate{root.cert}
		_, err := Verify(chain, f.key.Public(), challenge, p, nil, time.Now())
		return err
	}

	t.Run("end-entity leaf issuer", func(t *testing.T) {
		root := newTestCA(t, nil, "Root", nil)
		batch := newTestCAWith(t, root, "Batch", endEntity)
		if err := verify(t, root, batch); err != nil {
			t.Error(err)
		}
	})
	t.Run("no flags above the leaf issuer", func(t *testing.T) {
		root := newTestCA(t, nil, "Root", nil)
		inter := newTestCAWith(t, root, "Intermediate", noFlags)
		batch := newTestCAWith(t, inter, "Batch", endEntity)
		if err := verify(t, root, batch, inter); err != nil {
			t.Error(err)
		}
	})
	t.Run("intermediate path length zero", func(t *testing.T) {
		root := newTestCA(t, nil, "Root", nil)
		inter := newTestCAWith(t, root, "Intermediate", pathLenZero)
		if err := verify(t, root, inter); err != nil {
			t.Error(err)
		}
	})
	t.Run("intermediate path length zero above end-entity batch key", func(t *testing.T) {
		root := newTestCA(t, nil, "Root", nil)
		inter := newTestCAWith(t, root, "Intermediate", pathLenZero)
		batch := newTestCAWith(t, inter, "Batch", endEntity)
		if err := verify(t, root, batch, inter); err != nil {
			t.Error(err)
		}
	})
	t.Run("path length zero above CA intermediate and end-entity batch key", func(t *testing.T) {
		root := newTestCA(t, nil, "Root", nil)
		top := newTestCAWith(t, root, "Top", pathLenZero)
		inter := newTestCA(t, top, "Intermediate", nil)
		batch := newTestCAWith(t, inter, "Batch", endEntity)
		if err := verify(t, root, batch, inter, top); err == nil || !strings.Contains(err.Error(), "allows 0 intermediates below it") {
			t.Errorf("error %v", err)
		}
	})
	for _, tc := range []struct {
		name, want string
		change     func(*x509.Certificate)
	}{
		{"CA:FALSE above the leaf issuer", "is not a CA", endEntity},
		{"key usage without certificate signing above the leaf issuer", "key usage", func(c *x509.Certificate) {
			c.BasicConstraintsValid, c.IsCA, c.KeyUsage = false, false, x509.KeyUsageDigitalSignature
		}},
		{"path length exceeded", "allows 0 intermediates below it", pathLenZero},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := newTestCA(t, nil, "Root", nil)
			inter := newTestCAWith(t, root, "Intermediate", tc.change)
			batch := newTestCA(t, inter, "Batch", nil)
			if err := verify(t, root, batch, inter); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v", err)
			}
		})
	}
	t.Run("pinned root path length exceeded", func(t *testing.T) {
		root := newTestCAWith(t, nil, "Root", pathLenZero)
		inter := newTestCA(t, root, "Intermediate", nil)
		if err := verify(t, root, inter); err == nil || !strings.Contains(err.Error(), "pinned root") {
			t.Errorf("error %v", err)
		}
	})
}

// TestParseAuthorizationListEncoding checks what DER requires of the list
// itself and its explicitly tagged fields.
func TestParseAuthorizationListEncoding(t *testing.T) {
	origin := contextField(authOrigin, integer(originCreated))
	for name, der := range map[string][]byte{
		"primitive SEQUENCE":       tlv(0x10, origin),
		"primitive field":          sequence(tlv(0x81, integer(1))),
		"not a context element":    sequence(origin, integer(1)),
		"field twice":              sequence(origin, origin),
		"field twice, other value": sequence(origin, contextField(authOrigin, integer(1))),
	} {
		var raw asn1.RawValue
		if _, err := asn1.Unmarshal(der, &raw); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := parseAuthorizationList(raw); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(sequence(origin), &raw); err != nil {
		t.Fatal(err)
	}
	if fields, err := parseAuthorizationList(raw); err != nil || len(fields) != 1 {
		t.Errorf("good list: %v %v", fields, err)
	}
}

// A chain whose leaf is signed by an ML-DSA attestation key, which KeyMint
// v5 allows, verifies.
func TestVerifyMLDSASignedLeaf(t *testing.T) {
	challenge := sha256.Sum256([]byte("one-time code"))
	for _, params := range []mldsa.Parameters{mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			f := newFixture(t, goodDescription(challenge[:]))
			attKey, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			tmpl := &x509.Certificate{
				SerialNumber: testSerial(t), Subject: pkix.Name{CommonName: "Attestation Key"},
				NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
				BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, f.inter.cert, attKey.Public(), f.inter.key)
			if err != nil {
				t.Fatal(err)
			}
			attCert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			leafTmpl := &x509.Certificate{
				SerialNumber: testSerial(t), Subject: pkix.Name{CommonName: "Android key attestation"},
				NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
				ExtraExtensions: []pkix.Extension{{Id: oidKeyDescription, Value: goodDescription(challenge[:]).encode()}},
			}
			der, err = x509.CreateCertificate(rand.Reader, leafTmpl, attCert, f.key.Public(), attKey)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			chain := []*x509.Certificate{leaf, attCert, f.inter.cert, f.root.cert}
			if _, err := Verify(chain, f.key.Public(), challenge[:], f.policy, nil, time.Now()); err != nil {
				t.Errorf("%v-signed leaf: %v", params, err)
			}
		})
	}
}
