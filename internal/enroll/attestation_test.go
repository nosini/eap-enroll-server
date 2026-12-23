// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package enroll

import (
	"bytes"
	"crypto"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

var testAttestationOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}

func attLength(n int) []byte {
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

func attTLV(first byte, content []byte) []byte {
	return append([]byte{first}, append(attLength(len(content)), content...)...)
}

func attSequence(parts ...[]byte) []byte {
	return attTLV(0x30, bytes.Join(parts, nil))
}

func attSet(parts ...[]byte) []byte {
	return attTLV(0x31, bytes.Join(parts, nil))
}

func attOctets(b []byte) []byte {
	return attTLV(0x04, b)
}

func attInteger(n int) []byte {
	b, _ := asn1.Marshal(n)
	return b
}

func attEnumerated(n int) []byte {
	b, _ := asn1.Marshal(asn1.Enumerated(n))
	return b
}

func attBoolean(v bool) []byte {
	b, _ := asn1.Marshal(v)
	return b
}

// attContextField encodes an EXPLICIT context-specific tagged field with
// the high-tag-number form for tags above 30.
func attContextField(tag int, inner []byte) []byte {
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
	return append(header, append(attLength(len(inner)), inner...)...)
}

type attField struct {
	tag   int
	value []byte
}

func attAuthorizationList(fields ...attField) []byte {
	var parts [][]byte
	for _, f := range fields {
		parts = append(parts, attContextField(f.tag, f.value))
	}
	return attSequence(parts...)
}

// The app the test attestations name, and its signing certificate digest.
const testAppPackage = "org.example.eapenroll"

var testAppDigest = bytes.Repeat([]byte{0xab}, 32)

// testBootKey is the pinned SelfSigned verified-boot key.
var testBootKey = bytes.Repeat([]byte{0x5a}, 32)

// attKeyDescription builds a valid TEE key description: generated, SIGN,
// locked, SelfSigned verified boot with the pinned key, this month's
// patch levels, for the test app.
func attKeyDescription(challenge []byte) []byte {
	return attKeyDescriptionFor(challenge, testAppPackage)
}

// attKeyDescriptionFor is attKeyDescription naming another app package.
func attKeyDescriptionFor(challenge []byte, appPackage string) []byte {
	return attKeyDescriptionWith(challenge, appPackage, 1, testBootKey, 1)
}

// attKeyDescriptionWith is attKeyDescription with a given app package,
// security level (both; 1 TEE, 2 StrongBox), verified-boot key and boot
// state (0 Verified, 1 SelfSigned).
func attKeyDescriptionWith(challenge []byte, appPackage string, level int, bootKey []byte, bootState int) []byte {
	return attKeyDescriptionApp(challenge, attAppID(appPackage, 1), level, bootKey, bootState)
}

// attAppID is an AttestationApplicationId naming one package version,
// signed with the test app's certificate.
func attAppID(appPackage string, version int) []byte {
	return attSequence(
		attSet(attSequence(attOctets([]byte(appPackage)), attInteger(version))),
		attSet(attOctets(testAppDigest)),
	)
}

// attKeyDescriptionApp is attKeyDescriptionWith with a given
// AttestationApplicationId.
func attKeyDescriptionApp(challenge, appID []byte, level int, bootKey []byte, bootState int) []byte {
	rootOfTrust := attSequence(attOctets(bootKey), attBoolean(true), attEnumerated(bootState))
	now := time.Now().UTC()
	patchMonth := now.Year()*100 + int(now.Month())
	hardware := attAuthorizationList(
		attField{1, attSet(attInteger(2))},
		attField{702, attInteger(0)},
		attField{704, rootOfTrust},
		attField{705, attInteger(160000)},
		attField{706, attInteger(patchMonth)},
		attField{718, attInteger(patchMonth*100 + 1)},
		attField{719, attInteger(patchMonth*100 + 1)},
	)
	software := attAuthorizationList(attField{709, attOctets(appID)})
	return attSequence(
		attInteger(200),
		attEnumerated(level),
		attInteger(300),
		attEnumerated(level),
		attOctets(challenge),
		attOctets(nil),
		software,
		hardware,
	)
}

// attestationHeader returns the Key-Attestation header for key: the leaf
// first, then the intermediate and the pinned root.
func attestationHeader(t testing.TB, root, inter *ca, key crypto.Signer, challenge []byte) string {
	t.Helper()
	return attestationHeaderFor(t, root, inter, key, attKeyDescription(challenge))
}

// attestationHeaderFor is attestationHeader with a given key description.
func attestationHeaderFor(t testing.TB, root, inter *ca, key crypto.Signer, description []byte) string {
	t.Helper()
	leaf := issue(t, inter, &x509.Certificate{
		Subject: pkix.Name{CommonName: "Android key attestation"},
		ExtraExtensions: []pkix.Extension{{
			Id: testAttestationOID, Value: description,
		}},
	}, key.Public())
	raw := append(append(append([]byte{}, leaf.Raw...), inter.cert.Raw...), root.cert.Raw...)
	return base64.StdEncoding.EncodeToString(raw)
}

// newAttestationEnv runs the service with key attestation. The tests
// can't fetch a revocation list, so the service runs without one unless
// keepStatus is set; the attest package tests the list itself.
func newAttestationEnv(t *testing.T, keepStatus bool) (*env, *ca, *ca) {
	t.Helper()
	var root, inter *ca
	e := newEnvWith(t, func(cfg map[string]any, dir string) {
		root, inter = attestationConfig(t, cfg, dir)
	})
	if !keepStatus {
		e.svc.attestStatus = nil
	}
	return e, root, inter
}

func attestationConfig(t *testing.T, cfg map[string]any, dir string) (*ca, *ca) {
	t.Helper()
	root := newRoot(t, "Attestation Root")
	inter := root.intermediate(t, "Attestation Intermediate")
	cfg["key_attestation"] = map[string]any{
		"roots_file":         writeFile(t, dir, "att-roots.pem", pemCert(root.cert)),
		"status_url":         "https://status.example.org/attestation/status",
		"app_package":        testAppPackage,
		"app_signing_certs":  []string{hex.EncodeToString(testAppDigest)},
		"verified_boot_keys": []string{hex.EncodeToString(testBootKey)},
		"max_patch_age":      "2160h",
	}
	return root, inter
}

// postAttested is post with a Key-Attestation header.
func (e *env) postAttested(client *http.Client, path, bearer string, body []byte, header string) result {
	e.t.Helper()
	e.advance(time.Duration(float64(time.Second) / postRate))
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+estPrefix+path, bytes.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/pkcs10")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	req.Header.Set("Key-Attestation", header)
	return e.do(client, req)
}

func TestAttestationEnroll(t *testing.T) {
	e, root, inter := newAttestationEnv(t, false)
	if p := e.svc.attestation; p.MaxPatchAge != 2160*time.Hour || len(p.VerifiedBootKeys) != 1 {
		t.Fatalf("attestation policy %+v", p)
	}
	code := e.code("alice", "Phone")
	key := newKey(t, elliptic.P256())
	challenge := sha256.Sum256([]byte(code))
	header := attestationHeader(t, root, inter, key, challenge[:])
	now := time.Now().UTC()
	patchMonth := now.Year()*100 + int(now.Month())

	r := e.postAttested(e.client(nil), "device/simpleenroll", code, csrBody(t, key, "x"), header)
	if r.status != 200 {
		t.Fatalf("attested enroll: %d %s", r.status, r.body)
	}
	for _, want := range []string{
		`"attestation_security_level":"TrustedEnvironment"`,
		`"attestation_verified_boot_state":"SelfSigned"`,
		`"attestation_device_locked":true`,
		`"attestation_version":200`,
		`"attestation_os_version":160000`,
		fmt.Sprintf(`"attestation_os_patch_level":%d`, patchMonth),
		fmt.Sprintf(`"attestation_vendor_patch_level":%d`, patchMonth*100+1),
		fmt.Sprintf(`"attestation_boot_patch_level":%d`, patchMonth*100+1),
	} {
		if !strings.Contains(e.logs.String(), want) {
			t.Errorf("log lacks %s", want)
		}
	}
}

func TestAttestationDoesNotConsumeCode(t *testing.T) {
	e, root, inter := newAttestationEnv(t, false)
	c := e.client(nil)

	// Missing header: 400, and the code is still usable.
	code := e.code("alice", "Phone")
	key := newKey(t, elliptic.P256())
	r := e.post(c, "device/simpleenroll", code, csrBody(t, key, "x"))
	if r.status != 400 || !strings.Contains(r.body, "key attestation") {
		t.Fatalf("missing attestation: %d %s", r.status, r.body)
	}
	if re := r.header.Get("Enroll-Error"); re != "bad_attestation" {
		t.Errorf("missing attestation: Enroll-Error %q, want bad_attestation", re)
	}
	challenge := sha256.Sum256([]byte(code))
	if r := e.postAttested(c, "device/simpleenroll", code, csrBody(t, key, "x"),
		attestationHeader(t, root, inter, key, challenge[:])); r.status != 200 {
		t.Errorf("code after missing attestation: %d %s", r.status, r.body)
	}

	// Refused attestation: 403, and the code is still usable.
	code = e.code("alice", "Phone 2")
	key = newKey(t, elliptic.P256())
	wrong := sha256.Sum256([]byte("wrong challenge"))
	r = e.postAttested(c, "device/simpleenroll", code, csrBody(t, key, "x"),
		attestationHeader(t, root, inter, key, wrong[:]))
	if r.status != 403 || !strings.Contains(r.body, "key attestation refused") {
		t.Fatalf("refused attestation: %d %s", r.status, r.body)
	}
	if re := r.header.Get("Enroll-Error"); re != "attestation_refused" {
		t.Errorf("refused attestation: Enroll-Error %q, want attestation_refused", re)
	}
	challenge = sha256.Sum256([]byte(code))
	if r := e.postAttested(c, "device/simpleenroll", code, csrBody(t, key, "x"),
		attestationHeader(t, root, inter, key, challenge[:])); r.status != 200 {
		t.Errorf("code after refused attestation: %d %s", r.status, r.body)
	}
}

func TestAttestationReenroll(t *testing.T) {
	e, root, inter := newAttestationEnv(t, false)
	code := e.code("alice", "Phone")
	oldKey := newKey(t, elliptic.P256())
	challenge := sha256.Sum256([]byte(code))
	r := e.postAttested(e.client(nil), "device/simpleenroll", code, csrBody(t, oldKey, "x"),
		attestationHeader(t, root, inter, oldKey, challenge[:]))
	if r.status != 200 {
		t.Fatalf("attested enroll: %d %s", r.status, r.body)
	}
	oldDevice := e.client(tlsCert(r.certs, oldKey))

	// Renewal needs a new key whose challenge is the presented
	// credential, not the code.
	renewKey := newKey(t, elliptic.P256())
	newChallenge := sha256.Sum256(r.certs[0].Raw)
	r = e.postAttested(oldDevice, "device/simplereenroll", "", csrBody(t, renewKey, "x"),
		attestationHeader(t, root, inter, renewKey, newChallenge[:]))
	if r.status != 200 {
		t.Fatalf("attested reenroll: %d %s", r.status, r.body)
	}
	if !strings.Contains(e.logs.String(), `"msg":"reenroll_device"`) {
		t.Error("reenroll_device not logged")
	}

	// Whoever holds a copy of the credential knows the renewal challenge,
	// but an attestation from another app (on any device) is refused.
	otherAppKey := newKey(t, elliptic.P256())
	if r := e.postAttested(oldDevice, "device/simplereenroll", "", csrBody(t, otherAppKey, "x"),
		attestationHeaderFor(t, root, inter, otherAppKey,
			attKeyDescriptionFor(newChallenge[:], "org.example.other"))); r.status != 403 ||
		r.header.Get("Enroll-Error") != "attestation_refused" {
		t.Errorf("attestation from another app: %d %q %s", r.status, r.header.Get("Enroll-Error"), r.body)
	}

	// The old enrollment challenge no longer works.
	anotherKey := newKey(t, elliptic.P256())
	challenge = sha256.Sum256([]byte(code))
	if r := e.postAttested(oldDevice, "device/simplereenroll", "", csrBody(t, anotherKey, "x"),
		attestationHeader(t, root, inter, anotherKey, challenge[:])); r.status != 403 {
		t.Errorf("old challenge on reenroll: %d %s", r.status, r.body)
	}
}

func TestAttestationHeaderIgnoredWhenOff(t *testing.T) {
	e := newEnv(t)
	code := e.code("alice", "Phone")
	key := newKey(t, elliptic.P256())
	header := base64.StdEncoding.EncodeToString([]byte("not a certificate chain"))
	if r := e.postAttested(e.client(nil), "device/simpleenroll", code, csrBody(t, key, "x"), header); r.status != 200 {
		t.Errorf("header with the feature off: %d %s", r.status, r.body)
	}
}

func TestAttestationStatusUnavailable(t *testing.T) {
	e, root, inter := newAttestationEnv(t, true)
	code := e.code("alice", "Phone")
	key := newKey(t, elliptic.P256())
	challenge := sha256.Sum256([]byte(code))
	r := e.postAttested(e.client(nil), "device/simpleenroll", code, csrBody(t, key, "x"),
		attestationHeader(t, root, inter, key, challenge[:]))
	if r.status != 502 || !strings.Contains(r.body, "status unavailable") {
		t.Errorf("missing status list: %d %s", r.status, r.body)
	}
	if !strings.Contains(e.logs.String(), `"reason":"attestation_status_unavailable"`) {
		t.Error("attestation_status_unavailable not logged")
	}
}
