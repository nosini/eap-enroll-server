// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package enroll

import (
	"bytes"
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nosini/eap-enroll-server/internal/openbao"
	"github.com/nosini/eap-enroll-server/internal/store"
)

func TestAuthenticatedRateLimits(t *testing.T) {
	e := newEnv(t)
	devTLS, _ := e.enrollDevice("alice")
	body := csrBody(t, newKey(t, elliptic.P384()), "x")

	// Failed authentications use up the client address's bucket.
	for i := 0; i < postBurst; i++ {
		if r := e.postBurst(e.client(nil), "wifi/simpleenroll", "", body); r.status != 401 {
			t.Fatalf("authentication failure %d: %d", i, r.status)
		}
	}
	if r := e.postBurst(e.client(nil), "wifi/simpleenroll", "", body); r.status != 429 || r.header.Get("Retry-After") == "" {
		t.Fatalf("empty address bucket: %d", r.status)
	}

	// A valid device credential isn't limited by the address.
	device := e.client(devTLS)
	if r := e.postBurst(device, "wifi/simpleenroll", "", body); r.status != 200 {
		t.Fatalf("valid credential with an empty address bucket: %d %s", r.status, r.body)
	}
	// It has its own bucket. Bad confirmations (400) issue nothing, so
	// the per-device certificate caps don't interfere.
	for i := 1; i < deviceBurst; i++ {
		if r := e.postBurst(device, "wifi/confirm", "", []byte("zz")); r.status != 400 {
			t.Fatalf("per-device request %d: %d %s", i, r.status, r.body)
		}
	}
	r := e.postBurst(device, "wifi/confirm", "", []byte("zz"))
	if r.status != 429 || r.header.Get("Retry-After") == "" || !strings.Contains(r.body, "too many requests") {
		t.Errorf("per-device bucket: %d %s", r.status, r.body)
	}
}

func TestCredentialReuse(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	oldTLS, oldCert := e.enrollDevice("alice")
	id := strings.TrimPrefix(oldCert.URIs[0].String(), "urn:uuid:")

	renewKey := newKey(t, elliptic.P256())
	r := e.post(e.client(oldTLS), "device/simplereenroll", "", csrBody(t, renewKey, "x"))
	if r.status != 200 {
		t.Fatalf("renew: %d %s", r.status, r.body)
	}
	newCert := r.certs[0]
	newTLS := tlsCert(r.certs, renewKey)

	// Using the renewed credential retires the old one.
	if r := e.post(e.client(newTLS), "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x")); r.status != 200 {
		t.Fatalf("wifi with the renewed credential: %d %s", r.status, r.body)
	}
	if !contains(e.bao.revoked["pki-enroll"], colonHex(oldCert.SerialNumber)) {
		t.Fatal("old credential not revoked")
	}

	// Using the old one is reuse: the device is disabled and its
	// certificates are revoked.
	r = e.post(e.client(oldTLS), "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x"))
	if r.status != 403 || !strings.Contains(r.body, "device is disabled") {
		t.Fatalf("reused credential: %d %s", r.status, r.body)
	}
	dev, err := e.store.Device(ctx, id)
	if err != nil || dev.Disabled == nil {
		t.Errorf("device after reuse: %+v %v", dev, err)
	}
	if !contains(e.bao.revoked["pki-enroll"], colonHex(newCert.SerialNumber)) {
		t.Error("current device credential not revoked")
	}
	if n := len(e.bao.revoked["pki-radius"]); n != 1 {
		t.Errorf("wifi revocations %d, want 1", n)
	}
	if n := e.events("credential_reuse"); n != 1 {
		t.Errorf("credential_reuse logged %d times", n)
	}

	// The renewed credential is refused too.
	if r := e.post(e.client(newTLS), "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x")); r.status != 403 {
		t.Errorf("renewed credential after reuse: %d %s", r.status, r.body)
	}
}

// testMaxValidWifi mirrors the store's cap on valid Wi-Fi certificates
// per device.
const testMaxValidWifi = 5

func TestPerDeviceCertificateLimits(t *testing.T) {
	e := newEnv(t)
	devTLS, _ := e.enrollDevice("alice")
	device := e.client(devTLS)
	issueWifi := func() *x509.Certificate {
		t.Helper()
		r := e.post(device, "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x"))
		if r.status != 200 {
			t.Fatalf("wifi: %d %s", r.status, r.body)
		}
		return r.certs[0]
	}
	confirm := func(c *x509.Certificate) {
		t.Helper()
		if r := e.post(device, "wifi/confirm", "", []byte(openbao.SerialText(c.SerialNumber))); r.status != 204 {
			t.Fatalf("confirm: %d %s", r.status, r.body)
		}
	}

	var wifi []*x509.Certificate
	for i := 0; i < testMaxValidWifi; i++ {
		wifi = append(wifi, issueWifi())
	}
	r := e.post(device, "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x"))
	if r.status != 429 || r.header.Get("Retry-After") != "3600" {
		t.Fatalf("sixth valid wifi certificate: %d %q", r.status, r.header.Get("Retry-After"))
	}

	// Confirming frees slots, but ten certificates per 24 hours is the
	// limit, revoked ones included.
	confirm(wifi[testMaxValidWifi-1])
	for i := 0; i < 4; i++ {
		wifi = append(wifi, issueWifi())
	}
	confirm(wifi[len(wifi)-1])
	issueWifi() // the tenth in 24 hours
	r = e.post(device, "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x"))
	if r.status != 429 || r.header.Get("Retry-After") != "3600" {
		t.Fatalf("eleventh wifi certificate in 24 hours: %d %q", r.status, r.header.Get("Retry-After"))
	}

	// Once the window has passed it works again.
	e.advance(24*time.Hour + time.Minute)
	issueWifi()
}

func TestPerDeviceCredentialLimits(t *testing.T) {
	e := newEnv(t)
	devTLS, devCert := e.enrollDevice("alice")
	device := e.client(devTLS)
	// Each renewal replaces the unused one before it, so only the 24-hour
	// cap applies: five device credentials, the first one included.
	var renewed []*x509.Certificate
	for i := 0; i < 4; i++ {
		r := e.post(device, "device/simplereenroll", "", csrBody(t, newKey(t, elliptic.P256()), "x"))
		if r.status != 200 {
			t.Fatalf("renewal %d: %d %s", i, r.status, r.body)
		}
		renewed = append(renewed, r.certs[0])
	}
	r := e.post(device, "device/simplereenroll", "", csrBody(t, newKey(t, elliptic.P256()), "x"))
	if r.status != 429 || r.header.Get("Retry-After") != "3600" {
		t.Errorf("sixth device credential in 24 hours: %d %q", r.status, r.header.Get("Retry-After"))
	}
	for _, c := range renewed[:3] {
		if !contains(e.bao.revoked["pki-enroll"], colonHex(c.SerialNumber)) {
			t.Errorf("replaced unused credential %x not revoked", c.SerialNumber)
		}
	}
	if contains(e.bao.revoked["pki-enroll"], colonHex(renewed[3].SerialNumber)) ||
		contains(e.bao.revoked["pki-enroll"], colonHex(devCert.SerialNumber)) {
		t.Error("current or newest credential revoked")
	}
}

// Renewal answers that never reach the phone don't lock it out: each
// renewal with the same credential replaces the unused one before it.
func TestLostRenewalAnswers(t *testing.T) {
	e := newEnv(t)
	oldTLS, _ := e.enrollDevice("alice")
	device := e.client(oldTLS)
	for i := 0; i < 2; i++ {
		if r := e.post(device, "device/simplereenroll", "", csrBody(t, newKey(t, elliptic.P256()), "x")); r.status != 200 {
			t.Fatalf("lost renewal %d: %d %s", i, r.status, r.body)
		}
	}
	e.advance(30 * 24 * time.Hour)
	k := newKey(t, elliptic.P256())
	r := e.post(device, "device/simplereenroll", "", csrBody(t, k, "x"))
	if r.status != 200 {
		t.Fatalf("renewal after lost answers: %d %q %s", r.status, r.header.Get("Enroll-Error"), r.body)
	}
	if r := e.post(e.client(tlsCert(r.certs, k)), "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x")); r.status != 200 {
		t.Errorf("renewed credential: %d %s", r.status, r.body)
	}
	if n := e.events("credential_reuse"); n != 0 {
		t.Errorf("credential_reuse logged %d times", n)
	}
}

// A copy of the credential can't keep a renewal in reserve: the owner's
// renewal replaces it, and using it then is reuse.
func TestCopiedCredentialRenewalReplaced(t *testing.T) {
	e := newEnv(t)
	ownerTLS, _ := e.enrollDevice("alice")
	attacker := e.client(ownerTLS)
	var stolen []*tls.Certificate
	for i := 0; i < 2; i++ {
		k := newKey(t, elliptic.P256())
		r := e.post(attacker, "device/simplereenroll", "", csrBody(t, k, "x"))
		if r.status != 200 {
			t.Fatalf("renewal by the copy %d: %d %s", i, r.status, r.body)
		}
		stolen = append(stolen, tlsCert(r.certs, k))
	}
	k := newKey(t, elliptic.P256())
	r := e.post(e.client(ownerTLS), "device/simplereenroll", "", csrBody(t, k, "x"))
	if r.status != 200 {
		t.Fatalf("owner's renewal: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
	owner := tlsCert(r.certs, k)
	// Either replaced renewal is reuse; the first one disables the device.
	if r := e.post(e.client(stolen[1]), "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x")); r.status != 403 ||
		r.header.Get("Enroll-Error") != "credential_reuse" {
		t.Errorf("renewal held by the copy: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
	if r := e.post(e.client(stolen[0]), "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x")); r.status != 403 {
		t.Errorf("older renewal held by the copy: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
	if r := e.post(e.client(owner), "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x")); r.status != 403 {
		t.Errorf("owner's credential after the device was disabled: %d", r.status)
	}
}

// The database refuses a superseded credential as soon as a newer one is
// used, even while OpenBao can't revoke it.
func TestReuseDetectedWhileOpenBaoFails(t *testing.T) {
	e := newEnv(t)
	oldTLS, oldCert := e.enrollDevice("alice")
	k := newKey(t, elliptic.P256())
	r := e.post(e.client(oldTLS), "device/simplereenroll", "", csrBody(t, k, "x"))
	if r.status != 200 {
		t.Fatalf("renew: %d %s", r.status, r.body)
	}
	newTLS := tlsCert(r.certs, k)
	e.bao.failRot = true
	if r := e.post(e.client(newTLS), "wifi/confirm", "", []byte("zz")); r.status != 400 {
		t.Fatalf("renewed credential: %d %s", r.status, r.body)
	}
	if n := e.events("revoke_failed"); n == 0 {
		t.Error("failed revocation not logged")
	}
	r = e.post(e.client(oldTLS), "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x"))
	if r.status != 403 || r.header.Get("Enroll-Error") != "credential_reuse" {
		t.Errorf("superseded credential while OpenBao fails: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
	// Disabling records the revocation once OpenBao works again.
	e.bao.failRot = false
	id := strings.TrimPrefix(oldCert.URIs[0].String(), "urn:uuid:")
	if remaining, err := e.svc.DisableDevice(context.Background(), id); err != nil || len(remaining) != 0 {
		t.Errorf("disable retry: %v %v", remaining, err)
	}
}

func TestDisabledUserOnEveryEndpoint(t *testing.T) {
	radiusCA := newRoot(t, "Test RADIUS CA")
	e := newEnvWith(t, func(cfg map[string]any, dir string) {
		cfg["wifi_profile"] = map[string]any{
			"ssid": "Home Net", "server_domain": "radius.example.org",
			"server_ca_file": writeFile(t, dir, "radius-ca.pem", pemCert(radiusCA.cert)),
		}
	})
	devTLS, _ := e.enrollDevice("alice")
	device := e.client(devTLS)
	r := e.post(device, "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x"))
	if r.status != 200 {
		t.Fatalf("wifi enroll: %d %s", r.status, r.body)
	}
	serial := openbao.SerialText(r.certs[0].SerialNumber)

	e.bao.groups["alice"] = "disabled"
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+estPrefix+"wifi/profile", nil)
	profile := e.do(device, req)
	confirm := e.post(device, "wifi/confirm", "", []byte(serial))
	enroll := e.post(device, "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x"))
	if profile.status != 403 || !strings.Contains(profile.body, "user is not enabled") {
		t.Errorf("profile: %d %s", profile.status, profile.body)
	}
	if confirm.status != 403 {
		t.Errorf("confirm: %d %s", confirm.status, confirm.body)
	}
	if enroll.status != 403 {
		t.Errorf("simpleenroll: %d %s", enroll.status, enroll.body)
	}
	for _, r := range []result{profile, confirm, enroll} {
		if re := r.header.Get("Enroll-Error"); re != "user_disabled" {
			t.Errorf("%d: Enroll-Error %q, want user_disabled", r.status, re)
		}
	}
	if !strings.Contains(e.logs.String(), `"reason":"user_disabled"`) {
		t.Error("user_disabled not logged")
	}
}

// testCSR builds and parses a CSR for key.
func testCSR(t testing.TB, key crypto.Signer) *x509.CertificateRequest {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "alice"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

func TestCheckIssued(t *testing.T) {
	root := newRoot(t, "Root")
	wifiCA := root.intermediate(t, "Wi-Fi CA")
	deviceCA := root.intermediate(t, "Device CA")
	otherCA := root.intermediate(t, "Other CA")
	now := time.Now()
	key := newKey(t, elliptic.P384())
	csr := testCSR(t, key)

	wifi := profile{kind: store.KindWifi, ttlD: 24 * time.Hour, issuers: []*x509.Certificate{wifiCA.cert}}
	device := profile{kind: store.KindDevice, ttlD: 24 * time.Hour, issuers: []*x509.Certificate{deviceCA.cert}}
	base := func() *x509.Certificate {
		return &x509.Certificate{
			Subject:     pkix.Name{CommonName: "alice"},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			KeyUsage:    x509.KeyUsageDigitalSignature,
			NotAfter:    now.Add(time.Hour),
		}
	}
	issued := func(issuer *ca, tmpl *x509.Certificate, chain bool) *openbao.Signed {
		s := &openbao.Signed{Certificate: issue(t, issuer, tmpl, key.Public())}
		if chain {
			s.Chain = []*x509.Certificate{issuer.cert}
		}
		return s
	}
	withSAN := func(value []byte) *x509.Certificate {
		tmpl := base()
		tmpl.ExtraExtensions = []pkix.Extension{{Id: oidSubjectAltName, Value: value}}
		return tmpl
	}
	// An empty GeneralNames SEQUENCE holding one otherName.
	otherName := []byte{0x30, 0x02, 0xa0, 0x00}

	if err := checkIssued(issued(wifiCA, base(), true), csr, "alice", "", wifi, now); err != nil {
		t.Fatalf("good certificate: %v", err)
	}
	if err := checkIssued(issued(otherCA, base(), false), csr, "alice", "", wifi, now); err == nil {
		t.Error("certificate from another CA accepted")
	}
	zero := base()
	zero.SerialNumber = big.NewInt(0)
	if err := checkIssued(issued(wifiCA, zero, true), csr, "alice", "", wifi, now); err == nil {
		t.Error("serial 0 accepted")
	}
	if err := checkIssued(issued(wifiCA, withSAN(otherName), true), csr, "alice", "", wifi, now); err == nil {
		t.Error("otherName SAN accepted")
	}

	twoCN := base()
	twoCN.Subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: oidCommonName, Value: "mallory"}}
	if err := checkIssued(issued(wifiCA, twoCN, true), csr, "alice", "", wifi, now); err == nil {
		t.Error("two CN attributes accepted")
	}
	uid := base()
	uid.Subject.ExtraNames = []pkix.AttributeTypeAndValue{
		{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: "alice"},
	}
	if err := checkIssued(issued(wifiCA, uid, true), csr, "alice", "", wifi, now); err == nil {
		t.Error("UID subject attribute accepted")
	}
	long := base()
	long.NotAfter = now.Add(24*time.Hour + 10*time.Minute)
	if err := checkIssued(issued(wifiCA, long, true), csr, "alice", "", wifi, now); err == nil {
		t.Error("certificate that outlives the TTL accepted")
	}
	certSign := base()
	certSign.KeyUsage |= x509.KeyUsageCertSign
	if err := checkIssued(issued(wifiCA, certSign, true), csr, "alice", "", wifi, now); err == nil {
		t.Error("keyCertSign without basicConstraints accepted")
	}
	crlSign := base()
	crlSign.KeyUsage |= x509.KeyUsageCRLSign
	if err := checkIssued(issued(wifiCA, crlSign, true), csr, "alice", "", wifi, now); err == nil {
		t.Error("cRLSign accepted")
	}
	isCA := base()
	isCA.BasicConstraintsValid, isCA.IsCA = true, true
	if err := checkIssued(issued(wifiCA, isCA, true), csr, "alice", "", wifi, now); err == nil {
		t.Error("CA certificate accepted")
	}
	for name, ekus := range map[string][]x509.ExtKeyUsage{
		"no EKU":       nil,
		"serverAuth":   {x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		"anyEKU":       {x509.ExtKeyUsageAny},
		"OCSP signing": {x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageOCSPSigning},
		"code signing": {x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageCodeSigning},
	} {
		tmpl := base()
		tmpl.ExtKeyUsage = ekus
		if err := checkIssued(issued(wifiCA, tmpl, true), csr, "alice", "", wifi, now); err == nil {
			t.Errorf("EKU %s accepted", name)
		}
	}
	unknownEKU := base()
	unknownEKU.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}} // smartcard logon
	if err := checkIssued(issued(wifiCA, unknownEKU, true), csr, "alice", "", wifi, now); err == nil {
		t.Error("unknown extra EKU accepted")
	}
	otherKey := newKey(t, elliptic.P384())
	if err := checkIssued(&openbao.Signed{Certificate: issue(t, wifiCA, base(), otherKey.Public())},
		csr, "alice", "", wifi, now); err == nil {
		t.Error("certificate for another key accepted")
	}
	expired := base()
	expired.NotBefore, expired.NotAfter = now.Add(-2*time.Hour), now.Add(-time.Minute)
	if err := checkIssued(issued(wifiCA, expired, true), csr, "alice", "", wifi, now); err == nil {
		t.Error("expired certificate accepted")
	}
	wrongChain := issued(wifiCA, base(), false)
	wrongChain.Chain = []*x509.Certificate{otherCA.cert}
	if err := checkIssued(wrongChain, csr, "alice", "", wifi, now); err == nil {
		t.Error("certificate not signed by the first CA of the returned chain accepted")
	}
	critical := base()
	critical.ExtraExtensions = []pkix.Extension{
		{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{0x05, 0x00}},
	}
	if err := checkIssued(issued(wifiCA, critical, true), csr, "alice", "", wifi, now); err == nil {
		t.Error("unhandled critical extension accepted")
	}

	// Device credentials: exactly one URI SAN, the device's.
	const uri = "urn:uuid:00000000-0000-4000-8000-000000000001"
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	withURI := base()
	withURI.URIs = []*url.URL{u}
	if err := checkIssued(issued(deviceCA, withURI, true), csr, "alice", uri, device, now); err != nil {
		t.Fatalf("good device credential: %v", err)
	}
	if err := checkIssued(issued(deviceCA, withSAN(otherName), true), csr, "alice", uri, device, now); err == nil {
		t.Error("device credential with an otherName SAN accepted")
	}
	// The URI in a constructed [6] tag, which crypto/x509 skips: the
	// credential would carry no URI for Authenticate.
	constructed, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, IsCompound: true, Bytes: []byte(uri)})
	if err != nil {
		t.Fatal(err)
	}
	constructedSAN, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: constructed})
	if err != nil {
		t.Fatal(err)
	}
	if err := checkIssued(issued(deviceCA, withSAN(constructedSAN), true), csr, "alice", uri, device, now); err == nil {
		t.Error("device credential with a constructed URI SAN accepted")
	}
	if err := checkIssued(issued(deviceCA, base(), true), csr, "alice", uri, device, now); err == nil {
		t.Error("device credential without a URI SAN accepted")
	}
	if err := checkIssued(issued(deviceCA, withURI, true), csr, "alice", uri+"0", device, now); err == nil {
		t.Error("device credential with the wrong URI accepted")
	}
}

func TestWrongSANFromOpenBao(t *testing.T) {
	e := newEnv(t)
	devTLS, _ := e.enrollDevice("alice")
	e.bao.mutate = func(tmpl *x509.Certificate) {
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions,
			pkix.Extension{Id: oidSubjectAltName, Value: []byte{0x30, 0x02, 0xa0, 0x00}})
	}
	if r := e.post(e.client(devTLS), "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x")); r.status != 502 {
		t.Errorf("otherName SAN: %d %s", r.status, r.body)
	}
	if len(e.bao.revoked["pki-radius"]) != 1 || e.bao.rotates["pki-radius"] != 1 {
		t.Errorf("wrong certificate not revoked: %v %v", e.bao.revoked, e.bao.rotates)
	}
}

// A certificate with serial 0 can't be recorded or revoked by serial: it
// is refused, and the device's other certificates stay revocable.
func TestZeroSerialFromOpenBao(t *testing.T) {
	e := newEnv(t)
	devTLS, devCert := e.enrollDevice("alice")
	e.bao.mutate = func(tmpl *x509.Certificate) { tmpl.SerialNumber = big.NewInt(0) }
	if r := e.post(e.client(devTLS), "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x")); r.status != 502 {
		t.Errorf("serial 0: %d %s", r.status, r.body)
	}
	if _, err := e.store.Certificate(context.Background(), store.KindWifi, ""); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("certificate without a serial recorded: %v", err)
	}
	if _, err := e.svc.DisableDevice(context.Background(), strings.TrimPrefix(devCert.URIs[0].String(), "urn:uuid:")); err != nil {
		t.Errorf("disable after a serial-0 answer: %v", err)
	}
}

func TestWrongIssuerFromOpenBao(t *testing.T) {
	e := newEnv(t)
	devTLS, _ := e.enrollDevice("alice")
	// Another CA signs and no chain is returned, so only the configured
	// issuers can catch it.
	e.bao.signCA = e.otherCA
	e.bao.emptyChain = true
	if r := e.post(e.client(devTLS), "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x")); r.status != 502 {
		t.Errorf("wrong issuer: %d %s", r.status, r.body)
	}
	if len(e.bao.revoked["pki-radius"]) != 1 || e.bao.rotates["pki-radius"] != 1 {
		t.Errorf("wrong certificate not revoked: %v %v", e.bao.revoked, e.bao.rotates)
	}
}

// An answer that can't be used may still have issued a certificate; it
// is revoked, not left valid and unrecorded.
func TestUnusableSignAnswerRevoked(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*fakeBao)
	}{
		{"bad chain", func(f *fakeBao) { f.badChain = true }},
		{"two certificates", func(f *fakeBao) { f.twoCerts = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			devTLS, _ := e.enrollDevice("alice")
			tc.set(e.bao)
			r := e.post(e.client(devTLS), "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x"))
			if r.status != 502 || r.header.Get("Enroll-Error") != "openbao_wrong_certificate" {
				t.Fatalf("unusable answer: %d %q %s", r.status, r.header.Get("Enroll-Error"), r.body)
			}
			issued := e.bao.issued[len(e.bao.issued)-1]
			if got := e.bao.revoked["pki-radius"]; len(got) != 1 || got[0] != colonHex(issued.SerialNumber) ||
				e.bao.rotates["pki-radius"] != 1 {
				t.Errorf("issued certificate not revoked: %v %v", got, e.bao.rotates)
			}
			if _, err := e.store.Certificate(context.Background(), store.KindWifi,
				openbao.SerialText(issued.SerialNumber)); err == nil {
				t.Error("certificate from an unusable answer recorded")
			}
		})
	}

	// At device enrollment the code is used, the device removed again and
	// its credential revoked.
	e := newEnv(t)
	e.bao.badChain = true
	r := e.post(e.client(nil), "device/simpleenroll", e.code("alice", "Phone"), csrBody(t, newKey(t, elliptic.P256()), "x"))
	if r.status != 502 {
		t.Fatalf("device enrollment with an unusable answer: %d %s", r.status, r.body)
	}
	if got := e.bao.revoked["pki-enroll"]; len(got) != 1 || got[0] != colonHex(e.bao.issued[0].SerialNumber) {
		t.Errorf("device credential not revoked: %v", got)
	}
}

// The server doesn't resume TLS sessions: a resumed session would carry
// the credential of its first handshake after the phone switched to the
// renewed one, and that would count as reuse.
func TestNoSessionResumption(t *testing.T) {
	e := newEnv(t)
	oldTLS, _ := e.enrollDevice("alice")
	current := oldTLS
	pool := x509.NewCertPool()
	pool.AddCert(e.setupCA.cert)
	tr := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, ServerName: "enroll.test", MinVersion: tls.VersionTLS13,
		ClientSessionCache: tls.NewLRUClientSessionCache(8),
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return current, nil
		},
	}}
	phone := &http.Client{Transport: tr}

	k := newKey(t, elliptic.P256())
	r := e.post(phone, "device/simplereenroll", "", csrBody(t, k, "x"))
	if r.status != 200 {
		t.Fatalf("renew: %d %s", r.status, r.body)
	}
	current = tlsCert(r.certs, k)
	tr.CloseIdleConnections()
	// Another connection uses the renewed credential first.
	if r := e.post(e.client(current), "wifi/confirm", "", []byte("zz")); r.status != 400 {
		t.Fatalf("renewed credential: %d %s", r.status, r.body)
	}
	// The phone's next connection does a full handshake with it.
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+estPrefix+"wifi/simpleenroll",
		bytes.NewReader(csrBody(t, newKey(t, elliptic.P384()), "x")))
	req.Header.Set("Content-Type", "application/pkcs10")
	resp, err := phone.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.TLS.DidResume {
		t.Errorf("after switching: %d, resumed %v", resp.StatusCode, resp.TLS.DidResume)
	}
	if n := e.events("credential_reuse"); n != 0 {
		t.Errorf("credential_reuse logged %d times", n)
	}
}

// A superseded credential on a connection opened before it was superseded
// is refused without disabling the device; on a new connection it is reuse.
func TestSupersededOnOldConnection(t *testing.T) {
	e := newEnv(t)
	oldTLS, _ := e.enrollDevice("alice")
	phone := e.client(oldTLS) // keeps its connection open
	k := newKey(t, elliptic.P256())
	r := e.post(phone, "device/simplereenroll", "", csrBody(t, k, "x"))
	if r.status != 200 {
		t.Fatalf("renew: %d %s", r.status, r.body)
	}
	if r := e.post(e.client(tlsCert(r.certs, k)), "wifi/confirm", "", []byte("zz")); r.status != 400 {
		t.Fatalf("renewed credential: %d %s", r.status, r.body)
	}
	r = e.post(phone, "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x"))
	if r.status != 401 || r.header.Get("Enroll-Error") != "credential_superseded" {
		t.Errorf("old connection: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
	r = e.post(e.client(oldTLS), "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x"))
	if r.status != 403 || r.header.Get("Enroll-Error") != "credential_reuse" {
		t.Errorf("new connection: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
}

// An expired device credential fails the TLS handshake, as
// docs/protocol.md says, on every endpoint it is offered to; without it,
// setup with a new code works.
func TestExpiredCredentialFailsHandshake(t *testing.T) {
	e := newEnv(t)
	_, devCert := e.enrollDevice("alice")
	key := newKey(t, elliptic.P256())
	expired := issue(t, e.deviceCA, &x509.Certificate{
		Subject: pkix.Name{CommonName: "alice"}, URIs: devCert.URIs,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		NotBefore:   time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-time.Hour),
	}, key.Public())
	stale := e.client(tlsCert([]*x509.Certificate{expired}, key))
	if r := e.post(stale, "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x")); r.err == nil ||
		!strings.Contains(r.err.Error(), "expired certificate") {
		t.Errorf("expired credential: %d %v", r.status, r.err)
	}
	code := e.code("alice", "Phone")
	if r := e.post(stale, "device/simpleenroll", code, csrBody(t, newKey(t, elliptic.P256()), "x")); r.err == nil {
		t.Errorf("setup offering the expired credential: %d", r.status)
	}
	if r := e.post(e.client(nil), "device/simpleenroll", code, csrBody(t, newKey(t, elliptic.P256()), "x")); r.status != 200 {
		t.Errorf("setup without a client certificate: %d %s", r.status, r.body)
	}
}

// A request that authenticated with a credential the owner replaces while
// OpenBao signs gets nothing: not a renewal that would outrank the
// owner's credential, not a Wi-Fi certificate, and it doesn't replace the
// owner's pending renewal. What OpenBao signed for it is revoked, and the
// device stays enabled.
func TestSupersededWhileSigning(t *testing.T) {
	for _, tc := range []struct {
		path  string
		curve elliptic.Curve
		mount string
	}{
		{"device/simplereenroll", elliptic.P256(), "pki-enroll"},
		{"wifi/simpleenroll", elliptic.P384(), "pki-radius"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			e := newEnv(t)
			oldTLS, _ := e.enrollDevice("alice")
			k2 := newKey(t, elliptic.P256())
			r := e.post(e.client(oldTLS), "device/simplereenroll", "", csrBody(t, k2, "x"))
			if r.status != 200 {
				t.Fatalf("renew: %d %s", r.status, r.body)
			}
			second := tlsCert(r.certs, k2)

			// While OpenBao signs for the old credential, the owner switches
			// to the second one and renews it again.
			var third *tls.Certificate
			var armed atomic.Bool
			armed.Store(true)
			e.bao.mu.Lock()
			e.bao.before = func(method, path string) {
				if !strings.Contains(path, "/sign/") || !armed.CompareAndSwap(true, false) {
					return
				}
				if r := e.post(e.client(second), "wifi/confirm", "", []byte("zz")); r.status != 400 {
					t.Errorf("owner switches: %d %s", r.status, r.body)
				}
				k3 := newKey(t, elliptic.P256())
				r := e.post(e.client(second), "device/simplereenroll", "", csrBody(t, k3, "x"))
				if r.status != 200 {
					t.Errorf("owner renews again: %d %s", r.status, r.body)
					return
				}
				third = tlsCert(r.certs, k3)
			}
			e.bao.mu.Unlock()

			r = e.post(e.client(oldTLS), tc.path, "", csrBody(t, newKey(t, tc.curve), "x"))
			if r.status != 401 || r.header.Get("Enroll-Error") != "credential_superseded" {
				t.Fatalf("old credential: %d %q", r.status, r.header.Get("Enroll-Error"))
			}
			if third == nil {
				t.Fatal("owner's renewal failed")
			}
			refused := e.bao.issued[len(e.bao.issued)-1]
			if !contains(e.bao.revoked[tc.mount], colonHex(refused.SerialNumber)) {
				t.Error("certificate signed for the old credential not revoked")
			}
			if _, err := e.store.Certificate(context.Background(), store.KindDevice, openbao.SerialText(refused.SerialNumber)); err == nil {
				t.Error("certificate signed for the old credential recorded")
			}
			// The owner's pending renewal works.
			if r := e.post(e.client(third), "wifi/simpleenroll", "", csrBody(t, newKey(t, elliptic.P384()), "x")); r.status != 200 {
				t.Errorf("owner's renewed credential: %d %q", r.status, r.header.Get("Enroll-Error"))
			}
			if n := e.events("credential_reuse"); n != 0 {
				t.Errorf("credential_reuse logged %d times", n)
			}
		})
	}
}

// A credential superseded after the request authenticated, for example
// while its body was slow to arrive, is refused before OpenBao signs.
func TestSupersededBeforeSigning(t *testing.T) {
	e := newEnv(t)
	oldTLS, _ := e.enrollDevice("alice")
	k := newKey(t, elliptic.P256())
	r := e.post(e.client(oldTLS), "device/simplereenroll", "", csrBody(t, k, "x"))
	if r.status != 200 {
		t.Fatalf("renew: %d %s", r.status, r.body)
	}
	renewed := tlsCert(r.certs, k)

	// The user check right after authentication is the point to switch.
	var armed atomic.Bool
	armed.Store(true)
	e.bao.mu.Lock()
	e.bao.before = func(method, path string) {
		if !strings.HasPrefix(path, "kv/") || !armed.CompareAndSwap(true, false) {
			return
		}
		if r := e.post(e.client(renewed), "wifi/confirm", "", []byte("zz")); r.status != 400 {
			t.Errorf("owner switches: %d %s", r.status, r.body)
		}
	}
	signs := len(e.bao.signs)
	e.bao.mu.Unlock()

	r = e.post(e.client(oldTLS), "device/simplereenroll", "", csrBody(t, newKey(t, elliptic.P256()), "x"))
	if r.status != 401 || r.header.Get("Enroll-Error") != "credential_superseded" {
		t.Errorf("old credential: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
	if armed.Load() {
		t.Fatal("owner didn't switch")
	}
	e.bao.mu.Lock()
	defer e.bao.mu.Unlock()
	if n := len(e.bao.signs) - signs; n != 0 {
		t.Errorf("OpenBao signed %d times", n)
	}
}

// A superseded credential of a device that `eap-enroll disable` disabled
// after Authenticate read the device isn't reuse: the answer is 403
// device_disabled, without a credential_reuse alarm or second disable.
func TestReuseCheckAfterAdminDisable(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	oldTLS, oldCert := e.enrollDevice("alice")
	k := newKey(t, elliptic.P256())
	r := e.post(e.client(oldTLS), "device/simplereenroll", "", csrBody(t, k, "x"))
	if r.status != 200 {
		t.Fatalf("renew: %d %s", r.status, r.body)
	}
	if r := e.post(e.client(tlsCert(r.certs, k)), "wifi/confirm", "", []byte("zz")); r.status != 400 {
		t.Fatalf("renewed credential: %d %s", r.status, r.body)
	}
	id := strings.TrimPrefix(oldCert.URIs[0].String(), "urn:uuid:")
	stale, err := e.store.Device(ctx, id)
	if err != nil || stale.Disabled != nil {
		t.Fatalf("device: %+v %v", stale, err)
	}
	if _, err := e.svc.DisableDevice(ctx, id); err != nil {
		t.Fatal(err)
	}
	cert, err := e.store.Certificate(ctx, store.KindDevice, openbao.SerialText(oldCert.SerialNumber))
	if err != nil {
		t.Fatal(err)
	}
	err = e.svc.credentialReuse(ctx, stale, cert)
	if f, ok := err.(*Failure); !ok || f.Status != 403 || f.Reason != "device_disabled" {
		t.Errorf("reuse check after disable: %v", err)
	}
	if n := e.events("credential_reuse"); n != 0 {
		t.Errorf("credential_reuse logged %d times", n)
	}
	if n := e.events("device_disabled"); n != 1 {
		t.Errorf("device_disabled logged %d times", n)
	}
}

// An empty address bucket (others behind the same NAT failing to
// authenticate) doesn't hide what happened to a device's credential:
// credential_superseded and credential_reuse are answered as they are.
func TestAddressLimitDoesNotMaskCredentialState(t *testing.T) {
	e := newEnv(t)
	oldTLS, _ := e.enrollDevice("alice")
	phone := e.client(oldTLS) // keeps its connection open
	k := newKey(t, elliptic.P256())
	r := e.post(phone, "device/simplereenroll", "", csrBody(t, k, "x"))
	if r.status != 200 {
		t.Fatalf("renew: %d %s", r.status, r.body)
	}
	if r := e.post(e.client(tlsCert(r.certs, k)), "wifi/confirm", "", []byte("zz")); r.status != 400 {
		t.Fatalf("renewed credential: %d %s", r.status, r.body)
	}
	// New connections from now on are after the switch (times compare to
	// the second).
	e.advance(2 * time.Second)

	body := csrBody(t, newKey(t, elliptic.P384()), "x")
	for i := 0; i < postBurst; i++ {
		if r := e.postBurst(e.client(nil), "wifi/simpleenroll", "", body); r.status != 401 {
			t.Fatalf("authentication failure %d: %d", i, r.status)
		}
	}
	if r := e.postBurst(e.client(nil), "wifi/simpleenroll", "", body); r.status != 429 {
		t.Fatalf("empty address bucket: %d", r.status)
	}

	r = e.postBurst(phone, "wifi/simpleenroll", "", body)
	if r.status != 401 || r.header.Get("Enroll-Error") != "credential_superseded" {
		t.Errorf("old connection: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
	r = e.postBurst(e.client(oldTLS), "wifi/simpleenroll", "", body)
	if r.status != 403 || r.header.Get("Enroll-Error") != "credential_reuse" {
		t.Errorf("new connection: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
	// Other failures are still limited per address.
	if r := e.postBurst(e.client(oldTLS), "wifi/simpleenroll", "", body); r.status != 429 {
		t.Errorf("disabled device with an empty address bucket: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
}

// credential_superseded is charged to the device: a connection held open
// from before the switch can't send without limit.
func TestSupersededChargedToDevice(t *testing.T) {
	e := newEnv(t)
	oldTLS, _ := e.enrollDevice("alice")
	phone := e.client(oldTLS)
	k := newKey(t, elliptic.P256())
	r := e.post(phone, "device/simplereenroll", "", csrBody(t, k, "x"))
	if r.status != 200 {
		t.Fatalf("renew: %d %s", r.status, r.body)
	}
	current := e.client(tlsCert(r.certs, k))
	if r := e.post(current, "wifi/confirm", "", []byte("zz")); r.status != 400 {
		t.Fatalf("renewed credential: %d %s", r.status, r.body)
	}
	var last result
	for i := 0; i < deviceBurst+1; i++ {
		last = e.postBurst(phone, "wifi/confirm", "", []byte("zz"))
	}
	if last.status != 429 {
		t.Errorf("old connection after %d requests: %d %q", deviceBurst+1, last.status, last.header.Get("Enroll-Error"))
	}
	if r := e.postBurst(e.client(nil), "wifi/simpleenroll", "", []byte("x")); r.status != 401 {
		t.Errorf("address bucket used: %d", r.status)
	}
}

// TestSignAfterDisconnect cancels requests while OpenBao signs: every
// certificate it signs is still recorded, so the per-device caps hold
// and the database matches OpenBao.
func TestSignAfterDisconnect(t *testing.T) {
	e := newEnv(t)
	_, devCert := e.enrollDevice("alice")
	dev, err := e.store.Device(context.Background(), strings.TrimPrefix(devCert.URIs[0].String(), "urn:uuid:"))
	if err != nil {
		t.Fatal(err)
	}
	presented := openbao.SerialText(devCert.SerialNumber)
	var cancel atomic.Pointer[context.CancelFunc]
	e.bao.mu.Lock()
	e.bao.before = func(method, path string) {
		if c := cancel.Load(); c != nil && strings.Contains(path, "/sign/") {
			(*c)()
		}
	}
	signedBefore := len(e.bao.issued)
	e.bao.mu.Unlock()

	for i := 0; i < testMaxValidWifi+2; i++ {
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, newKey(t, elliptic.P384()))
		if err != nil {
			t.Fatal(err)
		}
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			t.Fatal(err)
		}
		ctx, c := context.WithCancel(context.Background())
		cancel.Store(&c)
		_, err = e.svc.EnrollWifi(ctx, dev, presented, csr)
		c()
		if i < testMaxValidWifi && err != nil {
			t.Errorf("wifi %d with the client gone during signing: %v", i, err)
		}
		if i >= testMaxValidWifi {
			var f *Failure
			if !errors.As(err, &f) || f.Reason != "too_many_certificates" {
				t.Errorf("wifi %d over the cap: %v", i, err)
			}
		}
	}
	e.bao.mu.Lock()
	signed := e.bao.issued[signedBefore:]
	e.bao.mu.Unlock()
	if len(signed) != testMaxValidWifi {
		t.Errorf("OpenBao signed %d Wi-Fi certificates, want %d", len(signed), testMaxValidWifi)
	}
	for _, c := range signed {
		if _, err := e.store.Certificate(context.Background(), store.KindWifi, openbao.SerialText(c.SerialNumber)); err != nil {
			t.Errorf("signed certificate %s not recorded: %v", openbao.SerialText(c.SerialNumber), err)
		}
	}
}
