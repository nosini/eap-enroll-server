// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package openbao

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestEnabledUser(t *testing.T) {
	groups := map[string]any{
		"Alice": "staff", "bob": "disabled", "carol": 3,
		"d1": "", "d2": "   ", "d3": "Disabled", "d4": "DISABLED", "d5": "disabled ", "d6": nil,
	}
	if name, err := enabledUser(groups, "alice"); err != nil || name != "Alice" {
		t.Errorf("alice: %q %v", name, err)
	}
	for _, user := range []string{"bob", "BOB", "carol", "dave", "", "d1", "d2", "d3", "d4", "d5", "d6"} {
		if _, err := enabledUser(groups, user); !errors.Is(err, ErrUserNotEnabled) {
			t.Errorf("%q: %v", user, err)
		}
	}
	for name, bad := range map[string]map[string]any{
		"empty":     {},
		"case dup":  {"alice": "a", "ALICE": "b"},
		"bad chars": {"a b": "staff"},
	} {
		if _, err := enabledUser(bad, "alice"); err == nil || errors.Is(err, ErrUserNotEnabled) {
			t.Errorf("%s map: %v", name, err)
		}
	}
}

func TestSerials(t *testing.T) {
	n, _ := new(big.Int).SetString("00ab0c", 16)
	if s := SerialText(n); s != "ab0c" {
		t.Errorf("SerialText %q", s)
	}
	if c, err := colonSerial("ab0c"); err != nil || c != "ab:0c" {
		t.Errorf("colonSerial %q %v", c, err)
	}
	for _, bad := range []string{"", "abc", "zz"} {
		if _, err := colonSerial(bad); err == nil {
			t.Errorf("colonSerial(%q) accepted", bad)
		}
	}
}

func TestSerialFromAnswer(t *testing.T) {
	parsed := []*x509.Certificate{{SerialNumber: big.NewInt(0x1234)}}
	for _, tc := range []struct {
		serial string
		parsed []*x509.Certificate
		want   string
	}{
		{"00:ab:0c", nil, "ab0c"},
		{"ab:0c", parsed, "ab0c"},
		{"", parsed, "1234"},
		{"zz", parsed, "1234"},
		{"00:00", parsed, "1234"},
		{"", append(parsed, parsed[0]), ""},
		{"", nil, ""},
	} {
		if got := serialFromAnswer(tc.serial, tc.parsed); got != tc.want {
			t.Errorf("serialFromAnswer(%q, %d certificates) = %q, want %q", tc.serial, len(tc.parsed), got, tc.want)
		}
	}
}

// TestParsePEMCertificates checks that only PEM certificates and
// whitespace are accepted, and that what parsed is returned on an error.
func TestParsePEMCertificates(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(0x1234), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	corrupt := "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"
	truncated := cert[:len(cert)/2]

	if certs, err := parsePEMCertificates("\n" + cert + cert + "\n"); err != nil || len(certs) != 2 {
		t.Errorf("two certificates: %d %v", len(certs), err)
	}
	for name, in := range map[string]string{
		"trailing garbage":     cert + "garbage",
		"truncated second":     cert + truncated,
		"corrupt second":       cert + corrupt,
		"corrupt before":       corrupt + cert,
		"leading garbage":      "garbage\n" + cert,
		"garbage between":      cert + "garbage\n" + cert,
		"private key after it": cert + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}})),
	} {
		certs, err := parsePEMCertificates(in)
		if err == nil {
			t.Errorf("%s accepted", name)
		}
		if name != "corrupt before" && name != "leading garbage" && len(certs) != 1 {
			t.Errorf("%s: %d certificates returned with the error", name, len(certs))
		}
	}
	// The leaf's serial is still found when OpenBao's field is missing.
	certs, _ := parsePEMCertificates(cert + "garbage")
	if got := serialFromAnswer("", certs); got != "1234" {
		t.Errorf("serial from a partly parsed answer: %q", got)
	}
}

// The client sends the AppRole secret ID to OpenBao, so its TLS must be
// 1.3 with hybrid post-quantum key exchange first, never P-256 or plain
// X25519.
func TestTLSConfig(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	c := newTestClient(t, srv)
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is %T, want *http.Transport", c.http.Transport)
	}
	tlsCfg := tr.TLSClientConfig
	if tlsCfg == nil {
		t.Fatal("no TLS client config")
	}
	if tlsCfg.MinVersion != tls.VersionTLS13 {
		t.Errorf("MinVersion is %04x (%v), want TLS 1.3 (772)", tlsCfg.MinVersion, tlsCfg.MinVersion)
	}
	want := []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.CurveP384, tls.CurveP521}
	if !slices.Equal(tlsCfg.CurvePreferences, want) {
		t.Errorf("CurvePreferences is %v, want %v", tlsCfg.CurvePreferences, want)
	}
	for _, id := range tlsCfg.CurvePreferences {
		if id == tls.CurveP256 || id == tls.X25519 {
			t.Errorf("CurvePreferences offers the forbidden %v", id)
		}
	}
}

// A server that only speaks TLS 1.2 is refused by the handshake.
func TestTLS12OnlyServerRefused(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	c := newTestClient(t, srv)
	_, err := c.EnabledUser(context.Background(), "alice")
	if err == nil || !strings.Contains(err.Error(), "protocol version not supported") {
		t.Errorf("TLS 1.2-only server: error %v, want a protocol version refusal", err)
	}
}
