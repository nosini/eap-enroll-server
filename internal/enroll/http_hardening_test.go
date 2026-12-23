// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package enroll

import (
	"bytes"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nosini/eap-enroll-server/internal/openbao"
	"github.com/nosini/eap-enroll-server/internal/store"
)

func newJSONLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, nil))
}

// countLogLines counts the JSON log lines with the given msg and, when
// reason is not empty, the given reason field.
func countLogLines(logs string, msg, reason string) int {
	n := 0
	for _, line := range strings.Split(logs, "\n") {
		var v map[string]any
		if json.Unmarshal([]byte(line), &v) == nil && v["msg"] == msg &&
			(reason == "" || v["reason"] == reason) {
			n++
		}
	}
	return n
}

// suppressedCount returns the count field of the (single) log line for
// msg, or -1 when there is none.
func suppressedCount(logs, msg string) int {
	for _, line := range strings.Split(logs, "\n") {
		var v map[string]any
		if json.Unmarshal([]byte(line), &v) == nil && v["msg"] == msg {
			if c, ok := v["count"].(float64); ok {
				return int(c)
			}
			return -2
		}
	}
	return -1
}

func TestTLSCurvePreferences(t *testing.T) {
	e := newEnv(t)
	cfg, err := e.svc.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	want := []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.CurveP384, tls.CurveP521}
	if len(cfg.CurvePreferences) != len(want) {
		t.Fatalf("CurvePreferences %v, want %v", cfg.CurvePreferences, want)
	}
	for i := range want {
		if cfg.CurvePreferences[i] != want[i] {
			t.Errorf("CurvePreferences[%d] = %v, want %v", i, cfg.CurvePreferences[i], want[i])
		}
	}

	clientWithCurves := func(curves []tls.CurveID) *http.Client {
		pool := x509.NewCertPool()
		pool.AddCert(e.setupCA.cert)
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: pool, ServerName: "enroll.test", MinVersion: tls.VersionTLS13,
			CurvePreferences: curves,
		}}}
	}
	getCACerts := func(c *http.Client) result {
		req, _ := http.NewRequest(http.MethodGet, e.srv.URL+estPrefix+"wifi/cacerts", nil)
		return e.do(c, req)
	}

	// P-256 only and plain X25519 are refused in the handshake.
	for name, curves := range map[string][]tls.CurveID{
		"P-256 only":   {tls.CurveP256},
		"X25519 only":  {tls.X25519},
		"P-256+X25519": {tls.CurveP256, tls.X25519},
	} {
		r := getCACerts(clientWithCurves(curves))
		if r.err == nil {
			t.Errorf("%s: handshake succeeded with status %d", name, r.status)
		} else if !strings.Contains(r.err.Error(), "handshake failure") {
			t.Errorf("%s: error %v, want a handshake failure", name, r.err)
		}
	}
	// P-384 is accepted as the classical fallback.
	if r := getCACerts(clientWithCurves([]tls.CurveID{tls.CurveP384})); r.status != 200 {
		t.Errorf("P-384 only: %d %s %v", r.status, r.body, r.err)
	}
	// A hybrid group is accepted too.
	if r := getCACerts(clientWithCurves([]tls.CurveID{tls.X25519MLKEM768})); r.status != 200 {
		t.Errorf("X25519MLKEM768 only: %d %s %v", r.status, r.body, r.err)
	}
}

// The path that was sent is the path that was signed.
func TestExactPath(t *testing.T) {
	e := newMLDSAEnv(t)
	d := e.enrollMLDSA("alice")
	raw := func(target string) result {
		c := e.dial(d.cert, nil)
		req, _ := http.NewRequest(http.MethodGet, "https://enroll.test/", nil)
		req.URL.Opaque = target
		return c.roundTrip(req)
	}
	if r := raw("/.well-known/est/wifi/cacerts"); r.status != 200 {
		t.Fatalf("exact path: %d", r.status)
	}
	for _, target := range []string{
		"/.well-known/est/wifi/cacerts?x=1", "/.well-known/est/wifi/cacerts?", "/.well-known/est/wifi/cacerts/",
		"/.well-known/est//wifi/cacerts", "/.well-known/est/./wifi/cacerts", "/.well-known/est/device/../wifi/cacerts",
		"/.well-known/est/wifi/%63acerts", "/.well-known/est/wifi%2Fcacerts", "//.well-known/est/wifi/cacerts",
		"https://enroll.test/.well-known/est/wifi/cacerts",
	} {
		wantRefusal(t, target, raw(target), 400, "bad_path")
	}
	if r := raw("/.well-known/est/unknown"); r.status != 404 {
		t.Errorf("unknown path: %d", r.status)
	}
}

func TestNosniffHeader(t *testing.T) {
	e := newEnv(t)
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+estPrefix+"wifi/cacerts", nil)
	if r := e.do(e.client(nil), req); r.status != 200 ||
		r.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("cacerts: %d nosniff %q", r.status, r.header.Get("X-Content-Type-Options"))
	}
	// Refusals too, through refused responses.
	if r := e.post(e.client(nil), "device/simpleenroll", "", csrBody(t, newKey(t, elliptic.P256()), "x")); r.status != 401 ||
		r.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("refusal: %d nosniff %q", r.status, r.header.Get("X-Content-Type-Options"))
	}
	// And a path the mux itself refuses.
	req, _ = http.NewRequest(http.MethodGet, e.srv.URL+estPrefix+"other/cacerts", nil)
	if r := e.do(e.client(nil), req); r.status != 404 ||
		r.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("404: %d nosniff %q", r.status, r.header.Get("X-Content-Type-Options"))
	}
}

// postWithCT posts like post but with the given Content-Type (""
// sends none), advancing the clock like post does.
func (e *env) postWithCT(client *http.Client, path, bearer string, body []byte, contentType string) result {
	e.t.Helper()
	e.advance(time.Duration(float64(time.Second) / postRate))
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+estPrefix+path, bytes.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return e.do(client, req)
}

func TestCSRContentType(t *testing.T) {
	e := newEnv(t)
	c := e.client(nil)
	body := csrBody(t, newKey(t, elliptic.P256()), "x")

	// A wrong type on device/simpleenroll is 415 and uses up no code.
	for _, ct := range []string{"text/plain", "application/json", "application/pkcs10x", ""} {
		code := e.code("alice", "Phone")
		wantRefusal(t, "device enroll type "+ct,
			e.postWithCT(c, "device/simpleenroll", code, body, ct), 415, "unsupported_media_type")
		if r := e.post(c, "device/simpleenroll", code, body); r.status != 200 {
			t.Errorf("code after a wrong type (%q): %d %q", ct, r.status, r.header.Get("Enroll-Error"))
		}
	}
	// Parameters are allowed.
	code := e.code("alice", "Phone")
	if r := e.postWithCT(c, "device/simpleenroll", code, body, "application/pkcs10; charset=utf-8"); r.status != 200 {
		t.Errorf("type with parameters: %d %q", r.status, r.header.Get("Enroll-Error"))
	}

	// Two Content-Type headers are refused like a wrong one.
	code = e.code("alice", "Phone")
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+estPrefix+"device/simpleenroll", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Add("Content-Type", "application/pkcs10")
	req.Header.Add("Content-Type", "application/pkcs10")
	req.Header.Set("Authorization", "Bearer "+code)
	e.advance(time.Duration(float64(time.Second) / postRate))
	wantRefusal(t, "two Content-Type headers", e.do(c, req), 415, "unsupported_media_type")

	// On wifi/simpleenroll the type is checked once the request is
	// authenticated, and nothing is used up; without a credential the
	// answer stays 401.
	devTLS, _ := e.enrollDevice("alice")
	device := e.client(devTLS)
	wifiBody := csrBody(t, newKey(t, elliptic.P384()), "x")
	wantRefusal(t, "wifi enroll text/plain",
		e.postWithCT(device, "wifi/simpleenroll", "", wifiBody, "text/plain"), 415, "unsupported_media_type")
	wantRefusal(t, "wifi enroll without a credential",
		e.postWithCT(e.client(nil), "wifi/simpleenroll", "", wifiBody, "text/plain"), 401, "no_client_cert")
	if r := e.post(device, "wifi/simpleenroll", "", wifiBody); r.status != 200 {
		t.Errorf("wifi enroll after a wrong type: %d %q", r.status, r.header.Get("Enroll-Error"))
	}

	// And on device/simplereenroll.
	wantRefusal(t, "renewal without a type",
		e.postWithCT(device, "device/simplereenroll", "", csrBody(t, newKey(t, elliptic.P256()), "x"), ""), 415, "unsupported_media_type")
	if r := e.post(device, "device/simplereenroll", "", csrBody(t, newKey(t, elliptic.P256()), "x")); r.status != 200 {
		t.Errorf("renewal after a wrong type: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
}

func TestBearerMultipleHeadersAndWWWAuthenticate(t *testing.T) {
	e := newEnv(t)
	direct := func(auth []string, body []byte) result {
		req := httptest.NewRequest(http.MethodPost, estPrefix+"device/simpleenroll", bytes.NewReader(body))
		req.RemoteAddr = "192.0.2.30:1234"
		req.Header.Set("Content-Type", "application/pkcs10")
		for _, a := range auth {
			req.Header.Add("Authorization", a)
		}
		rec := httptest.NewRecorder()
		e.handler.ServeHTTP(rec, req)
		return result{status: rec.Code, body: rec.Body.String(), header: rec.Header()}
	}
	body := csrBody(t, newKey(t, elliptic.P256()), "x")
	code := e.code("alice", "Phone")

	// Two Authorization headers are answered like a missing bearer,
	// and the code is not used up.
	wantRefusal(t, "two bearers", direct([]string{"Bearer " + code, "Bearer " + code}, body), 401, "no_code")
	if r := direct([]string{"Bearer " + code, "Bearer other"}, body); r.status != 401 ||
		r.header.Get("WWW-Authenticate") != "Bearer" {
		t.Errorf("two bearers: %d WWW-Authenticate %q", r.status, r.header.Get("WWW-Authenticate"))
	}
	if r := direct([]string{"Bearer " + code}, body); r.status != 200 {
		t.Errorf("code after two bearers: %d %q %s", r.status, r.header.Get("Enroll-Error"), r.body)
	}

	// Every 401 from device/simpleenroll carries WWW-Authenticate.
	cases := []struct {
		name   string
		auth   []string
		reason string
		expire bool
	}{
		{"no bearer", nil, "no_code", false},
		{"wrong code", []string{"Bearer WRONGCODE"}, "bad_code", false},
	}
	for _, tc := range cases {
		e.advance(time.Duration(float64(time.Second) / postRate))
		if r := direct(tc.auth, body); r.status != 401 || r.header.Get("Enroll-Error") != tc.reason ||
			r.header.Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("%s: %d %q WWW-Authenticate %q", tc.name, r.status,
				r.header.Get("Enroll-Error"), r.header.Get("WWW-Authenticate"))
		}
	}
	expired := e.code("alice", "Phone")
	e.advance(16 * time.Minute)
	if r := direct([]string{"Bearer " + expired}, body); r.status != 401 ||
		r.header.Get("Enroll-Error") != "code_expired" || r.header.Get("WWW-Authenticate") != "Bearer" {
		t.Errorf("expired code: %d %q WWW-Authenticate %q", r.status,
			r.header.Get("Enroll-Error"), r.header.Get("WWW-Authenticate"))
	}
}

// http11Client is a client that speaks only HTTP/1.1.
func (e *env) http11Client(cert *tls.Certificate) *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(e.setupCA.cert)
	cfg := &tls.Config{RootCAs: pool, ServerName: "enroll.test", MinVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"}}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig:   cfg,
		ForceAttemptHTTP2: false,
	}}
}

func TestCredentialSupersededClosesHTTP11Connection(t *testing.T) {
	e := newEnv(t)
	oldTLS, _ := e.enrollDevice("alice")
	phone := e.http11Client(oldTLS) // keeps its HTTP/1.1 connection open
	k := newKey(t, elliptic.P256())
	renewed := e.post(phone, "device/simplereenroll", "", csrBody(t, k, "x"))
	if renewed.status != 200 {
		t.Fatalf("renew: %d %s", renewed.status, renewed.body)
	}
	if r := e.post(e.client(tlsCert(renewed.certs, k)), "wifi/confirm", "", []byte("zz")); r.status != 400 {
		t.Fatalf("renewed credential: %d %s", r.status, r.body)
	}
	e.advance(time.Duration(float64(time.Second) / postRate))
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+estPrefix+"wifi/simpleenroll",
		bytes.NewReader(csrBody(t, newKey(t, elliptic.P384()), "x")))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/pkcs10")
	resp, err := phone.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 401 || resp.Header.Get("Enroll-Error") != "credential_superseded" {
		t.Errorf("superseded: %d %q", resp.StatusCode, resp.Header.Get("Enroll-Error"))
	}
	if !resp.Close {
		t.Error("HTTP/1.1 response to credential_superseded does not close the connection")
	}
	if resp.ProtoMajor != 1 {
		t.Errorf("response is HTTP/%d, want HTTP/1.1", resp.ProtoMajor)
	}
}

func TestCheckIssuedNotBefore(t *testing.T) {
	root := newRoot(t, "Root")
	wifiCA := root.intermediate(t, "Wi-Fi CA")
	now := time.Now()
	key := newKey(t, elliptic.P384())
	csr := testCSR(t, key)
	prof := profile{kind: store.KindWifi, ttlD: 24 * time.Hour, issuers: []*x509.Certificate{wifiCA.cert}}
	makeCert := func(notBefore time.Time) *openbao.Signed {
		return &openbao.Signed{Certificate: issue(t, wifiCA, &x509.Certificate{
			Subject:     pkix.Name{CommonName: "alice"},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			KeyUsage:    x509.KeyUsageDigitalSignature,
			NotBefore:   notBefore, NotAfter: now.Add(time.Hour),
		}, key.Public())}
	}
	if err := checkIssued(makeCert(now.Add(4*time.Minute)), csr, "alice", "", prof, now); err != nil {
		t.Errorf("starts in 4 minutes: %v", err)
	}
	if err := checkIssued(makeCert(now.Add(5*time.Minute)), csr, "alice", "", prof, now); err != nil {
		t.Errorf("starts in exactly 5 minutes: %v", err)
	}
	err := checkIssued(makeCert(now.Add(5*time.Minute+time.Second)), csr, "alice", "", prof, now)
	if err == nil || !strings.Contains(err.Error(), "more than 5 minutes") {
		t.Errorf("starts in over 5 minutes: %v", err)
	}
}

func TestIssueFailureMLDSAKeyReused(t *testing.T) {
	err := issueFailure(store.ErrMLDSAKeyReused)
	var f *Failure
	if !errors.As(err, &f) || f.Status != 400 || f.Reason != "bad_ml_dsa_key" ||
		f.Message != "ML-DSA key was used before" {
		t.Errorf("issueFailure(ErrMLDSAKeyReused) = %+v", err)
	}
}

func TestLogSampler(t *testing.T) {
	s := newLogSampler(2, time.Minute)
	t0 := time.Now()
	for i := 0; i < 2; i++ {
		if allowed, suppressed := s.allow(t0); !allowed || suppressed != 0 {
			t.Fatalf("event %d: allowed %v, suppressed %d", i, allowed, suppressed)
		}
	}
	for i := 0; i < 3; i++ {
		if allowed, suppressed := s.allow(t0.Add(time.Second)); allowed || suppressed != 0 {
			t.Fatalf("dropped event %d: allowed %v, suppressed %d", i, allowed, suppressed)
		}
	}
	if allowed, suppressed := s.allow(t0.Add(time.Minute)); !allowed || suppressed != 3 {
		t.Errorf("first event of the next window: allowed %v, suppressed %d, want true, 3", allowed, suppressed)
	}
	if allowed, suppressed := s.allow(t0.Add(time.Minute)); !allowed || suppressed != 0 {
		t.Errorf("second event of the next window: allowed %v, suppressed %d", allowed, suppressed)
	}
	if allowed, _ := s.allow(t0.Add(time.Minute)); allowed {
		t.Error("third event of the next window allowed")
	}
}

func TestRateLimitedLogSampling(t *testing.T) {
	e := newEnv(t)
	call := func(reason string, status int) {
		req := httptest.NewRequest(http.MethodPost, estPrefix+"wifi/simpleenroll", nil)
		req.RemoteAddr = "192.0.2.40:1234"
		rec := httptest.NewRecorder()
		e.svc.refuse(rec, req, "enroll_wifi", fail(status, reason, "refused", nil))
		if rec.Code != status || rec.Header().Get("Enroll-Error") != reason {
			t.Fatalf("%s: %d %q", reason, rec.Code, rec.Header().Get("Enroll-Error"))
		}
	}
	// Other refusals are always logged, however many there are.
	for range sampleLimit + 5 {
		call("bad_signature", 401)
	}
	if n := countLogLines(e.logs.String(), "enroll_wifi_refused", "bad_signature"); n != sampleLimit+5 {
		t.Errorf("bad_signature logged %d times, want %d", n, sampleLimit+5)
	}
	// rate_limited lines are capped per minute, then reported once.
	// (The env's own refusals above are bad_signature only.)
	start := countLogLines(e.logs.String(), "enroll_wifi_refused", "rate_limited")
	for range sampleLimit + 5 {
		call("rate_limited", 429)
	}
	if n := countLogLines(e.logs.String(), "enroll_wifi_refused", "rate_limited"); n != start+sampleLimit {
		t.Errorf("rate_limited logged %d times, want %d", n, start+sampleLimit)
	}
	if n := countLogLines(e.logs.String(), "rate_limited_suppressed", ""); n != 0 {
		t.Errorf("rate_limited_suppressed logged %d times before the next window", n)
	}
	e.advance(sampleWindow + time.Second)
	call("rate_limited", 429)
	if n := suppressedCount(e.logs.String(), "rate_limited_suppressed"); n != 5 {
		t.Errorf("rate_limited_suppressed count %d, want 5", n)
	}
}

func TestSampledErrorWriter(t *testing.T) {
	var buf bytes.Buffer
	logger := newJSONLogger(&buf)
	now := time.Now()
	sampler := newLogSampler(2, time.Minute)
	w := &sampledErrorWriter{log: logger, sampler: sampler, now: func() time.Time { return now }}
	write := func(line string) {
		if _, err := w.Write([]byte(line + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	for range 5 {
		write("http: TLS handshake error from 192.0.2.1:1234: tls: handshake failure")
	}
	write("http: some other server error")
	if n := strings.Count(buf.String(), "http: TLS handshake error"); n != 2 {
		t.Errorf("handshake errors logged %d times, want 2:\n%s", n, buf.String())
	}
	if n := countLogLines(buf.String(), "tls_handshake_errors_suppressed", ""); n != 0 {
		t.Errorf("suppressed line logged before the next window: %s", buf.String())
	}
	// A line that is not a handshake error is never sampled.
	for range 5 {
		write("http: some other server error")
	}
	if n := strings.Count(buf.String(), "http: some other server error"); n != 6 {
		t.Errorf("other lines logged %d times, want 6", n)
	}
	now = now.Add(sampleWindow + time.Second)
	write("http: TLS handshake error from 192.0.2.1:1234: tls: handshake failure")
	if n := strings.Count(buf.String(), "http: TLS handshake error"); n != 3 {
		t.Errorf("handshake errors after the window %d, want 3", n)
	}
	if c := suppressedCount(buf.String(), "tls_handshake_errors_suppressed"); c != 3 {
		t.Errorf("tls_handshake_errors_suppressed count %d, want 3", c)
	}
}
