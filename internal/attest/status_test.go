// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package attest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestNewStatusList(t *testing.T) {
	if l, err := NewStatusList("", nil); err != nil || l != nil {
		t.Errorf("empty URL: %v %v", l, err)
	}
	if _, err := NewStatusList("http://enroll.example.org/status", nil); err == nil {
		t.Error("http status URL accepted")
	}
	if _, err := NewStatusList("https://enroll.example.org/status", nil); err != nil {
		t.Error(err)
	}
}

func TestStatusListRefresh(t *testing.T) {
	if (*StatusList)(nil).LastSuccess() != 0 {
		t.Fatal("absent list reports a refresh")
	}
	status := http.StatusOK
	body := `{"entries":{"00AB":{"status":"REVOKED"},"cd":{"status":"SUSPENDED"},"ef":{"status":"VALID"}}}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	defer srv.Close()

	l, err := NewStatusList(srv.URL, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	l.client = srv.Client()
	now := time.Now()
	l.now = func() time.Time { return now }
	if l.LastSuccess() != 0 {
		t.Fatal("refresh reported before first fetch")
	}
	if err := l.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	chain := []*x509.Certificate{
		{SerialNumber: big.NewInt(0xab)},
		{SerialNumber: big.NewInt(0xcd)},
	}
	if err := l.Check(chain, now); err == nil || !strings.Contains(err.Error(), "is revoked") {
		t.Errorf("check revoked leaf: %v", err)
	}
	if err := l.Check(chain[1:], now); err == nil || !strings.Contains(err.Error(), "is suspended") {
		t.Errorf("check suspended: %v", err)
	}
	// Fail closed: a listed serial refuses whatever its status says,
	// and the error names the (unknown) status.
	if err := l.Check([]*x509.Certificate{{SerialNumber: big.NewInt(0xef)}}, now); err == nil ||
		!strings.Contains(err.Error(), "listed with status valid") {
		t.Errorf("VALID entry: %v, want a refusal naming status valid", err)
	}

	// A failed refresh keeps the last good list.
	first := now.Unix()
	now = now.Add(time.Hour)
	status = http.StatusInternalServerError
	if err := l.Refresh(context.Background()); err == nil {
		t.Error("500 accepted")
	}
	if l.LastSuccess() != first {
		t.Error("lost last successful refresh time")
	}
	if err := l.Check(chain[1:], now); err == nil {
		t.Error("old list lost after a failed refresh")
	}
}

func TestParseStatusListRefusesEmpty(t *testing.T) {
	for _, body := range []string{`{}`, `{"entries":{}}`} {
		if _, _, _, err := parseStatusList([]byte(body)); err == nil {
			t.Errorf("%s accepted", body)
		}
	}
}

// TestParseStatusListOddEntries checks that keys that aren't serials are
// skipped rather than failing the list, unless nothing else is left, and
// that a refusing status wins over another spelling of the same serial.
func TestParseStatusListOddEntries(t *testing.T) {
	entries, skipped, unknown, err := parseStatusList([]byte(`{"entries":{
		"-1234": {"status": "REVOKED"}, "0xab": {"status": "REVOKED"}, "cd": {"status": "REVOKED"}}}`))
	if err != nil || entries["cd"] != "REVOKED" || len(entries) != 1 || len(skipped) != 2 || len(unknown) != 0 {
		t.Errorf("odd keys: %v, skipped %v, unknown %v, %v", entries, skipped, unknown, err)
	}
	if _, _, _, err := parseStatusList([]byte(`{"entries":{"-1": {"status": "REVOKED"}}}`)); err == nil {
		t.Error("list without a single serial accepted")
	}
	for range 50 {
		entries, _, unknown, err := parseStatusList([]byte(`{"entries":{
			"00ab": {"status": "REVOKED"}, "ab": {"status": "VALID"}, "0ab": {"status": "SUSPENDED"}}}`))
		if err != nil || entries["ab"] != "REVOKED" || len(unknown) != 0 {
			t.Fatalf("serial spelled three ways: %v, unknown %v, %v", entries, unknown, err)
		}
	}
}

// Unknown statuses are returned for the warning log: the final status
// of each serial counts (a REVOKED spelling of the same serial wins).
func TestParseStatusListUnknown(t *testing.T) {
	entries, skipped, unknown, err := parseStatusList([]byte(`{"entries":{
		"00AB": {"status": "REVOKED"}, "ab": {"status": "VALID"},
		"cd": {"status": "suspended"}, "ef": {"status": "REVOKED"},
		"10": {"status": "Weird"}, "20": {"status": ""}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 0 || entries["ab"] != "REVOKED" || entries["10"] != "WEIRD" || entries["20"] != "" {
		t.Fatalf("entries %v skipped %v", entries, skipped)
	}
	if want := []string{"10:WEIRD", "20:"}; !slices.Equal(unknown, want) {
		t.Errorf("unknown %v, want %v", unknown, want)
	}
	// Two spellings with different unknown statuses: the named status
	// beats the empty one, and of two named ones the first in byte
	// order, whatever the map order.
	for range 50 {
		entries, _, _, err := parseStatusList([]byte(`{"entries":{
			"ab": {"status": ""}, "0ab": {"status": "ZED"}, "00ab": {"status": "COMPROMISED"}}}`))
		if err != nil || entries["ab"] != "COMPROMISED" {
			t.Fatalf("unknown statuses for one serial: %v, %v", entries, err)
		}
	}
	// Check refuses each of them, naming the status lower-cased.
	now := time.Now()
	l := &StatusList{url: "https://android.googleapis.com/attestation/status",
		entries: entries, loaded: true, fetched: now, now: time.Now}
	for serial, want := range map[int64]string{0x10: "listed with status weird", 0x20: `listed with status ""`} {
		err := l.Check([]*x509.Certificate{{SerialNumber: big.NewInt(serial)}}, now)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("serial %x: %v, want %q", serial, err, want)
		}
	}
}

// Refresh logs one attestation_status_unknown warning with the count
// and at most five examples.
func TestStatusListRefreshLogsUnknown(t *testing.T) {
	body := `{"entries":{
		"a1":{"status":"VALID"},"a2":{"status":"VALID"},"a3":{"status":"WEIRD"},
		"a4":{"status":"VALID"},"a5":{"status":"VALID"},"a6":{"status":"VALID"},
		"a7":{"status":"VALID"},"ef":{"status":"REVOKED"}}}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, body)
	}))
	defer srv.Close()
	var buf bytes.Buffer
	l, err := NewStatusList(srv.URL, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	trustTestServers(l, srv)
	if err := l.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	log := buf.String()
	if !strings.Contains(log, "attestation_status_unknown") || !strings.Contains(log, "count=7") {
		t.Errorf("log %q, want attestation_status_unknown with count=7", log)
	}
	if !strings.Contains(log, "a1:VALID") || !strings.Contains(log, "a5:VALID") {
		t.Errorf("log %q, want the first five examples", log)
	}
	if strings.Contains(log, "a6:VALID") || strings.Contains(log, "a7:VALID") {
		t.Errorf("log %q, want at most five examples", log)
	}
}

// The production transport: TLS 1.3, hybrid PQ curves first, bounded.
func TestStatusListTransport(t *testing.T) {
	l, err := NewStatusList("https://android.googleapis.com/attestation/status", discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := l.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is %T, want *http.Transport", l.client.Transport)
	}
	if tr.Proxy == nil {
		t.Error("transport does not use a proxy from the environment")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Errorf("TLS MinVersion %v, want TLS 1.3", tr.TLSClientConfig)
	}
	want := []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.CurveP384, tls.CurveP521}
	if got := tr.TLSClientConfig.CurvePreferences; !slices.Equal(got, want) {
		t.Errorf("CurvePreferences %v, want %v", got, want)
	}
	if tr.TLSHandshakeTimeout != 10*time.Second {
		t.Errorf("TLSHandshakeTimeout %v, want 10s", tr.TLSHandshakeTimeout)
	}
	if tr.ResponseHeaderTimeout <= 0 {
		t.Errorf("ResponseHeaderTimeout %v, want positive", tr.ResponseHeaderTimeout)
	}
	if tr.MaxIdleConns <= 0 || tr.MaxIdleConns > 4 {
		t.Errorf("MaxIdleConns %d, want small (1..4)", tr.MaxIdleConns)
	}
}

// trustTestServers makes l trust the test servers' certificates while
// keeping l's CheckRedirect (only the transport is replaced).
func trustTestServers(l *StatusList, servers ...*httptest.Server) {
	pool := x509.NewCertPool()
	for _, srv := range servers {
		pool.AddCert(srv.Certificate())
	}
	l.client.Transport = &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool},
	}
}

func TestStatusListSendsNoCacheHeaders(t *testing.T) {
	var cacheControl, pragma string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cacheControl = r.Header.Get("Cache-Control")
		pragma = r.Header.Get("Pragma")
		io.WriteString(w, `{"entries":{"ab":{"status":"REVOKED"}}}`)
	}))
	defer srv.Close()
	l, err := NewStatusList(srv.URL+"/status", discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	trustTestServers(l, srv)
	if err := l.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if cacheControl != "no-cache" || pragma != "no-cache" {
		t.Errorf("headers Cache-Control %q Pragma %q, want both no-cache", cacheControl, pragma)
	}
}

func TestStatusListRedirects(t *testing.T) {
	const list = `{"entries":{"ab":{"status":"REVOKED"}}}`
	finally := func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, list) }
	redirect := func(to string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, to, http.StatusFound) }
	}

	t.Run("same-host redirect is followed", func(t *testing.T) {
		var hits int
		mux := http.NewServeMux()
		mux.HandleFunc("/status", redirect("/final"))
		mux.HandleFunc("/final", func(w http.ResponseWriter, r *http.Request) { hits++; finally(w, r) })
		srv := httptest.NewTLSServer(mux)
		defer srv.Close()
		l, err := NewStatusList(srv.URL+"/status", discardLogger())
		if err != nil {
			t.Fatal(err)
		}
		trustTestServers(l, srv)
		if err := l.Refresh(context.Background()); err != nil {
			t.Fatalf("same-host redirect: %v", err)
		}
		if hits != 1 {
			t.Errorf("final handler hits %d, want 1", hits)
		}
		if err := l.Check([]*x509.Certificate{{SerialNumber: big.NewInt(0xab)}}, time.Now()); err == nil ||
			!strings.Contains(err.Error(), "is revoked") {
			t.Errorf("list after redirect: %v", err)
		}
	})

	t.Run("three redirects are followed", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/r0", redirect("/r1"))
		mux.HandleFunc("/r1", redirect("/r2"))
		mux.HandleFunc("/r2", redirect("/final"))
		mux.HandleFunc("/final", finally)
		srv := httptest.NewTLSServer(mux)
		defer srv.Close()
		l, err := NewStatusList(srv.URL+"/r0", discardLogger())
		if err != nil {
			t.Fatal(err)
		}
		trustTestServers(l, srv)
		if err := l.Refresh(context.Background()); err != nil {
			t.Errorf("three redirects: %v", err)
		}
	})

	t.Run("a fourth redirect is refused", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/r0", redirect("/r1"))
		mux.HandleFunc("/r1", redirect("/r2"))
		mux.HandleFunc("/r2", redirect("/r3"))
		mux.HandleFunc("/r3", redirect("/final"))
		mux.HandleFunc("/final", finally)
		srv := httptest.NewTLSServer(mux)
		defer srv.Close()
		l, err := NewStatusList(srv.URL+"/r0", discardLogger())
		if err != nil {
			t.Fatal(err)
		}
		trustTestServers(l, srv)
		err = l.Refresh(context.Background())
		if err == nil || !strings.Contains(err.Error(), "too many status URL redirects") {
			t.Errorf("four redirects: %v, want a too-many-redirects refusal", err)
		}
	})

	t.Run("cross-host redirect is refused and not followed", func(t *testing.T) {
		var otherHits int
		other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			otherHits++
			finally(w, r)
		}))
		defer other.Close()
		srv := httptest.NewTLSServer(redirect(other.URL + "/final"))
		defer srv.Close()
		l, err := NewStatusList(srv.URL+"/status", discardLogger())
		if err != nil {
			t.Fatal(err)
		}
		trustTestServers(l, srv, other)
		err = l.Refresh(context.Background())
		if err == nil || !strings.Contains(err.Error(), "different host") {
			t.Errorf("cross-host redirect: %v, want a different-host refusal", err)
		}
		if otherHits != 0 {
			t.Errorf("other host was followed %d times, want 0", otherHits)
		}
	})

	t.Run("non-https redirect is refused", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://"+r.Host+"/final", http.StatusFound)
		}))
		defer srv.Close()
		l, err := NewStatusList(srv.URL+"/status", discardLogger())
		if err != nil {
			t.Fatal(err)
		}
		trustTestServers(l, srv)
		err = l.Refresh(context.Background())
		if err == nil || !strings.Contains(err.Error(), "non-https") {
			t.Errorf("http redirect: %v, want a non-https refusal", err)
		}
	})
}
