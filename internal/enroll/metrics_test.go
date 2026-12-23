// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package enroll

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/nosini/eap-enroll-server/internal/attest"
)

func scrape(t *testing.T, s *Service, want ...string) string {
	t.Helper()
	w := httptest.NewRecorder()
	s.serveMetrics(w, httptest.NewRequest("GET", "/metrics", nil))
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatalf("scrape: %d %v", w.Code, w.Header())
	}
	body := w.Body.String()
	for _, line := range want {
		if !strings.Contains("\n"+body, "\n"+line+"\n") {
			t.Errorf("missing %q in %s", line, body)
		}
	}
	return body
}

func TestMetricsFamilies(t *testing.T) {
	s := newEnv(t).svc
	if strings.Contains(scrape(t, s), "eap_enroll_authenticated_requests_total") {
		t.Error("empty exchange family")
	}
	s.metrics.requests = nil
	if strings.Contains(scrape(t, s), "eap_enroll_requests_total") {
		t.Error("empty request family")
	}
	s.metrics.request("server_proof", "success")
	s.metrics.request("server_proof", "busy")
	s.metrics.request("enroll_wifi", "success")
	s.metrics.exchange("CurveP521")
	s.metrics.exchange("CurveP384")
	body := scrape(t, s)
	for _, block := range []string{
		`eap_enroll_requests_total{operation="enroll_wifi",result="success"} 1
eap_enroll_requests_total{operation="server_proof",result="busy"} 1
eap_enroll_requests_total{operation="server_proof",result="success"} 1`,
		`eap_enroll_authenticated_requests_total{group="CurveP384"} 1
eap_enroll_authenticated_requests_total{group="CurveP521"} 1`,
	} {
		if !strings.Contains(body, block) {
			t.Errorf("missing ordered samples %s", block)
		}
	}
}

func TestMetrics(t *testing.T) {
	e, _ := newProofEnv(t, nil)
	s := e.svc
	scrape(t, s, `eap_enroll_requests_total{operation="enroll_wifi",result="store_error"} 0`)
	dev, leaf := e.enrollDevice("alice")
	code := e.code("alice", "PrivatePhone")
	r := e.post(e.client(dev), "wifi/confirm", "", []byte("ffff"))
	if r.status != 400 {
		t.Fatal(r.status)
	}
	for range 25 {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/private-path?secret", nil)
		req.RemoteAddr = "192.0.2.77:1234"
		e.handler.ServeHTTP(w, req)
	}
	if e.events("request_refused") >= 25 {
		t.Error("expected sampled log")
	}
	s.refreshMetrics(t.Context())
	s.attestStatus = &attest.StatusList{}
	s.prover.slots <- struct{}{}
	body := scrape(t, s,
		`eap_enroll_requests_total{operation="enroll_device",result="success"} 1`,
		`eap_enroll_requests_total{operation="request",result="bad_path"} 25`,
		`eap_enroll_openbao_requests_total{operation="sign",result="success"} 1`,
		`eap_enroll_openbao_requests_total{operation="login",result="success"} 1`,
		`eap_enroll_devices{status="enabled"} 1`,
		"eap_enroll_attestation_last_success_timestamp_seconds 0",
		"eap_enroll_server_proofs_in_flight 1",
		"eap_enroll_active_credentials 1", "eap_enroll_store_refresh_success 1")
	if !strings.Contains(body, "eap_enroll_authenticated_requests_total{group=") {
		t.Error("no authenticated group")
	}
	for _, secret := range []string{"alice", "PrivatePhone", code, "private-path", "192.0.2.77", leaf.URIs[0].String()[9:], leaf.SerialNumber.Text(16)} {
		if strings.Contains(body, secret) {
			t.Error("private data in scrape")
		}
	}
	if tool, err := exec.LookPath("promtool"); err == nil {
		cmd := exec.Command(tool, "check", "metrics")
		cmd.Stdin = strings.NewReader(body)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("promtool: %v %s", err, out)
		}
	}
	// Scraping remains independent of the database. A failed refresh
	// invalidates its gauges without hiding the other metrics.
	e.store.Close()
	scrape(t, s, "eap_enroll_active_credentials 1")
	s.refreshMetrics(t.Context())
	if strings.Contains(scrape(t, s, "eap_enroll_store_refresh_success 0"), "eap_enroll_active_credentials") {
		t.Error("stale data after failed refresh")
	}
}

func TestMetricsListener(t *testing.T) {
	e := newEnv(t)
	if e.svc.cfg.MetricsListen != "" {
		t.Fatal("enabled by default")
	}
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if w.Code != 404 {
		t.Fatal("metrics on EST listener")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.svc.ServeMetrics(ctx, ln) }()
	client := &http.Client{Timeout: 3 * time.Second}
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/metrics", 200}, {"POST", "/metrics", 405}, {"GET", "/metrics?query", 404}, {"GET", estPrefix + "device/cacerts", 404}, {"GET", "/debug/pprof/", 404},
	} {
		req, err := http.NewRequest(tc.method, "http://"+ln.Addr().String()+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Errorf("%s %s: %d", tc.method, tc.path, resp.StatusCode)
		}
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("listener did not stop")
	}
}

func TestMetricsTLSReload(t *testing.T) {
	e := newEnv(t)
	if err := os.Remove(e.svc.cfg.TLSKeyFile); err != nil {
		t.Fatal(err)
	}
	if cert, err := e.srv.TLS.GetCertificate(nil); err != nil || cert == nil {
		t.Fatal("lost cached certificate")
	}
	scrape(t, e.svc, "eap_enroll_tls_reload_failures_total 1")
}
