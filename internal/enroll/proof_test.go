// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package enroll

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nosini/eap-enroll-server/internal/openbao"
	"github.com/nosini/eap-enroll-server/internal/slhdsa"
	"github.com/nosini/eap-enroll-server/internal/store"
)

// newProofEnv is a service with a server key, which it returns.
func newProofEnv(t *testing.T, change func(cfg map[string]any)) (*env, *slhdsa.PrivateKey) {
	t.Helper()
	var key *slhdsa.PrivateKey
	e := newEnvWith(t, func(cfg map[string]any, dir string) {
		key = serverKeyConfig(t, cfg, dir)
		if change != nil {
			change(cfg)
		}
	})
	return e, key
}

func (c *phoneConn) askProof() result {
	c.e.t.Helper()
	req, err := http.NewRequest(http.MethodPost, "https://enroll.test"+estPrefix+"server/proof", nil)
	if err != nil {
		c.e.t.Fatal(err)
	}
	return c.roundTrip(req)
}

// checkProof checks a proof as the app does: the key's fingerprint, and
// the signature over the message built from the app's end of the
// connection.
func (c *phoneConn) checkProof(what string, r result, pin string) {
	t := c.e.t
	t.Helper()
	if r.status != 200 || len(r.body) != 49920 || r.header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("%s: %d %q %q, %d bytes %v", what, r.status, r.header.Get("Enroll-Error"),
			r.header.Get("Content-Type"), len(r.body), r.err)
	}
	public, sig := []byte(r.body[:64]), []byte(r.body[64:])
	if slhdsa.Fingerprint(public) != pin {
		t.Errorf("%s: proof by another key", what)
	}
	message := clientMessageV2("server", c.export("EXPORTER-eap-enroll-server-proof", 64),
		c.conn.ConnectionState().PeerCertificates[0].Raw, make([]byte, 64), nil, "POST", "/.well-known/est/server/proof")
	if err := slhdsa.Verify(public, message, sig); err != nil {
		t.Errorf("%s: %v", what, err)
	}
}

func TestServerProof(t *testing.T) {
	e, key := newProofEnv(t, nil)
	pin := slhdsa.Fingerprint(key.Public())

	// The setup link pins the key, and wifi/profile lists it.
	uri, _, err := e.svc.CreateCode(context.Background(), "alice", "Phone")
	if err != nil {
		t.Fatal(err)
	}
	if u, err := url.Parse(uri); err != nil || u.Query().Get("slh") != pin || u.Query().Get("v") != "1" {
		t.Errorf("setup link %s, want slh=%s", uri, pin)
	}
	d := e.enrollMLDSA("alice")
	c := e.dial(d.cert, nil)
	first := c.askProof()
	c.checkProof("first proof", first, pin)

	// The next request goes over the same connection.
	r := c.send(signedReq{method: http.MethodGet, path: "wifi/profile", cert: d.cert, key: d.key})
	var p wifiProfile
	if r.status != 200 || json.Unmarshal([]byte(r.body), &p) != nil {
		t.Fatalf("profile after the proof: %d %s %v", r.status, r.body, r.err)
	}
	if !slices.Equal(p.ServerSLHDSAKeys, []string{pin, strings.Repeat("ab", 32)}) {
		t.Errorf("server_slh_dsa_keys %v", p.ServerSLHDSAKeys)
	}
	// First pins: the proof after the profile, on the same connection.
	second := c.askProof()
	c.checkProof("proof after the profile", second, pin)
	if first.body == second.body {
		t.Error("two proofs are the same")
	}

	// A proof is worth nothing on another connection.
	other := e.dial(nil, nil)
	message := clientMessageV2("server", other.export("EXPORTER-eap-enroll-server-proof", 64),
		other.conn.ConnectionState().PeerCertificates[0].Raw, make([]byte, 64), nil, "POST", "/.well-known/est/server/proof")
	if slhdsa.Verify(key.Public(), message, []byte(first.body[64:])) == nil {
		t.Error("a proof verifies on another connection")
	}
	req, _ := http.NewRequest(http.MethodPost, "https://enroll.test"+estPrefix+"server/proof", strings.NewReader("x"))
	wantRefusal(t, "proof request with a body", other.roundTrip(req), 413, "body_too_large")
}

func TestServerProofWithoutKey(t *testing.T) {
	e := newEnv(t)
	if r := e.dial(nil, nil).askProof(); r.status != 404 {
		t.Errorf("proof without a server key: %d", r.status)
	}
	uri, _, err := e.svc.CreateCode(context.Background(), "alice", "Phone")
	if err != nil || strings.Contains(uri, "slh=") {
		t.Errorf("setup link without a server key: %s %v", uri, err)
	}
}

// What a proof answers doesn't depend on the client certificate, and
// asking for one is not using the credential.
func TestServerProofIgnoresCredential(t *testing.T) {
	e, key := newProofEnv(t, nil)
	pin := slhdsa.Fingerprint(key.Public())
	ctx := context.Background()

	anonymous := e.dial(nil, nil)
	want := anonymous.askProof()
	anonymous.checkProof("no client certificate", want, pin)
	// proof opens a new connection with the credential and checks that the
	// answer is the anonymous one but for the signature.
	proof := func(what string, d device) *phoneConn {
		t.Helper()
		c := e.dial(d.cert, nil)
		r := c.askProof()
		c.checkProof(what, r, pin)
		got, want := r.header.Clone(), want.header.Clone()
		got.Del("Date")
		want.Del("Date")
		if len(got) != len(want) {
			t.Errorf("%s: headers %v, want %v", what, got, want)
		}
		for name := range want {
			if !slices.Equal(got[name], want[name]) {
				t.Errorf("%s: %s %q, want %q", what, name, got[name], want[name])
			}
		}
		return c
	}
	record := func(d device) store.Certificate {
		t.Helper()
		c, err := e.store.Certificate(ctx, store.KindDevice, openbao.SerialText(d.cert.Leaf.SerialNumber))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	deviceDisabled := func(d device) bool {
		t.Helper()
		dev, err := e.store.Device(ctx, record(d).DeviceID)
		if err != nil {
			t.Fatal(err)
		}
		return dev.Disabled != nil
	}
	profile := func(c *phoneConn, d device) result {
		return c.send(signedReq{method: http.MethodGet, path: "wifi/profile", cert: d.cert, key: d.key})
	}

	old := e.enrollMLDSA("alice")
	ec, pq := newKey(t, elliptic.P384()), genMLDSAKey(t)
	r := e.send(signedReq{path: "device/simplereenroll", body: csrBody(t, ec, "x"), cert: old.cert, key: old.key, newKey: pq})
	if r.status != 200 {
		t.Fatalf("renewal: %d %s", r.status, r.body)
	}
	renewed := device{tlsCert(r.certs, ec), pq}

	// A proof with the renewed credential doesn't retire the old one.
	c := proof("renewed credential", renewed)
	if got := record(renewed); got.Used != nil {
		t.Error("the proof marked the renewed credential used")
	}
	if got := record(old); got.Superseded != nil || got.Revoked != nil {
		t.Errorf("the proof retired the old credential: %+v", got)
	}
	if r := profile(e.dial(old.cert, nil), old); r.status != 200 {
		t.Fatalf("old credential after the proof: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
	// Its first request does.
	if r := profile(c, renewed); r.status != 200 {
		t.Fatalf("request after the proof: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
	if record(old).Superseded == nil {
		t.Fatal("the renewed credential's request didn't retire the old one")
	}

	// A proof with the superseded credential isn't reuse, but the request
	// after it is.
	e.advance(2 * time.Second)
	c = proof("superseded credential", old)
	if deviceDisabled(old) || e.events("credential_reuse") != 0 {
		t.Fatal("the proof counted as reuse")
	}
	if r := profile(e.dial(renewed.cert, nil), renewed); r.status != 200 {
		t.Fatalf("renewed credential after the old one's proof: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
	wantRefusal(t, "request with the superseded credential", profile(c, old), 403, "credential_reuse")
	if !deviceDisabled(old) || e.events("credential_reuse") != 1 {
		t.Error("the request didn't count as reuse")
	}

	// The device is disabled now.
	c = proof("disabled device", renewed)
	wantRefusal(t, "request of the disabled device", profile(c, renewed), 403, "device_disabled")
}

func TestServerProofSampling(t *testing.T) {
	e, key := newProofEnv(t, nil)
	c := e.dial(nil, nil)
	pin := slhdsa.Fingerprint(key.Public())
	// Leave room for one line without signing a full window of proofs.
	for range sampleLimit - 1 {
		e.svc.samplers["server_proof"].allow(e.time())
	}
	c.checkProof("logged", c.askProof(), pin)
	c.checkProof("suppressed", c.askProof(), pin)
	if n := e.events("server_proof"); n != 1 {
		t.Errorf("logged %d proofs, want 1", n)
	}
	e.advance(sampleWindow)
	c.checkProof("next window", c.askProof(), pin)
	if n := suppressedCount(e.logs.String(), "server_proof_suppressed"); n != 1 {
		t.Errorf("suppressed %d proofs, want 1", n)
	}
}

func TestServerProofCancellation(t *testing.T) {
	e, _ := newProofEnv(t, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := e.svc.prover.sign(ctx, nil); err != context.Canceled {
		t.Fatalf("already canceled with a free slot: %v", err)
	}

	// Supply the handshake's server certificate as seen on the server.
	state := e.dial(nil, nil).conn.ConnectionState()
	state.LocalCertificate = [][]byte{state.PeerCertificates[0].Raw}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, estPrefix+"server/proof", nil)
		req.TLS = &state
		rec := httptest.NewRecorder()
		e.svc.prover.slots = make(chan struct{}, 1)
		e.svc.prover.slots <- struct{}{}
		go e.svc.handleServerProof(rec, req)
		synctest.Wait()
		cancel()
		synctest.Wait()
		if rec.Header().Get("Retry-After") != "" || e.events("server_proof_refused") != 0 || e.events("server_proof") != 0 {
			t.Error("canceled proof counted as a refusal or success")
		}
	})
}

func TestServerProofLimits(t *testing.T) {
	e, key := newProofEnv(t, nil)
	pin := slhdsa.Fingerprint(key.Public())
	c := e.dial(nil, nil)

	// With all slots taken, a proof waits and then gives up.
	e.svc.prover.wait = 50 * time.Millisecond
	for range maxProofs {
		e.svc.prover.slots <- struct{}{}
	}
	r := c.askProof()
	wantRefusal(t, "no free slot", r, 503, "busy")
	if r.header.Get("Retry-After") == "" {
		t.Error("503 without Retry-After")
	}
	for range maxProofs {
		<-e.svc.prover.slots
	}
	e.svc.prover.wait = 30 * time.Second

	// Concurrent proofs are all right; the race detector watches the key.
	var wg sync.WaitGroup
	for range 2 * maxProofs {
		c := e.dial(nil, nil)
		wg.Go(func() {
			if r := c.askProof(); r.status != 200 {
				t.Errorf("concurrent proof: %d %v", r.status, r.err)
			}
		})
	}
	wg.Wait()

	// The address's own bucket.
	for {
		if ok, _ := e.svc.proofs.allow("127.0.0.1", e.time()); !ok {
			break
		}
	}
	r = c.askProof()
	wantRefusal(t, "over the rate limit", r, 429, "rate_limited")
	if r.header.Get("Retry-After") == "" {
		t.Error("429 without Retry-After")
	}
	// Other requests have their own limits, and it refills.
	if r := e.send(signedReq{path: "device/simpleenroll", bearer: e.code("alice", "Phone"),
		body: csrBody(t, newKey(t, elliptic.P384()), "x"), burst: true}); r.status != 200 {
		t.Errorf("enrollment while proofs are limited: %d %s", r.status, r.body)
	}
	e.advance(time.Duration(float64(time.Second)/proofRate) + time.Second)
	c.checkProof("after the wait", c.askProof(), pin)
}

func TestRequirePQKeyExchange(t *testing.T) {
	e, key := newProofEnv(t, func(cfg map[string]any) { cfg["require_pq_key_exchange"] = true })
	curves := func(id tls.CurveID) func(*tls.Config) {
		return func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{id} }
	}
	code := e.code("alice", "Phone")
	enroll := signedReq{path: "device/simpleenroll", bearer: code, body: csrBody(t, newKey(t, elliptic.P384()), "x")}
	for _, id := range []tls.CurveID{tls.CurveP384, tls.CurveP521} {
		c := e.dial(nil, curves(id))
		wantRefusal(t, id.String()+" proof", c.askProof(), 403, "pq_key_exchange_required")
		wantRefusal(t, id.String()+" enrollment", c.send(enroll), 403, "pq_key_exchange_required")
		if !strings.Contains(e.logs.String(), `"key_exchange":"`+id.String()+`"`) {
			t.Errorf("%v not logged", id)
		}
	}
	for _, id := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024} {
		c := e.dial(nil, curves(id))
		c.checkProof(id.String(), c.askProof(), slhdsa.Fingerprint(key.Public()))
	}
	if r := e.send(enroll); r.status != 200 {
		t.Errorf("code after the refusals: %d %s", r.status, r.body)
	}
}

// The real server (not httptest's) speaks HTTP/1.1 only and keeps the
// connection open after a proof.
func TestServerProtocols(t *testing.T) {
	e, key := newProofEnv(t, nil)
	srv, err := e.svc.Server()
	if err != nil {
		t.Fatal(err)
	}
	if srv.ReadHeaderTimeout != 30*time.Second || srv.IdleTimeout != 30*time.Second || srv.MaxHeaderBytes != 192<<10 {
		t.Errorf("header timeout %v, idle timeout %v, header limit %d", srv.ReadHeaderTimeout, srv.IdleTimeout, srv.MaxHeaderBytes)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeTLS(ln, "", "")
	defer srv.Close()
	// dial connects to this server; httptest closes its own listener.
	defer func(l net.Listener) { e.srv.Listener = l }(e.srv.Listener)
	e.srv.Listener = ln

	c := e.dial(nil, func(c *tls.Config) { c.NextProtos = []string{"h2", "http/1.1"} })
	if p := c.conn.ConnectionState().NegotiatedProtocol; p != "http/1.1" {
		t.Errorf("negotiated %q", p)
	}
	c.checkProof("real server", c.askProof(), slhdsa.Fingerprint(key.Public()))
	r := c.send(signedReq{path: "device/simpleenroll", bearer: e.code("alice", "Phone"),
		body: csrBody(t, newKey(t, elliptic.P384()), "x")})
	if r.status != 200 {
		t.Errorf("enrollment after the proof: %d %s %v", r.status, r.body, r.err)
	}
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err == nil {
		// TLS 1.3 clients may see the alert only when they read.
		_, err = conn.Read(make([]byte, 1))
		conn.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "no application protocol") {
		t.Errorf("HTTP/2 only: %v", err)
	}
}

func TestStandbyKeyIsActiveKey(t *testing.T) {
	e, key := newProofEnv(t, nil)
	c := *e.svc.cfg.ServerSLHDSA
	c.StandbyKey = slhdsa.Fingerprint(key.Public())
	if _, err := newServerProver(&c); err == nil {
		t.Error("the active key was accepted as standby key")
	}
	if bytes.Contains(e.logs.Bytes(), []byte("PRIVATE KEY")) {
		t.Error("the server key was logged")
	}
}
