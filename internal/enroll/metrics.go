// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package enroll

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nosini/eap-enroll-server/internal/store"
)

type outcome struct{ operation, result string }

type metrics struct {
	connections                     atomic.Int64
	refused, reuse, reloadFailures  atomic.Uint64
	lastReuse, lastWrongCertificate atomic.Int64
	snapshot                        atomic.Pointer[store.Metrics]
	mu                              sync.Mutex
	requests                        map[outcome]uint64
	exchanges                       map[string]uint64
}

// Give the alert rules a zero baseline so the first failures between
// two scrapes count even on a server that has never handled a request.
func initialRequests() map[outcome]uint64 {
	counts := map[outcome]uint64{
		{"server_proof", "busy"}:         0,
		{"server_proof", "rate_limited"}: 0,
	}
	for _, op := range []string{"enroll_device", "enroll_wifi", "reenroll_device", "confirm_wifi", "wifi_profile"} {
		counts[outcome{op, "rate_limited"}] = 0
		counts[outcome{op, "store_error"}] = 0
	}
	return counts
}

// A timestamp also catches incidents before the first scrape, when a
// counter has no earlier sample for Prometheus to compare it to.
func (m *metrics) credentialReuse(now time.Time) {
	m.reuse.Add(1)
	m.lastReuse.Store(now.Unix())
}

// Only the audit event and Failure.Reason constants reach these labels.
// In particular, never use a request path, address or error text here.
func (m *metrics) request(operation, result string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.requests == nil {
		m.requests = make(map[outcome]uint64)
	}
	m.requests[outcome{operation, result}]++
}

func (m *metrics) exchange(group string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.exchanges == nil {
		m.exchanges = make(map[string]uint64)
	}
	m.exchanges[group]++
}

func (s *Service) refreshMetrics(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	snapshot, err := s.store.Metrics(ctx, s.clockNow())
	if err != nil {
		s.metrics.snapshot.Store(nil)
		if ctx.Err() != context.Canceled {
			s.log.Error("metrics_refresh_failed")
		}
		return
	}
	s.metrics.snapshot.Store(&snapshot)
}

func (s *Service) runMetrics(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		s.refreshMetrics(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// ServeMetrics runs the optional, independent HTTP listener. The caller
// binds it before accepting enrollment traffic so a bad bind fails startup.
func (s *Service) ServeMetrics(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:        http.HandlerFunc(s.serveMetrics),
		ReadTimeout:    5 * time.Second,
		WriteTimeout:   5 * time.Second,
		IdleTimeout:    15 * time.Second,
		MaxHeaderBytes: 8192,
		ErrorLog:       log.New(io.Discard, "", 0),
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); s.runMetrics(ctx) }()
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	// A scrape flood must not take all the enrollment service's descriptors.
	limiter := newConnLimiter(8, 16, nil, nil, nil)
	err := srv.Serve(&limitedListener{Listener: ln, limiter: limiter})
	stop()
	cancel()
	<-done
	return err
}

func (s *Service) serveMetrics(w http.ResponseWriter, r *http.Request) {
	if r.RequestURI != "/metrics" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	var b strings.Builder
	family := func(name, kind, help string) {
		fmt.Fprintf(&b, "# HELP eap_enroll_%s %s\n# TYPE eap_enroll_%s %s\n", name, help, name, kind)
	}
	single := func(name, kind, help string, value any) {
		family(name, kind, help)
		fmt.Fprintf(&b, "eap_enroll_%s %v\n", name, value)
	}
	m := &s.metrics
	single("connections", "gauge", "Open enrollment connections.", m.connections.Load())
	single("connection_refusals_total", "counter", "Connections over the per-address or global limit.", m.refused.Load())
	single("credential_reuse_total", "counter", "Detected reuse of superseded device credentials.", m.reuse.Load())
	family("last_security_event_timestamp_seconds", "gauge", "Unix time of the latest incident since startup, or zero.")
	fmt.Fprintf(&b, "eap_enroll_last_security_event_timestamp_seconds{event=\"credential_reuse\"} %d\n", m.lastReuse.Load())
	fmt.Fprintf(&b, "eap_enroll_last_security_event_timestamp_seconds{event=\"openbao_wrong_certificate\"} %d\n", m.lastWrongCertificate.Load())
	single("tls_reload_failures_total", "counter", "Failed TLS key pair checks or reloads.", m.reloadFailures.Load())
	if s.prover != nil {
		single("server_proofs_in_flight", "gauge", "Server proof signing slots in use.", len(s.prover.slots))
	}
	if s.attestStatus != nil {
		single("attestation_last_success_timestamp_seconds", "gauge", "Unix time of the last successful status list refresh, or zero.", s.attestStatus.LastSuccess())
	}
	family("openbao_requests_total", "counter", "OpenBao operations by final outcome, including retries in the same operation.")
	s.bao.RangeOperations(func(name string, success, failure uint64) {
		fmt.Fprintf(&b, "eap_enroll_openbao_requests_total{operation=%q,result=\"success\"} %d\n", name, success)
		fmt.Fprintf(&b, "eap_enroll_openbao_requests_total{operation=%q,result=\"error\"} %d\n", name, failure)
	})
	// Keep sorting and formatting off the request path.
	m.mu.Lock()
	requests, exchanges := maps.Clone(m.requests), maps.Clone(m.exchanges)
	m.mu.Unlock()
	if len(requests) > 0 {
		family("requests_total", "counter", "Enrollment handler successes and refusals before log sampling.")
		keys := slices.SortedFunc(maps.Keys(requests), func(a, b outcome) int {
			return cmp.Or(cmp.Compare(a.operation, b.operation), cmp.Compare(a.result, b.result))
		})
		for _, k := range keys {
			fmt.Fprintf(&b, "eap_enroll_requests_total{operation=%q,result=%q} %d\n", k.operation, k.result, requests[k])
		}
	}
	if len(exchanges) > 0 {
		family("authenticated_requests_total", "counter", "Requests passing device authentication by negotiated TLS group.")
		for _, group := range slices.Sorted(maps.Keys(exchanges)) {
			fmt.Fprintf(&b, "eap_enroll_authenticated_requests_total{group=%q} %d\n", group, exchanges[group])
		}
	}
	snapshot := m.snapshot.Load()
	up := 0
	if snapshot != nil {
		up = 1
		family("devices", "gauge", "Registered devices by local status.")
		fmt.Fprintf(&b, "eap_enroll_devices{status=\"enabled\"} %d\neap_enroll_devices{status=\"disabled\"} %d\n", snapshot.Enabled, snapshot.Disabled)
		single("pending_revocations", "gauge", "Unexpired unrevoked certificates of disabled devices or superseded credentials.", snapshot.PendingRevocations)
		single("active_credentials", "gauge", "Usable device credentials on enabled devices.", snapshot.Active)
		family("credentials_with_key", "gauge", "Usable device credentials with each type of additional key.")
		fmt.Fprintf(&b, "eap_enroll_credentials_with_key{algorithm=\"ml_dsa\"} %d\neap_enroll_credentials_with_key{algorithm=\"slh_dsa\"} %d\n", snapshot.MLDSA, snapshot.SLHDSA)
	}
	single("store_refresh_success", "gauge", "Whether the latest database metrics refresh succeeded.", up)
	io.WriteString(w, b.String())
}
