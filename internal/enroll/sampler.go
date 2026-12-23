// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package enroll

import (
	"log/slog"
	"strings"
	"sync"
	"time"
)

// Log sampling for floods of unauthenticated requests: at most
// sampleLimit lines per sampleWindow are logged, the rest are counted
// and reported once by the next logged line in a later window.
const (
	sampleLimit  = 10
	sampleWindow = time.Minute
)

// logSampler allows up to limit events per window and counts the rest.
// The caller supplies the time, so tests can drive it with a fake clock.
type logSampler struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	start   time.Time
	count   int
	dropped int
}

func newLogSampler(limit int, window time.Duration) *logSampler {
	return &logSampler{limit: limit, window: window}
}

// newSamplers are the samplers for the lines anyone can cause without
// limit, by refusal reason or event (logSampled).
func newSamplers() map[string]*logSampler {
	m := make(map[string]*logSampler)
	for _, name := range []string{"rate_limited", "busy", "bad_path", "pq_key_exchange_required", "cacerts", "server_proof"} {
		m[name] = newLogSampler(sampleLimit, sampleWindow)
	}
	return m
}

// allow reports whether an event at now may be logged. When it is the
// first logged event of a new window, it also returns how many events
// the previous window dropped, for a suppressed-count log line.
func (s *logSampler) allow(now time.Time) (bool, int) {
	if s == nil {
		return true, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.start.IsZero() || !now.Before(s.start.Add(s.window)) {
		suppressed := s.dropped
		s.start = now
		s.count = 1
		s.dropped = 0
		return true, suppressed
	}
	if s.count < s.limit {
		s.count++
		return true, 0
	}
	s.dropped++
	return false, 0
}

// sampledErrorWriter forwards http.Server.ErrorLog lines to the audit
// logger, sampling TLS handshake failures: an unauthenticated flood of
// them must not drown audit events in the journal. Other lines pass
// through unchanged. The next handshake line logged after a window in
// which lines were dropped is followed by one
// tls_handshake_errors_suppressed line with the dropped count.
type sampledErrorWriter struct {
	log     *slog.Logger
	sampler *logSampler
	now     func() time.Time
}

func (w *sampledErrorWriter) Write(p []byte) (int, error) {
	now := time.Now
	if w.now != nil {
		now = w.now
	}
	for _, line := range strings.Split(string(p), "\n") {
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "http: TLS handshake error") {
			allowed, suppressed := w.sampler.allow(now())
			if !allowed {
				continue
			}
			w.log.Warn(line)
			if suppressed > 0 {
				w.log.Warn("tls_handshake_errors_suppressed", "count", suppressed)
			}
			continue
		}
		w.log.Warn(line)
	}
	return len(p), nil
}
