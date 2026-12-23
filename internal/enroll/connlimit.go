// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package enroll

import (
	"log/slog"
	"net"
	"sync"
	"time"
)

// Connection limits: at most maxConnsPerIP concurrent connections per
// client address (IPv6 by /64, as in the rate limiter) and at most
// maxConnsTotal overall. A connection over a limit is closed at once.
const (
	maxConnsPerIP = 16
	maxConnsTotal = 512
)

// connLimiter counts open connections, in total and per client key.
type connLimiter struct {
	metrics    *metrics
	mu         sync.Mutex
	perIPLimit int
	totalLimit int
	perIP      map[string]int
	total      int
	log        *slog.Logger
	sampler    *logSampler
	now        func() time.Time
}

func newConnLimiter(perIPLimit, totalLimit int, log *slog.Logger, sampler *logSampler, now func() time.Time) *connLimiter {
	return &connLimiter{
		perIPLimit: perIPLimit, totalLimit: totalLimit,
		perIP: make(map[string]int),
		log:   log, sampler: sampler, now: now,
	}
}

func (l *connLimiter) acquire(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.perIP[key] >= l.perIPLimit || l.total >= l.totalLimit {
		return false
	}
	l.perIP[key]++
	l.total++
	if l.metrics != nil {
		l.metrics.connections.Add(1)
	}
	return true
}

func (l *connLimiter) release(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n := l.perIP[key]; n <= 1 {
		delete(l.perIP, key)
	} else {
		l.perIP[key] = n - 1
	}
	if l.total > 0 {
		l.total--
		if l.metrics != nil {
			l.metrics.connections.Add(-1)
		}
	}
}

// refused logs an over-limit refusal, sampled like the rate_limited
// lines so a flood of connections cannot drown the journal either.
func (l *connLimiter) refused(remote, key string) {
	if l.metrics != nil {
		l.metrics.refused.Add(1)
	}
	if l.log == nil {
		return
	}
	now := time.Now
	if l.now != nil {
		now = l.now
	}
	allowed, suppressed := l.sampler.allow(now())
	if !allowed {
		return
	}
	l.log.Warn("connection_refused", "remote", remote, "client", key)
	if suppressed > 0 {
		l.log.Warn("connection_refused_suppressed", "count", suppressed)
	}
}

// limitedListener wraps a listener and refuses connections over the
// limits by closing them at once. Accept keeps waiting for the next
// connection instead of failing, so one client cannot stall others.
type limitedListener struct {
	net.Listener
	limiter *connLimiter
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		key := clientKey(conn.RemoteAddr().String())
		if l.limiter.acquire(key) {
			return &limitedConn{Conn: conn, limiter: l.limiter, key: key}, nil
		}
		l.limiter.refused(conn.RemoteAddr().String(), key)
		conn.Close()
	}
}

// limitedConn releases its count exactly once, when it is closed.
type limitedConn struct {
	net.Conn
	limiter *connLimiter
	key     string
	once    sync.Once
	err     error
}

func (c *limitedConn) Close() error {
	c.once.Do(func() {
		c.limiter.release(c.key)
		c.err = c.Conn.Close()
	})
	return c.err
}

// Listen opens the service's address and wraps it in the connection
// limits.
func (s *Service) Listen() (net.Listener, error) {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return nil, err
	}
	return s.WrapListener(ln), nil
}

// WrapListener puts the connection limits on ln.
func (s *Service) WrapListener(ln net.Listener) net.Listener {
	limiter := newConnLimiter(maxConnsPerIP, maxConnsTotal, s.log, s.connLog,
		func() time.Time { return s.clockNow() })
	limiter.metrics = &s.metrics
	return &limitedListener{Listener: ln, limiter: limiter}
}
