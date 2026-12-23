// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package enroll

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

// Rate limits. Enrollment is rare (a phone enrolls once and renews every
// few weeks), so these are tight.
const (
	// Every POST: a token bucket per client.
	postRate  = 10.0 / 60 // tokens per second
	postBurst = 5

	// Authenticated requests: a token bucket per device, with the same
	// rate but a larger burst, since setting up a phone takes several
	// requests in a row (profile, Wi-Fi certificate, confirmation,
	// retries). What a device can be issued is capped separately.
	deviceBurst = 10

	// server/proof: a token bucket of its own per client. A phone asks
	// for a proof on every connection, one per request, and may share its
	// address with others; at this rate one address costs less than 3% of
	// a CPU core.
	proofRate  = 30.0 / 60
	proofBurst = 30

	// Wrong, used or expired codes: a client with codeFailLimit failures
	// within codeFailWindow (any such span, not fixed windows) is blocked
	// for codeBlock.
	codeFailLimit  = 5
	codeFailWindow = 15 * time.Minute
	codeBlock      = 15 * time.Minute

	// Wrong codes from all clients together: globalFailLimit within
	// globalFailWindow only logs one warning; it never refuses anything,
	// because a usable code is an unguessable secret.
	globalFailLimit  = 30
	globalFailWindow = 15 * time.Minute

	// Entries idle this long are dropped. The map holds at most
	// maxClients entries; when it is full, entries are evicted, never
	// refused.
	idleExpiry = 30 * time.Minute
	maxClients = 65536

	// evictScan bounds how many entries a full map is scanned for an
	// unblocked one to evict.
	evictScan = 256
)

type clientState struct {
	tokens float64
	last   time.Time
	// failures are the times of the client's last failures since its
	// last block, at most codeFailLimit.
	failures     []time.Time
	blockedUntil time.Time
}

type limiter struct {
	mu           sync.Mutex
	clients      map[string]*clientState
	max          int     // maxClients, lower in tests
	rate         float64 // tokens per second
	burst        float64 // bucket size
	lastSweep    time.Time
	globalFails  int
	globalStart  time.Time
	globalWarned bool
}

func newLimiter(rate, burst float64) *limiter {
	return &limiter{clients: make(map[string]*clientState), max: maxClients, rate: rate, burst: burst}
}

// clientKey groups IPv6 clients by /64, since one host usually has a
// whole /64.
func clientKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	addr = addr.Unmap()
	if addr.Is6() {
		p, _ := addr.WithZone("").Prefix(64)
		return p.String()
	}
	return addr.String()
}

// sweep drops entries that have been idle and aren't blocked.
func (l *limiter) sweep(now time.Time) {
	for k, s := range l.clients {
		if now.Sub(s.last) > idleExpiry && now.After(s.blockedUntil) {
			delete(l.clients, k)
		}
	}
	l.lastSweep = now
}

// evict makes room for a new key in a full map. It prefers an entry that
// isn't blocked, scanning at most evictScan entries in map order; if all
// of those are blocked, it evicts the first one seen.
func (l *limiter) evict(now time.Time) {
	var first, unblocked string
	scanned := 0
	for k, s := range l.clients {
		if scanned == 0 {
			first = k
		}
		scanned++
		if !now.Before(s.blockedUntil) {
			unblocked = k
			break
		}
		if scanned >= evictScan {
			break
		}
	}
	if unblocked != "" {
		delete(l.clients, unblocked)
	} else if first != "" {
		delete(l.clients, first)
	}
}

// state returns the client's entry, creating it if needed. It never
// returns nil: in a full map, an entry is evicted to make room.
func (l *limiter) state(key string, now time.Time) *clientState {
	// Sweeping is a full scan, so at most once a minute: sweeping on every
	// new key of a full map would let new addresses buy CPU time under
	// the lock.
	if now.Sub(l.lastSweep) > time.Minute {
		l.sweep(now)
	}
	s := l.clients[key]
	if s == nil {
		if len(l.clients) >= l.max {
			l.evict(now)
		}
		s = &clientState{tokens: l.burst, last: now}
		l.clients[key] = s
	}
	return s
}

// allow takes a token for a POST; if none is left it returns how long to
// wait.
func (l *limiter) allow(key string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.take(l.state(key, now), now)
}

// take is allow on a client's entry, with l.mu held. Requests read the
// clock before taking the lock, so now may be a little older than the
// entry's last update; the bucket then neither refills nor goes back.
func (l *limiter) take(s *clientState, now time.Time) (bool, time.Duration) {
	if elapsed := now.Sub(s.last); elapsed > 0 {
		s.tokens = min(l.burst, s.tokens+elapsed.Seconds()*l.rate)
		s.last = now
	}
	if s.tokens < 1 {
		return false, time.Duration((1-s.tokens)/l.rate*float64(time.Second)) + time.Second
	}
	s.tokens--
	return true, 0
}

// codeRefused charges a wrong, used or expired code to the client, in one
// step so that concurrent requests can't all pass the checks before any
// failure is counted. A blocked client is refused with the rest of its
// block, without taking a token. Otherwise a token is taken (or the wait
// for one returned) and the failure counted as codeFailed does. ok means
// the refusal may be answered as it is: the client hasn't been blocked
// before this attempt and its bucket had a token.
func (l *limiter) codeRefused(key string, now time.Time) (ok bool, wait time.Duration, warn bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.state(key, now)
	if now.Before(s.blockedUntil) {
		return false, s.blockedUntil.Sub(now), false
	}
	if ok, wait := l.take(s, now); !ok {
		return false, wait, false
	}
	return true, 0, l.fail(s, now)
}

// codeFailed records a wrong, used or expired code. It returns true when
// the global failure count has just reached globalFailLimit in this
// window, so the caller logs one warning; it never refuses anything.
func (l *limiter) codeFailed(key string, now time.Time) (warn bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.fail(l.state(key, now), now)
}

// fail is codeFailed on a client's entry, with l.mu held.
func (l *limiter) fail(s *clientState, now time.Time) (warn bool) {
	if now.Sub(l.globalStart) >= globalFailWindow {
		l.globalStart, l.globalFails, l.globalWarned = now, 0, false
	}
	l.globalFails++
	if l.globalFails >= globalFailLimit && !l.globalWarned {
		l.globalWarned = true
		warn = true
	}
	if len(s.failures) == codeFailLimit {
		s.failures = append(s.failures[:0], s.failures[1:]...)
	}
	s.failures = append(s.failures, now)
	if len(s.failures) == codeFailLimit && now.Sub(s.failures[0]) < codeFailWindow {
		s.blockedUntil = now.Add(codeBlock)
		s.failures = s.failures[:0]
	}
	return warn
}
