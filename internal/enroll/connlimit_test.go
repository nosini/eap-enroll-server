// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package enroll

import (
	"bytes"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestConnLimiterCounts(t *testing.T) {
	l := newConnLimiter(2, 3, nil, nil, nil)
	if !l.acquire("a") || !l.acquire("a") {
		t.Fatal("first two from a refused")
	}
	if l.acquire("a") {
		t.Error("third from a allowed over the per-IP limit")
	}
	if !l.acquire("b") {
		t.Error("first from b refused")
	}
	if l.acquire("c") {
		t.Error("over the global limit allowed")
	}
	l.release("a")
	if !l.acquire("c") {
		t.Error("c refused after a release freed a global slot")
	}
	l.release("a")
	l.release("b")
	l.release("c")
	l.release("c") // releasing twice at the limiter level stays sane
	if l.total != 0 || len(l.perIP) != 0 {
		t.Errorf("counts after releasing everything: total %d, per-IP %v", l.total, l.perIP)
	}
}

// wrapTestListener starts a limited listener and accepts on a goroutine.
func wrapTestListener(t *testing.T, limiter *connLimiter) (net.Listener, <-chan net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	wrapped := &limitedListener{Listener: ln, limiter: limiter}
	accepted := make(chan net.Conn, 16)
	go func() {
		for {
			conn, err := wrapped.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	t.Cleanup(func() { wrapped.Close() })
	return wrapped, accepted
}

func dialExpectAccepted(t *testing.T, addr string, accepted <-chan net.Conn) (net.Conn, net.Conn) {
	t.Helper()
	client, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case conn := <-accepted:
		return client, conn
	case <-time.After(2 * time.Second):
		client.Close()
		t.Fatal("connection not accepted")
		return nil, nil
	}
}

// dialExpectClosed connects and waits until the server closes the
// connection (an over-limit refusal), which must be prompt.
func dialExpectClosed(t *testing.T, addr string) {
	t.Helper()
	client, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("over-limit connection was not closed")
	}
}

func TestLimitedListenerPerIPLimitAndDoubleClose(t *testing.T) {
	var logs lockedBuffer
	now := time.Now()
	sampler := newLogSampler(sampleLimit, sampleWindow)
	limiter := newConnLimiter(1, 512, newJSONLogger(&logs), sampler, func() time.Time { return now })
	limiter.metrics = &metrics{}
	wrapped, accepted := wrapTestListener(t, limiter)

	client1, server1 := dialExpectAccepted(t, wrapped.Addr().String(), accepted)
	defer client1.Close()
	// A second concurrent connection from the same address is closed.
	dialExpectClosed(t, wrapped.Addr().String())
	if limiter.metrics.connections.Load() != 1 || limiter.metrics.refused.Load() != 1 {
		t.Error("incorrect metrics after refusing second connection")
	}
	// Closing returns the slot exactly once.
	if err := server1.Close(); err != nil {
		t.Fatal(err)
	}
	if err := server1.Close(); err != nil {
		t.Fatal(err)
	}
	limiter.mu.Lock()
	total, perIP := limiter.total, len(limiter.perIP)
	limiter.mu.Unlock()
	if limiter.metrics.connections.Load() != 0 {
		t.Error("open connection gauge after double close")
	}
	if total != 0 || perIP != 0 {
		t.Fatalf("double Close left total %d, per-IP entries %d", total, perIP)
	}
	client2, server2 := dialExpectAccepted(t, wrapped.Addr().String(), accepted)
	defer client2.Close()
	defer server2.Close()
	dialExpectClosed(t, wrapped.Addr().String())

	if n := countLogLines(logs.String(), "connection_refused", ""); n != 2 {
		t.Errorf("connection_refused logged %d times, want 2:\n%s", n, logs.String())
	}
}

func TestLimitedListenerGlobalLimit(t *testing.T) {
	limiter := newConnLimiter(maxConnsPerIP, 1, nil, nil, nil)
	wrapped, accepted := wrapTestListener(t, limiter)

	client1, server1 := dialExpectAccepted(t, wrapped.Addr().String(), accepted)
	defer client1.Close()
	dialExpectClosed(t, wrapped.Addr().String())
	server1.Close()
	// The global slot is free again.
	client2, server2 := dialExpectAccepted(t, wrapped.Addr().String(), accepted)
	defer client2.Close()
	defer server2.Close()
}

func TestLimitedListenerRefusalsSampled(t *testing.T) {
	// The listener logs from its own goroutine.
	var logs lockedBuffer
	var now atomic.Int64
	now.Store(time.Now().UnixNano())
	sampler := newLogSampler(sampleLimit, sampleWindow)
	limiter := newConnLimiter(1, 512, newJSONLogger(&logs), sampler, func() time.Time { return time.Unix(0, now.Load()) })
	wrapped, accepted := wrapTestListener(t, limiter)

	client1, server1 := dialExpectAccepted(t, wrapped.Addr().String(), accepted)
	defer client1.Close()
	defer server1.Close()
	for range sampleLimit + 2 {
		dialExpectClosed(t, wrapped.Addr().String())
	}
	if n := countLogLines(logs.String(), "connection_refused", ""); n != sampleLimit {
		t.Errorf("connection_refused logged %d times, want %d", n, sampleLimit)
	}
	now.Add(int64(sampleWindow + time.Second))
	dialExpectClosed(t, wrapped.Addr().String())
	if n := countLogLines(logs.String(), "connection_refused", ""); n != sampleLimit+1 {
		t.Errorf("connection_refused after the window logged %d times", n)
	}
	if c := suppressedCount(logs.String(), "connection_refused_suppressed"); c != 2 {
		t.Errorf("connection_refused_suppressed count %d, want 2", c)
	}
}

// lockedBuffer is a bytes.Buffer safe for concurrent use.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
