// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package openbao

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/nosini/eap-enroll-server/internal/config"
)

// TestTokenRevocation checks that a token replaced after a 403 and the
// token left at Close are revoked, and that a 403 for a fresh token (a
// policy denial) doesn't log in again.
func TestTokenRevocation(t *testing.T) {
	var (
		mu      sync.Mutex
		logins  int
		revoked []string
		refused = map[string]bool{}
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		token := r.Header.Get("X-Vault-Token")
		switch r.URL.Path {
		case "/v1/auth/approle/login":
			logins++
			fmt.Fprintf(w, `{"auth":{"client_token":"t%d","lease_duration":1200}}`, logins)
		case "/v1/auth/token/revoke-self":
			revoked = append(revoked, token)
			w.WriteHeader(http.StatusNoContent)
		case "/v1/kv/data/groups":
			if refused[token] {
				w.WriteHeader(http.StatusForbidden)
				json.NewEncoder(w).Encode(map[string]any{"errors": []string{"permission denied"}})
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": map[string]any{"alice": "staff"}}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := newTestClient(t, srv)
	now := time.Now()
	c.now = func() time.Time { return now }
	ctx := context.Background()
	check := func(step string, wantLogins int, wantRevoked ...string) {
		t.Helper()
		if err := c.wait(ctx); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		if logins != wantLogins || !slices.Equal(revoked, wantRevoked) {
			t.Errorf("%s: %d logins, revoked %v; want %d, %v", step, logins, revoked, wantLogins, wantRevoked)
		}
	}
	if _, err := c.EnabledUser(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	check("first request", 1)

	// t1 is a few minutes old when OpenBao refuses it: expired or
	// revoked, so log in again and revoke it.
	now = now.Add(2 * reloginAfter)
	mu.Lock()
	refused["t1"] = true
	mu.Unlock()
	if _, err := c.EnabledUser(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	check("after an old token was refused", 2, "t1")

	// A request that failed with a token another request has replaced
	// already uses the new one instead of logging in again.
	if token, err := c.currentToken(ctx, "t1"); err != nil || token != "t2" {
		t.Errorf("currentToken after replacement: %q, %v", token, err)
	}

	// t2 is fresh when OpenBao refuses it: the policy denies the
	// request, so the error comes back and t2 stays.
	mu.Lock()
	refused["t2"] = true
	mu.Unlock()
	if _, err := c.EnabledUser(ctx, "alice"); err == nil {
		t.Error("request refused by the policy succeeded")
	}
	check("after a fresh token was refused", 2, "t1")

	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	check("after Close", 2, "t1", "t2")
	// The successful retry after the first 403 counts once. Revoking
	// AppRole tokens is separate from revoking certificates.
	checkOperations(t, c, map[string][2]uint64{
		"login": {2, 0}, "user_lookup": {2, 1}, "revoke": {}, "rotate_crl": {}, "sign": {},
	})
}

func TestNewRequiresHTTPS(t *testing.T) {
	ca := filepath.Join(t.TempDir(), "ca.pem")
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{
		"http://openbao.example.org:8200",
		"https://u:p@openbao.example.org:8200",
		"https://openbao.example.org:8200?x=1",
		"https://:8200",
	} {
		if _, err := New(config.OpenBao{Address: address, CAFile: ca}); err == nil {
			t.Errorf("New accepted %s", address)
		}
	}
	if _, err := New(config.OpenBao{Address: "https://openbao.example.org:8200/", CAFile: ca}); err != nil {
		t.Errorf("https address with a trailing slash: %v", err)
	}
}

func TestNewRequiresCA(t *testing.T) {
	if _, err := New(config.OpenBao{Address: "https://openbao.example.org:8200"}); err == nil {
		t.Error("New accepted a configuration without ca_file")
	}
}

// newTestClient returns a client for a test server.
func newTestClient(t *testing.T, srv *httptest.Server) *Client {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	c, err := New(config.OpenBao{
		Address:        srv.URL,
		CAFile:         write("ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))),
		RoleIDFile:     write("role-id", "role"),
		SecretIDFile:   write("secret-id", "secret"),
		AppRoleMount:   "approle",
		KVMount:        "kv",
		UserGroupsPath: "groups",
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestRelogin checks what happens around a login that is cancelled,
// fails or hangs: the current token stays until a login succeeds, is
// revoked only once it has been replaced, and a hanging login blocks
// neither other requests nor Close beyond their own contexts.
func TestRelogin(t *testing.T) {
	var (
		mu        sync.Mutex
		logins    int
		failLogin bool
		hang      chan struct{} // a login waits for it to be closed
		revoked   []string
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		token := r.Header.Get("X-Vault-Token")
		switch r.URL.Path {
		case "/v1/auth/approle/login":
			h := hang
			mu.Unlock()
			if h != nil {
				<-h
			}
			mu.Lock()
			defer mu.Unlock()
			if failLogin {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			logins++
			fmt.Fprintf(w, `{"auth":{"client_token":"t%d","lease_duration":1200}}`, logins)
		case "/v1/auth/token/revoke-self":
			defer mu.Unlock()
			revoked = append(revoked, token)
			w.WriteHeader(http.StatusNoContent)
		case "/v1/kv/data/groups":
			mu.Unlock()
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": map[string]any{"alice": "staff"}}})
		default:
			mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := newTestClient(t, srv)
	var clock sync.Mutex
	now := time.Now()
	c.now = func() time.Time { clock.Lock(); defer clock.Unlock(); return now }
	advance := func(d time.Duration) { clock.Lock(); defer clock.Unlock(); now = now.Add(d) }
	ctx := context.Background()
	check := func(step string, wantLogins int, wantToken string, wantRevoked ...string) {
		t.Helper()
		if err := c.wait(ctx); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		token := c.token
		c.mu.Unlock()
		mu.Lock()
		defer mu.Unlock()
		if logins != wantLogins || token != wantToken || !slices.Equal(revoked, wantRevoked) {
			t.Errorf("%s: %d logins, token %q, revoked %v; want %d, %q, %v",
				step, logins, token, revoked, wantLogins, wantToken, wantRevoked)
		}
	}
	if _, err := c.EnabledUser(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	check("first request", 1, "t1")

	// A login due for renewal (lease 20m, renewed 4m early) started by a
	// request that is cancelled still completes; t1 is revoked only
	// because t2 replaced it.
	advance(16*time.Minute + time.Second)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	c.EnabledUser(cancelled, "alice")
	check("cancelled request at renewal", 2, "t2", "t1")

	// A failed renewal keeps t2 and uses it until its lease ends.
	mu.Lock()
	failLogin = true
	mu.Unlock()
	advance(16*time.Minute + time.Second)
	if _, err := c.EnabledUser(ctx, "alice"); err != nil {
		t.Errorf("request after a failed renewal: %v", err)
	}
	check("failed renewal", 2, "t2", "t1")
	advance(4 * time.Minute)
	if _, err := c.EnabledUser(ctx, "alice"); err == nil {
		t.Error("request with an expired token and a failed login succeeded")
	}
	check("failed login after the lease", 2, "t2", "t1")

	// A hanging login: the request that waits for it, a second one and
	// Close give up when their contexts end.
	mu.Lock()
	failLogin = false
	hang = make(chan struct{})
	mu.Unlock()
	for _, name := range []string{"first request", "second request"} {
		short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		start := time.Now()
		_, err := c.EnabledUser(short, "alice")
		cancel()
		if err == nil || time.Since(start) > 2*time.Second {
			t.Errorf("%s during a hanging login: %v after %v", name, err, time.Since(start))
		}
	}
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	start := time.Now()
	err := c.Close(short)
	cancel()
	if err == nil || time.Since(start) > 2*time.Second {
		t.Errorf("Close during a hanging login: %v after %v", err, time.Since(start))
	}
	// Once the login finishes, its token replaces t2, and Close revokes it.
	mu.Lock()
	close(hang)
	hang = nil
	mu.Unlock()
	check("hanging login finished", 3, "t3", "t1", "t2")
	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	check("after Close", 3, "", "t1", "t2", "t3")
}

// TestCloseDoesNotWaitForOldRevoke checks that a slow best-effort
// revocation of a replaced token doesn't stop Close from revoking the
// current token within its deadline.
func TestCloseDoesNotWaitForOldRevoke(t *testing.T) {
	var (
		mu             sync.Mutex
		logins         int
		revoked        []string
		oldRevokeStart = make(chan struct{}, 1)
		oldRevokeDone  = make(chan struct{})
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("X-Vault-Token")
		switch r.URL.Path {
		case "/v1/auth/approle/login":
			mu.Lock()
			logins++
			n := logins
			mu.Unlock()
			fmt.Fprintf(w, `{"auth":{"client_token":"t%d","lease_duration":1200}}`, n)
		case "/v1/auth/token/revoke-self":
			if token == "t1" {
				select {
				case oldRevokeStart <- struct{}{}:
				default:
				}
				<-oldRevokeDone
			}
			mu.Lock()
			revoked = append(revoked, token)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case "/v1/kv/data/groups":
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": map[string]any{"alice": "staff"}}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := newTestClient(t, srv)
	var clock sync.Mutex
	now := time.Now()
	c.now = func() time.Time { clock.Lock(); defer clock.Unlock(); return now }
	ctx := context.Background()

	if _, err := c.EnabledUser(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	clock.Lock()
	now = now.Add(16*time.Minute + time.Second)
	clock.Unlock()
	if _, err := c.EnabledUser(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	<-oldRevokeStart

	// t1's best-effort revocation is hung; Close must still revoke t2 promptly.
	short, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := c.Close(short); err != nil {
		t.Fatalf("Close while old token revoke hangs: %v", err)
	}
	mu.Lock()
	got := slices.Clone(revoked)
	mu.Unlock()
	if !slices.Equal(got, []string{"t2"}) {
		t.Errorf("revoked = %v, want [t2]", got)
	}
	close(oldRevokeDone)
	if err := c.wait(ctx); err != nil {
		t.Fatal(err)
	}
}

// Each pair holds successes and failures, in RangeOperations order.
func checkOperations(t *testing.T, c *Client, want map[string][2]uint64) {
	t.Helper()
	got := make(map[string][2]uint64)
	c.RangeOperations(func(name string, success, failure uint64) {
		if _, exists := got[name]; exists {
			t.Errorf("duplicate operation %q", name)
		}
		got[name] = [2]uint64{success, failure}
	})
	if !maps.Equal(got, want) {
		t.Errorf("operations %v, want %v", got, want)
	}
}

func TestRangeOperations(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/auth/approle/login", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"auth":{"client_token":%q,"lease_duration":1200}}`, rand.Text())
	})
	mux.HandleFunc("GET /v1/kv/data/groups", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":{"data":{"alice":"disabled"}}}`)
	})
	mux.HandleFunc("POST /v1/pki/revoke", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /v1/pki/crl/rotate", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	c := newTestClient(t, srv)
	for _, user := range []string{"alice", "missing"} {
		if _, err := c.EnabledUser(t.Context(), user); !errors.Is(err, ErrUserNotEnabled) {
			t.Fatalf("lookup: %v", err)
		}
	}
	if err := c.Revoke(t.Context(), "pki", "ab12"); err != nil {
		t.Fatal(err)
	}
	var response *Error
	if err := c.RotateCRL(t.Context(), "pki"); !errors.As(err, &response) || response.Status != http.StatusServiceUnavailable {
		t.Fatalf("rotation: %v", err)
	}
	checkOperations(t, c, map[string][2]uint64{
		"login": {1, 0}, "user_lookup": {2, 0}, "revoke": {1, 0}, "rotate_crl": {0, 1}, "sign": {},
	})
}
