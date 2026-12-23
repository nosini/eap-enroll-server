// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package openbao is a minimal OpenBao client for the calls the service
// makes: AppRole login, PKI sign/revoke/crl rotate and one KV v2 read.
package openbao

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nosini/eap-enroll-server/internal/config"
)

// requestTimeout bounds every single OpenBao request.
const requestTimeout = 20 * time.Second

// maxResponse bounds the size of a response body that is read.
const maxResponse = 1 << 20

// ErrUserNotEnabled means the user is missing from the user-groups map or
// is in the disabled group.
var ErrUserNotEnabled = errors.New("user is not enabled")

// disabledGroup is the group name that disables a user.
const disabledGroup = "disabled"

// usernamePattern is what FreeRADIUS's deployment accepts as a username.
var usernamePattern = regexp.MustCompile(`^[A-Za-z0-9._@-]+$`)

// Error is a non-2xx answer from OpenBao. Messages are OpenBao's "errors"
// strings, which don't contain secrets.
type Error struct {
	Method   string
	Path     string
	Status   int
	Messages []string
}

func (e *Error) Error() string {
	msg := fmt.Sprintf("openbao %s %s: HTTP %d", e.Method, e.Path, e.Status)
	if len(e.Messages) > 0 {
		msg += ": " + strings.Join(e.Messages, "; ")
	}
	return msg
}

// Client talks to OpenBao with an AppRole token it obtains and renews by
// logging in again.
type Client struct {
	loginStats, signStats, revokeStats, rotateStats, userStats operations

	cfg  config.OpenBao
	base *url.URL
	http *http.Client

	now func() time.Time

	// mu guards the fields below; it is never held across a request.
	mu       sync.Mutex
	token    string
	loggedIn time.Time
	renewAt  time.Time // log in again from here on
	expires  time.Time // the token's lease ends
	// login is the login in progress, if any; requests that need a new
	// token wait for it instead of starting their own.
	login *loginCall
	// pending counts background work (a login and revoking the token it
	// replaced); idle is closed when it drops to 0.
	pending int
	idle    chan struct{}
}

// loginCall is one login, shared by the requests waiting for it. done is
// closed when token and err are set.
type loginCall struct {
	done  chan struct{}
	token string
	err   error
}

// reloginAfter is how old a token must be before a 403 counts as expired
// or revoked. A younger one was refused by the policy (for example a TTL
// spelled differently from the policy's), and logging in again would only
// revoke the token other requests are using.
const reloginAfter = time.Minute

// New creates a client; it doesn't contact OpenBao yet.
func New(cfg config.OpenBao) (*Client, error) {
	// Every login sends the secret ID to this address, and every request
	// the token: TLS only, and nothing that would go along with them.
	address := strings.TrimRight(cfg.Address, "/")
	if err := config.CheckHTTPSURL(address, config.URLPath); err != nil {
		return nil, fmt.Errorf("openbao: address: %w", err)
	}
	base, err := url.Parse(address)
	if err != nil {
		return nil, err
	}
	// Only the configured CA is trusted, never the system roots: every
	// login sends the secret ID to this server.
	if cfg.CAFile == "" {
		return nil, errors.New("openbao: ca_file is required")
	}
	certs, err := config.ReadCertificates(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	// TLS 1.3 only, hybrid post-quantum key exchange first: the AppRole
	// secret ID goes over every login, and neither P-256 nor plain
	// X25519 is offered.
	tlsConfig := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.CurveP384, tls.CurveP521},
		ServerName:       cfg.TLSServerName, RootCAs: pool,
	}
	transport := &http.Transport{
		TLSClientConfig:     tlsConfig,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConns:        4,
		IdleConnTimeout:     60 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	return &Client{
		cfg:  cfg,
		base: base,
		now:  time.Now,
		http: &http.Client{
			Transport: transport,
			// OpenBao doesn't redirect these calls; a redirect would
			// send the token elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func readSecretFile(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(raw))
	if v == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return v, nil
}

// raw sends one request and decodes a JSON answer into out (if not nil).
func (c *Client) raw(ctx context.Context, method, path, token string, body, out any) error {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	}
	u := *c.base
	u.Path = c.base.Path + "/v1/" + path
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// The URL holds no secrets; the error may name it.
		return fmt.Errorf("openbao %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return fmt.Errorf("openbao %s %s: %w", method, path, err)
	}
	if len(data) > maxResponse {
		return fmt.Errorf("openbao %s %s: response too large", method, path)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := &Error{Method: method, Path: path, Status: resp.StatusCode}
		var body struct {
			Errors []string `json:"errors"`
		}
		if json.Unmarshal(data, &body) == nil {
			e.Messages = body.Errors
		}
		return e
	}
	if out == nil || len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("openbao %s %s: invalid JSON answer", method, path)
	}
	return nil
}

// currentToken returns a valid token, logging in when there is none or it
// is about to expire. failed is a token OpenBao refused: it is replaced
// unless another request has replaced it already or it is younger than
// reloginAfter (then the same token comes back).
//
// The login runs in the background, detached from ctx, and is shared by
// all requests that need it; ctx only bounds how long this request waits
// for it. The current token stays until a login succeeds; the token it
// replaces is then revoked, so it doesn't stay usable until its TTL ends.
// If the login fails, a token that is only due for renewal is still used
// until its lease ends, unless it is the one OpenBao refused.
func (c *Client) currentToken(ctx context.Context, failed string) (string, error) {
	c.mu.Lock()
	now := c.now()
	if c.token != "" && now.Before(c.renewAt) && (c.token != failed || now.Sub(c.loggedIn) < reloginAfter) {
		token := c.token
		c.mu.Unlock()
		return token, nil
	}
	call := c.login
	if call == nil {
		call = &loginCall{done: make(chan struct{})}
		c.login = call
		c.started()
		go c.runLogin(context.WithoutCancel(ctx), call)
	}
	c.mu.Unlock()

	select {
	case <-call.done:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	if call.err == nil {
		return call.token, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && c.token != failed && c.now().Before(c.expires) {
		return c.token, nil
	}
	return "", call.err
}

// runLogin performs a shared login, installs its token and then revokes
// the one it replaced.
func (c *Client) runLogin(ctx context.Context, call *loginCall) {
	defer c.finished()
	token, lease, err := c.logIn(ctx)
	var old string
	c.mu.Lock()
	if err == nil {
		// Log in again well before the token expires; a token without
		// a lease (0) is still renewed every few minutes.
		margin := min(lease/5, 5*time.Minute)
		if lease <= 0 {
			lease, margin = 5*time.Minute, 0
		}
		old = c.token
		c.token = token
		c.loggedIn = c.now()
		c.renewAt = c.loggedIn.Add(lease - margin)
		c.expires = c.loggedIn.Add(lease)
	}
	c.login = nil
	call.token, call.err = token, err
	c.mu.Unlock()
	close(call.done)
	if old != "" && old != token {
		// Best effort: the old token may be invalid already (that's why
		// a request failed), and it expires anyway.
		c.revokeToken(ctx, old)
	}
}

// started and finished count background work; c.mu must be held for
// started.
func (c *Client) started() {
	if c.pending == 0 {
		c.idle = make(chan struct{})
	}
	c.pending++
}

func (c *Client) finished() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pending--
	if c.pending == 0 {
		close(c.idle)
	}
}

// wait waits until no background work is left, or ctx ends.
func (c *Client) wait(ctx context.Context) error {
	c.mu.Lock()
	idle := c.idle
	pending := c.pending
	c.mu.Unlock()
	if pending == 0 {
		return nil
	}
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// revokeToken revokes a token with its own revoke-self call; errors are
// ignored.
func (c *Client) revokeToken(ctx context.Context, token string) {
	c.raw(ctx, http.MethodPost, "auth/token/revoke-self", token, nil, nil)
}

// Close waits for a login in progress, so its token isn't left behind,
// and revokes the current token. It doesn't wait for best-effort
// revocation of already-replaced tokens, so a slow one can't keep the
// current token from being revoked. The client logs in again if it is
// used afterwards.
func (c *Client) Close(ctx context.Context) error {
	var token string
	for {
		c.mu.Lock()
		call := c.login
		if call == nil {
			token = c.token
			c.token = ""
			c.mu.Unlock()
			break
		}
		c.mu.Unlock()
		select {
		case <-call.done:
		case <-ctx.Done():
			return fmt.Errorf("openbao: waiting for a login: %w", ctx.Err())
		}
	}
	if token == "" {
		return nil
	}
	return c.raw(ctx, http.MethodPost, "auth/token/revoke-self", token, nil, nil)
}

// logIn logs in with the AppRole and returns the token and its lease.
func (c *Client) logIn(ctx context.Context) (token string, ttl time.Duration, err error) {
	defer func() { c.loginStats.record(err) }()
	roleID, err := readSecretFile(c.cfg.RoleIDFile)
	if err != nil {
		return "", 0, fmt.Errorf("role ID: %w", err)
	}
	secretID, err := readSecretFile(c.cfg.SecretIDFile)
	if err != nil {
		return "", 0, fmt.Errorf("secret ID: %w", err)
	}
	var resp struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int64  `json:"lease_duration"`
		} `json:"auth"`
	}
	err = c.raw(ctx, http.MethodPost, "auth/"+c.cfg.AppRoleMount+"/login", "",
		map[string]string{"role_id": roleID, "secret_id": secretID}, &resp)
	if err != nil {
		return "", 0, err
	}
	if resp.Auth.ClientToken == "" {
		return "", 0, errors.New("openbao login: no token in the answer")
	}
	return resp.Auth.ClientToken, time.Duration(resp.Auth.LeaseDuration) * time.Second, nil
}

// call sends an authenticated request; on 403 it logs in again once and
// retries, since an expired or revoked token also answers 403, unless the
// token is too young for that (reloginAfter).
func (c *Client) call(ctx context.Context, method, path string, body, out any) error {
	token, err := c.currentToken(ctx, "")
	if err != nil {
		return err
	}
	err = c.raw(ctx, method, path, token, body, out)
	var e *Error
	if errors.As(err, &e) && e.Status == http.StatusForbidden {
		next, lerr := c.currentToken(ctx, token)
		if lerr != nil {
			return lerr
		}
		if next == token {
			// Too young to have expired: the policy refused it.
			return err
		}
		err = c.raw(ctx, method, path, next, body, out)
	}
	return err
}

// SignRequest is the body of <mount>/sign/<role>.
type SignRequest struct {
	CSR               string `json:"csr"`
	CommonName        string `json:"common_name"`
	URISANs           string `json:"uri_sans,omitempty"`
	ExcludeCNFromSANs bool   `json:"exclude_cn_from_sans"`
	TTL               string `json:"ttl"`
}

// Signed is a certificate OpenBao issued, with the chain it returned.
type Signed struct {
	Certificate *x509.Certificate
	Chain       []*x509.Certificate
}

// IssuedError means OpenBao answered a sign request, so it may have
// issued a certificate, but the answer can't be used. Serial (SerialText
// form) is the issued certificate's serial if the answer names one; the
// caller must revoke it.
type IssuedError struct {
	Serial string
	Err    error
}

func (e *IssuedError) Error() string { return "openbao sign: " + e.Err.Error() }

func (e *IssuedError) Unwrap() error { return e.Err }

// Sign signs a PEM CSR with mount/role. If OpenBao answers but the answer
// is unusable, the error is an *IssuedError.
func (c *Client) Sign(ctx context.Context, mount, role string, req SignRequest) (signed *Signed, err error) {
	defer func() { c.signStats.record(err) }()
	var resp struct {
		Data struct {
			Certificate  string   `json:"certificate"`
			CAChain      []string `json:"ca_chain"`
			IssuingCA    string   `json:"issuing_ca"`
			SerialNumber string   `json:"serial_number"`
		} `json:"data"`
	}
	if err := c.call(ctx, http.MethodPost, mount+"/sign/"+role, req, &resp); err != nil {
		return nil, err
	}
	leaf, err := parsePEMCertificates(resp.Data.Certificate)
	if err != nil || len(leaf) != 1 {
		if err == nil {
			err = fmt.Errorf("%d certificates", len(leaf))
		}
		return nil, &IssuedError{Serial: serialFromAnswer(resp.Data.SerialNumber, leaf),
			Err: fmt.Errorf("answer has no single certificate: %w", err)}
	}
	// A serial must be positive (RFC 5280); without one, the certificate
	// can't be recorded or revoked by serial.
	if leaf[0].SerialNumber == nil || leaf[0].SerialNumber.Sign() <= 0 {
		return nil, &IssuedError{Serial: serialFromAnswer(resp.Data.SerialNumber, nil),
			Err: errors.New("certificate's serial number isn't positive")}
	}
	chainPEM := resp.Data.CAChain
	if len(chainPEM) == 0 && resp.Data.IssuingCA != "" {
		chainPEM = []string{resp.Data.IssuingCA}
	}
	var chain []*x509.Certificate
	for _, p := range chainPEM {
		certs, err := parsePEMCertificates(p)
		if err != nil {
			return nil, &IssuedError{Serial: SerialText(leaf[0].SerialNumber),
				Err: fmt.Errorf("bad CA chain: %w", err)}
		}
		chain = append(chain, certs...)
	}
	return &Signed{Certificate: leaf[0], Chain: chain}, nil
}

// serialFromAnswer finds the serial of the certificate a sign answer
// issued when its certificate field is unusable: OpenBao's serial_number
// (aa:bb:cc) if it is valid, otherwise the only parsed certificate's.
func serialFromAnswer(serialNumber string, parsed []*x509.Certificate) string {
	if b, err := hex.DecodeString(strings.ReplaceAll(serialNumber, ":", "")); err == nil && len(b) > 0 {
		if n := new(big.Int).SetBytes(b); n.Sign() > 0 {
			return SerialText(n)
		}
	}
	if len(parsed) == 1 {
		return SerialText(parsed[0].SerialNumber)
	}
	return ""
}

// Revoke revokes a certificate by serial (as returned by SerialText).
// It doesn't rebuild the CRL; call RotateCRL afterwards.
func (c *Client) Revoke(ctx context.Context, mount, serial string) (err error) {
	defer func() { c.revokeStats.record(err) }()
	colon, err := colonSerial(serial)
	if err != nil {
		return err
	}
	return c.call(ctx, http.MethodPost, mount+"/revoke", map[string]string{"serial_number": colon}, nil)
}

// RotateCRL rebuilds the mount's CRL, which auto_rebuild otherwise defers.
func (c *Client) RotateCRL(ctx context.Context, mount string) (err error) {
	defer func() { c.rotateStats.record(err) }()
	return c.call(ctx, http.MethodGet, mount+"/crl/rotate", nil, nil)
}

// EnabledUser returns the stored spelling of username if it is in the
// user-groups map (ignoring case) and not disabled; ErrUserNotEnabled if
// not; another error if the map can't be read or is malformed.
func (c *Client) EnabledUser(ctx context.Context, username string) (name string, err error) {
	defer func() { c.userStats.record(err) }()
	var resp struct {
		Data struct {
			Data map[string]any `json:"data"`
		} `json:"data"`
	}
	path := c.cfg.KVMount + "/data/" + c.cfg.UserGroupsPath
	if err := c.call(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return "", err
	}
	return enabledUser(resp.Data.Data, username)
}

func enabledUser(groups map[string]any, username string) (string, error) {
	if len(groups) == 0 {
		return "", errors.New("user-groups map is empty")
	}
	seen := make(map[string]bool, len(groups))
	for name := range groups {
		if !usernamePattern.MatchString(name) {
			return "", errors.New("user-groups map has a username outside letters, digits and ._@-")
		}
		lower := strings.ToLower(name)
		if seen[lower] {
			return "", errors.New("user-groups map has usernames that differ only in case")
		}
		seen[lower] = true
	}
	for name, group := range groups {
		if !strings.EqualFold(name, username) {
			continue
		}
		// Fail closed on anything but a clear group name: an emptied
		// group, or "disabled" typed with other case or spaces.
		g, ok := group.(string)
		g = strings.TrimSpace(g)
		if !ok || g == "" || strings.EqualFold(g, disabledGroup) {
			return "", ErrUserNotEnabled
		}
		return name, nil
	}
	return "", ErrUserNotEnabled
}

// parsePEMCertificates parses PEM certificates and nothing else. On an
// error it also returns the certificates parsed until then, so a sign
// answer's serial can still be found to revoke it.
func parsePEMCertificates(s string) ([]*x509.Certificate, error) {
	return config.ParsePEMCertificates([]byte(s))
}

// SerialText is the form serials are stored in: lowercase hex of the
// serial's minimal big-endian bytes, without separators.
func SerialText(n *big.Int) string {
	return hex.EncodeToString(n.Bytes())
}

// colonSerial turns SerialText's form into OpenBao's aa:bb:cc form.
func colonSerial(s string) (string, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) == 0 {
		return "", fmt.Errorf("invalid serial %q", s)
	}
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = hex.EncodeToString([]byte{v})
	}
	return strings.Join(parts, ":"), nil
}

// Count complete operations, including local and decoding failures. An
// authenticated call retried after a login contributes only its final result.
type operations struct{ success, failure atomic.Uint64 }

func (o *operations) record(err error) {
	if err == nil || errors.Is(err, ErrUserNotEnabled) {
		o.success.Add(1)
	} else {
		o.failure.Add(1)
	}
}

// RangeOperations reports cumulative counts under fixed operation names.
func (c *Client) RangeOperations(visit func(name string, success, failure uint64)) {
	report := func(name string, o *operations) {
		visit(name, o.success.Load(), o.failure.Load())
	}
	report("login", &c.loginStats)
	report("sign", &c.signStats)
	report("revoke", &c.revokeStats)
	report("rotate_crl", &c.rotateStats)
	report("user_lookup", &c.userStats)
}
