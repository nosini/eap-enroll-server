// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package enroll

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nosini/eap-enroll-server/internal/config"
	"github.com/nosini/eap-enroll-server/internal/openbao"
	"github.com/nosini/eap-enroll-server/internal/store"
)

// ca is a test certificate authority.
type ca struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newKey(t testing.TB, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func serial(t testing.TB) *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func issue(t testing.TB, parent *ca, tmpl *x509.Certificate, pub crypto.PublicKey) *x509.Certificate {
	t.Helper()
	if tmpl.SerialNumber == nil {
		tmpl.SerialNumber = serial(t)
	}
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = time.Now().Add(-time.Hour)
	}
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = time.Now().Add(24 * time.Hour)
	}
	signerCert, signerKey := tmpl, crypto.Signer(nil)
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	if signerKey == nil {
		t.Fatal("self-signed issue needs a key")
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, pub, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newRoot(t testing.TB, name string) *ca {
	key := newKey(t, elliptic.P384())
	tmpl := &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, NotAfter: time.Now().Add(48 * time.Hour),
	}
	self := &ca{cert: tmpl, key: key}
	return &ca{cert: issue(t, self, tmpl, key.Public()), key: key}
}

func (c *ca) intermediate(t testing.TB, name string) *ca {
	key := newKey(t, elliptic.P384())
	tmpl := &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, NotAfter: time.Now().Add(47 * time.Hour),
	}
	return &ca{cert: issue(t, c, tmpl, key.Public()), key: key}
}

func pemCert(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

func writeFile(t testing.TB, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// fakeBao implements the OpenBao endpoints the service calls.
type fakeBao struct {
	t      testing.TB
	server *httptest.Server
	cas    map[string]*ca // mount -> issuing CA
	root   *ca

	mu       sync.Mutex
	groups   map[string]any
	logins   int
	signs    []map[string]any
	revoked  map[string][]string // mount -> colon serials
	rotates  map[string]int
	wrongCN  bool // issue certificates with a different CN
	failSign bool
	failRot  bool
	// mutate changes the template before the fake signs it, to make it
	// issue a certificate the service should refuse.
	mutate func(*x509.Certificate)
	// signCA overrides the CA that signs, and emptyChain answers without
	// issuing_ca or ca_chain.
	signCA     *ca
	emptyChain bool
	// badChain answers with a ca_chain entry that doesn't parse, and
	// twoCerts with two certificates in the certificate field.
	badChain bool
	twoCerts bool
	// issued are the certificates the fake signed, in order.
	issued []*x509.Certificate
	// before, if set, is called with each request's method and path
	// before the fake handles it, without holding mu, so it can send
	// requests to the service itself.
	before func(method, path string)
}

const (
	testRoleID   = "role-id-for-tests"
	testSecretID = "secret-id-for-tests"
	testToken    = "token-for-tests"
)

func newFakeBao(t testing.TB, root *ca, cas map[string]*ca) *fakeBao {
	f := &fakeBao{
		t: t, root: root, cas: cas,
		groups:  map[string]any{"alice": "staff", "Bob": "disabled", "carol": "guests"},
		revoked: map[string][]string{}, rotates: map[string]int{},
	}
	f.server = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeBao) reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func (f *fakeBao) serve(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	f.mu.Lock()
	before := f.before
	f.mu.Unlock()
	if before != nil {
		before(r.Method, path)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var body map[string]any
	if r.Method == http.MethodPost {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			f.reply(w, 400, map[string]any{"errors": []string{"bad json"}})
			return
		}
	}
	if path == "auth/approle/login" {
		if body["role_id"] != testRoleID || body["secret_id"] != testSecretID {
			f.reply(w, 400, map[string]any{"errors": []string{"invalid role or secret ID"}})
			return
		}
		f.logins++
		f.reply(w, 200, map[string]any{"auth": map[string]any{"client_token": testToken, "lease_duration": 3600}})
		return
	}
	if r.Header.Get("X-Vault-Token") != testToken {
		f.reply(w, 403, map[string]any{"errors": []string{"permission denied"}})
		return
	}
	switch {
	case r.Method == http.MethodGet && path == "kv/data/apps/freeradius/user-groups":
		f.reply(w, 200, map[string]any{"data": map[string]any{"data": f.groups}})
	case r.Method == http.MethodPost && strings.Contains(path, "/sign/"):
		f.sign(w, strings.SplitN(path, "/", 2)[0], body)
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/revoke"):
		mount := strings.TrimSuffix(path, "/revoke")
		f.revoked[mount] = append(f.revoked[mount], body["serial_number"].(string))
		f.reply(w, 200, map[string]any{"data": map[string]any{"revocation_time": time.Now().Unix()}})
	case r.Method == http.MethodGet && strings.HasSuffix(path, "/crl/rotate"):
		if f.failRot {
			f.reply(w, 500, map[string]any{"errors": []string{"rotate failed"}})
			return
		}
		f.rotates[strings.TrimSuffix(path, "/crl/rotate")]++
		f.reply(w, 200, map[string]any{"data": map[string]any{"success": true}})
	default:
		f.reply(w, 404, map[string]any{"errors": []string{"no handler for " + path}})
	}
}

func (f *fakeBao) sign(w http.ResponseWriter, mount string, body map[string]any) {
	issuer := f.cas[mount]
	if f.signCA != nil {
		issuer = f.signCA
	}
	if issuer == nil || f.failSign {
		f.reply(w, 500, map[string]any{"errors": []string{"cannot sign"}})
		return
	}
	f.signs = append(f.signs, body)
	block, _ := pem.Decode([]byte(body["csr"].(string)))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		f.reply(w, 400, map[string]any{"errors": []string{"bad csr"}})
		return
	}
	ttl, err := time.ParseDuration(body["ttl"].(string))
	if err != nil {
		f.reply(w, 400, map[string]any{"errors": []string{"bad ttl"}})
		return
	}
	cn := body["common_name"].(string)
	if f.wrongCN {
		cn = "someone-else"
	}
	tmpl := &x509.Certificate{
		Subject:     pkix.Name{CommonName: cn},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		NotAfter:    time.Now().Add(ttl),
	}
	if u, ok := body["uri_sans"].(string); ok && u != "" {
		parsed, _ := url.Parse(u)
		tmpl.URIs = []*url.URL{parsed}
	}
	if f.mutate != nil {
		f.mutate(tmpl)
	}
	cert := issue(f.t, issuer, tmpl, csr.PublicKey)
	f.issued = append(f.issued, cert)
	data := map[string]any{
		"certificate":   pemCert(cert),
		"serial_number": colonHex(cert.SerialNumber),
	}
	if f.twoCerts {
		data["certificate"] = pemCert(cert) + pemCert(issuer.cert)
	}
	if !f.emptyChain {
		data["issuing_ca"] = pemCert(issuer.cert)
		data["ca_chain"] = []string{pemCert(issuer.cert), pemCert(f.root.cert)}
	}
	if f.badChain {
		data["ca_chain"] = []string{"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"}
	}
	f.reply(w, 200, map[string]any{"data": data})
}

func colonHex(n *big.Int) string {
	var parts []string
	for _, b := range n.Bytes() {
		parts = append(parts, strings.ToLower(hexByte(b)))
	}
	return strings.Join(parts, ":")
}

func hexByte(b byte) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[b>>4], digits[b&15]})
}

// env is a running service with its PKI and fake OpenBao.
type env struct {
	t        *testing.T
	root     *ca
	wifiCA   *ca
	deviceCA *ca
	otherCA  *ca // a third intermediate under the same root
	setupCA  *ca
	bao      *fakeBao
	svc      *Service
	store    *store.Store
	srv      *httptest.Server
	handler  http.Handler
	logs     *bytes.Buffer
	// clock is the service's time. The server reads it on its own
	// goroutines (ConnContext), so it is locked.
	clock struct {
		sync.Mutex
		t time.Time
	}
}

// time returns the service's current time.
func (e *env) time() time.Time {
	e.clock.Lock()
	defer e.clock.Unlock()
	return e.clock.t
}

// advance moves the service's clock forward.
func (e *env) advance(d time.Duration) {
	e.clock.Lock()
	defer e.clock.Unlock()
	e.clock.t = e.clock.t.Add(d)
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWith(t, nil)
}

// newEnvWith lets a test change the configuration before it is loaded.
func newEnvWith(t *testing.T, change func(cfg map[string]any, dir string)) *env {
	t.Helper()
	dir := t.TempDir()
	e := &env{t: t}
	e.clock.t = time.Now()
	e.root = newRoot(t, "Test Root")
	e.wifiCA = e.root.intermediate(t, "Test Wi-Fi CA")
	e.deviceCA = e.root.intermediate(t, "Test Device CA")
	e.otherCA = e.root.intermediate(t, "Test Other CA")
	e.setupCA = newRoot(t, "Test TLS CA")
	e.bao = newFakeBao(t, e.root, map[string]*ca{"pki-radius": e.wifiCA, "pki-enroll": e.deviceCA})

	serverKey := newKey(t, elliptic.P256())
	serverCert := issue(t, e.setupCA, &x509.Certificate{
		Subject: pkix.Name{CommonName: "enroll.test"}, DNSNames: []string{"enroll.test"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:    x509.KeyUsageDigitalSignature,
	}, serverKey.Public())
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	baoCA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.bao.server.Certificate().Raw}))
	cfgJSON := map[string]any{
		"listen":              "127.0.0.1:0",
		"public_url":          "https://enroll.test:8443",
		"tls_cert_file":       writeFile(t, dir, "tls.pem", pemCert(serverCert)+pemCert(e.setupCA.cert)),
		"tls_key_file":        writeFile(t, dir, "tls.key", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))),
		"setup_ca_file":       writeFile(t, dir, "setup-ca.pem", pemCert(e.setupCA.cert)),
		"device_ca_file":      writeFile(t, dir, "device-ca.pem", pemCert(e.deviceCA.cert)),
		"wifi_cacerts_file":   writeFile(t, dir, "wifi-cacerts.pem", pemCert(e.wifiCA.cert)+pemCert(e.root.cert)),
		"device_cacerts_file": writeFile(t, dir, "device-cacerts.pem", pemCert(e.deviceCA.cert)+pemCert(e.root.cert)),
		"database":            filepath.Join(dir, "enroll.db"),
		"wifi_ttl":            "2160h",
		"device_ttl":          "8760h",
		"openbao": map[string]any{
			"address":        e.bao.server.URL,
			"ca_file":        writeFile(t, dir, "bao-ca.pem", baoCA),
			"role_id_file":   writeFile(t, dir, "role-id", testRoleID+"\n"),
			"secret_id_file": writeFile(t, dir, "secret-id", testSecretID+"\n"),
		},
	}
	if change != nil {
		change(cfgJSON, dir)
	}
	raw, _ := json.Marshal(cfgJSON)
	cfg, err := config.Load(writeFile(t, dir, "config.json", string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	e.store, err = store.Open(cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.store.Close() })
	client, err := openbao.New(cfg.OpenBao)
	if err != nil {
		t.Fatal(err)
	}
	e.logs = &bytes.Buffer{}
	e.svc, err = New(cfg, e.store, client, slog.New(slog.NewJSONHandler(e.logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	e.svc.now = e.time
	handler, err := e.svc.Handler()
	if err != nil {
		t.Fatal(err)
	}
	e.handler = handler
	tlsConfig, err := e.svc.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	e.srv = httptest.NewUnstartedServer(handler)
	e.srv.TLS = tlsConfig
	e.srv.Config.ConnContext = e.svc.ConnContext
	e.srv.Config.MaxHeaderBytes = maxHeaderBytes
	e.srv.Config.Protocols = new(http.Protocols)
	e.srv.Config.Protocols.SetHTTP1(true)
	e.srv.StartTLS()
	t.Cleanup(e.srv.Close)
	return e
}

// client returns an HTTPS client trusting only the setup CA, optionally
// presenting a client certificate.
func (e *env) client(cert *tls.Certificate) *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(e.setupCA.cert)
	cfg := &tls.Config{RootCAs: pool, ServerName: "enroll.test", MinVersion: tls.VersionTLS13}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
}

func csrBody(t testing.TB, key crypto.Signer, cn string) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(base64.StdEncoding.EncodeToString(der))
}

type result struct {
	status int
	body   string
	certs  []*x509.Certificate
	header http.Header
	err    error
}

// post sends an EST POST. The test clock advances by one token-bucket
// interval per request, so only tests about rate limits hit them.
func (e *env) post(client *http.Client, path, bearer string, body []byte) result {
	e.t.Helper()
	e.advance(time.Duration(float64(time.Second) / postRate))
	return e.httpPost(client, path, bearer, body)
}

// postBurst is post without advancing the clock, so repeated requests
// drain a token bucket.
func (e *env) postBurst(client *http.Client, path, bearer string, body []byte) result {
	e.t.Helper()
	return e.httpPost(client, path, bearer, body)
}

func (e *env) httpPost(client *http.Client, path, bearer string, body []byte) result {
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+estPrefix+path, bytes.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/pkcs10")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return e.do(client, req)
}

// postDirect sends a POST through the handler with a chosen client
// address, without TLS. Only for endpoints that don't need a client
// certificate.
func (e *env) postDirect(remote, path, bearer string, body []byte) result {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodPost, estPrefix+path, bytes.NewReader(body))
	req.RemoteAddr = remote
	req.Header.Set("Content-Type", "application/pkcs10")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return result{status: rec.Code, body: rec.Body.String(), header: rec.Header()}
}

// events counts the log lines for an event.
func (e *env) events(name string) int {
	n := 0
	for _, line := range strings.Split(e.logs.String(), "\n") {
		var v map[string]any
		if json.Unmarshal([]byte(line), &v) == nil && v["msg"] == name {
			n++
		}
	}
	return n
}

func (e *env) do(client *http.Client, req *http.Request) result {
	e.t.Helper()
	resp, err := client.Do(req)
	if err != nil {
		return result{err: err}
	}
	return e.result(resp)
}

// result reads a response, parsing the certificates of a 200.
func (e *env) result(resp *http.Response) result {
	e.t.Helper()
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	r := result{status: resp.StatusCode, body: string(raw), header: resp.Header}
	if resp.StatusCode == 200 && strings.HasPrefix(resp.Header.Get("Content-Type"), "application/pkcs7-mime") {
		der, err := base64.StdEncoding.DecodeString(strings.Map(func(c rune) rune {
			if c == '\r' || c == '\n' {
				return -1
			}
			return c
		}, string(raw)))
		if err != nil {
			e.t.Fatalf("response is not base64: %v", err)
		}
		if r.certs, err = parseCertsOnly(der); err != nil {
			e.t.Fatalf("response is not PKCS#7: %v", err)
		}
	}
	return r
}

// code creates a one-time code and returns it.
func (e *env) code(user, label string) string {
	e.t.Helper()
	uri, _, err := e.svc.CreateCode(context.Background(), user, label)
	if err != nil {
		e.t.Fatal(err)
	}
	u, err := url.Parse(uri)
	if err != nil {
		e.t.Fatal(err)
	}
	return u.Query().Get("code")
}

// enrollDevice runs device/simpleenroll and returns the device
// credential as a TLS certificate.
func (e *env) enrollDevice(user string) (*tls.Certificate, *x509.Certificate) {
	e.t.Helper()
	key := newKey(e.t, elliptic.P256())
	r := e.post(e.client(nil), "device/simpleenroll", e.code(user, "Phone"), csrBody(e.t, key, "ignored"))
	if r.status != 200 {
		e.t.Fatalf("device enroll: %d %s %v", r.status, r.body, r.err)
	}
	return tlsCert(r.certs, key), r.certs[0]
}

func tlsCert(chain []*x509.Certificate, key crypto.Signer) *tls.Certificate {
	c := &tls.Certificate{PrivateKey: key, Leaf: chain[0]}
	for _, x := range chain {
		c.Certificate = append(c.Certificate, x.Raw)
	}
	return c
}
