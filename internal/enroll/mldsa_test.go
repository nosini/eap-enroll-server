// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package enroll

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nosini/eap-enroll-server/internal/openbao"
	"github.com/nosini/eap-enroll-server/internal/slhdsa"
	"github.com/nosini/eap-enroll-server/internal/store"
)

// clientMessage builds the signed message from the protocol description,
// independently of the service's signedMessage.
func clientMessage(exporter, clientCert, body []byte, method, path string) []byte {
	m := append([]byte("eap-enroll request signature v1"), 0)
	m = append(m, exporter...)
	if clientCert == nil {
		m = append(m, make([]byte, 32)...)
	} else {
		h := sha256.Sum256(clientCert)
		m = append(m, h[:]...)
	}
	h := sha256.Sum256(body)
	m = append(m, h[:]...)
	return append(m, []byte(method+" "+path)...)
}

func genMLDSAKey(t testing.TB) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mldsaSign(t testing.TB, k *mldsa.PrivateKey, message []byte) string {
	t.Helper()
	sig, err := k.Sign(nil, message, &mldsa.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

// keyChain is an ML-DSA-Key header without attestation: just a leaf
// certificate for the key.
func keyChain(t testing.TB, k *mldsa.PrivateKey) string {
	t.Helper()
	issuer := newRoot(t, "Keystore")
	leaf := issue(t, issuer, &x509.Certificate{Subject: pkix.Name{CommonName: "Android Keystore Key"}}, k.Public())
	return base64.StdEncoding.EncodeToString(leaf.Raw)
}

// signedReq is a request that is signed for its TLS connection, as the
// app does.
type signedReq struct {
	method, path, bearer string
	body                 []byte
	cert                 *tls.Certificate // device credential, or nil
	key                  *mldsa.PrivateKey
	newKey               *mldsa.PrivateKey
	newKeyChain          string // ML-DSA-Key; keyChain(newKey) if empty
	slhKey               *slhdsa.PrivateKey
	newSLHKey            *slhdsa.PrivateKey
	attestation          string // Key-Attestation
	// sign, if set, replaces the message the signatures cover.
	sign func(message []byte) []byte
	// headers, if set, changes the headers just before sending.
	headers func(h http.Header)
	// burst sends without advancing the clock, so rate limits fill up.
	burst bool
}

// phoneConn is a TLS connection of the app.
type phoneConn struct {
	e      *env
	conn   *tls.Conn
	reader *bufio.Reader
	cert   []byte // DER of the client certificate, or nil
}

// dial opens a connection, offering cert if it isn't nil. change, if set,
// changes the TLS configuration.
func (e *env) dial(cert *tls.Certificate, change func(*tls.Config)) *phoneConn {
	e.t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(e.setupCA.cert)
	cfg := &tls.Config{RootCAs: pool, ServerName: "enroll.test", MinVersion: tls.VersionTLS13}
	c := &phoneConn{e: e}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
		c.cert = cert.Certificate[0]
	}
	if change != nil {
		change(cfg)
	}
	conn, err := tls.Dial("tcp", e.srv.Listener.Addr().String(), cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { conn.Close() })
	c.conn, c.reader = conn, bufio.NewReader(conn)
	return c
}

func (c *phoneConn) export(label string, length int) []byte {
	c.e.t.Helper()
	state := c.conn.ConnectionState()
	v, err := state.ExportKeyingMaterial(label, []byte{}, length)
	if err != nil {
		c.e.t.Fatal(err)
	}
	return v
}

// roundTrip sends a request and reads the answer, leaving the connection
// open.
func (c *phoneConn) roundTrip(req *http.Request) result {
	c.e.t.Helper()
	if err := req.Write(c.conn); err != nil {
		return result{err: err}
	}
	resp, err := http.ReadResponse(c.reader, req)
	if err != nil {
		return result{err: err}
	}
	return c.e.result(resp)
}

// send sends q on a connection of its own.
func (e *env) send(q signedReq) result {
	e.t.Helper()
	c := e.dial(q.cert, nil)
	defer c.conn.Close()
	return c.send(q)
}

func (c *phoneConn) send(q signedReq) result {
	e := c.e
	e.t.Helper()
	if !q.burst {
		e.advance(time.Duration(float64(time.Second) / postRate))
	}
	if q.method == "" {
		q.method = http.MethodPost
	}
	req, err := http.NewRequest(q.method, "https://enroll.test"+estPrefix+q.path, bytes.NewReader(q.body))
	if err != nil {
		e.t.Fatal(err)
	}
	if q.body != nil {
		req.Header.Set("Content-Type", "application/pkcs10")
	}
	if q.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+q.bearer)
	}
	if q.attestation != "" {
		req.Header.Set("Key-Attestation", q.attestation)
	}
	if q.newKey != nil {
		chain := q.newKeyChain
		if chain == "" {
			chain = keyChain(e.t, q.newKey)
		}
		req.Header.Set("ML-DSA-Key", chain)
	}
	if q.newSLHKey != nil {
		req.Header.Set("SLH-DSA-Key", base64.StdEncoding.EncodeToString(q.newSLHKey.Public()))
	}
	// Version 2 applies to the current credential's signatures if it has
	// an SLH-DSA key, and to the new keys' if one of them is one.
	message := func(v2 bool, purpose string) []byte {
		var m []byte
		if v2 {
			m = clientMessageV2(purpose, c.export("EXPORTER-eap-enroll-signature-v2", 64), c.cert,
				clientKeyHash(e.t, req.Header, q.path), q.body, q.method, estPrefix+q.path)
		} else {
			m = clientMessage(c.export("EXPORTER-eap-enroll-request-signature", 32), c.cert, q.body, q.method, estPrefix+q.path)
		}
		if q.sign != nil {
			m = q.sign(m)
		}
		return m
	}
	signed := make(http.Header)
	if q.key != nil {
		signed.Set("ML-DSA-Signature", mldsaSign(e.t, q.key, message(q.slhKey != nil, "request")))
	}
	if q.slhKey != nil {
		signed.Set("SLH-DSA-Signature", slhSign(e.t, q.slhKey, message(true, "request")))
	}
	if q.newKey != nil {
		signed.Set("ML-DSA-Key-Proof", mldsaSign(e.t, q.newKey, message(q.newSLHKey != nil, "new-key")))
	}
	if q.newSLHKey != nil {
		signed.Set("SLH-DSA-Key-Proof", slhSign(e.t, q.newSLHKey, message(true, "new-key")))
	}
	maps.Copy(req.Header, signed)
	if q.headers != nil {
		q.headers(req.Header)
	}
	return c.roundTrip(req)
}

func newMLDSAEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWith(t, func(cfg map[string]any, dir string) {
		cfg["require_ml_dsa_key"] = true
	})
}

// device is an enrolled device credential with its ML-DSA key.
type device struct {
	cert *tls.Certificate
	key  *mldsa.PrivateKey
}

func (e *env) enrollMLDSA(user string) device {
	e.t.Helper()
	key := newKey(e.t, elliptic.P384())
	pq := genMLDSAKey(e.t)
	r := e.send(signedReq{path: "device/simpleenroll", bearer: e.code(user, "Phone"),
		body: csrBody(e.t, key, "x"), newKey: pq})
	if r.status != 200 {
		e.t.Fatalf("device enroll: %d %q %s %v", r.status, r.header.Get("Enroll-Error"), r.body, r.err)
	}
	return device{tlsCert(r.certs, key), pq}
}

func wantRefusal(t *testing.T, what string, r result, status int, reason string) {
	t.Helper()
	if r.status != status || r.header.Get("Enroll-Error") != reason {
		t.Errorf("%s: %d %q %s %v, want %d %s", what, r.status, r.header.Get("Enroll-Error"), r.body, r.err, status, reason)
	}
}

func TestSignedMessage(t *testing.T) {
	exporter := bytes.Repeat([]byte{1}, 32)
	cert := []byte("certificate")
	body := []byte("body")
	got := signedMessage(exporter, cert, body, "POST", "/.well-known/est/wifi/simpleenroll")
	if want := clientMessage(exporter, cert, body, "POST", "/.well-known/est/wifi/simpleenroll"); !bytes.Equal(got, want) {
		t.Errorf("message differs from the protocol's")
	}
	if len(got) != 32+32+32+32+len("POST /.well-known/est/wifi/simpleenroll") {
		t.Errorf("message length %d", len(got))
	}
	if got, want := signedMessage(exporter, nil, nil, "GET", "/p"), clientMessage(exporter, nil, nil, "GET", "/p"); !bytes.Equal(got, want) {
		t.Errorf("message without certificate or body differs")
	}
}

func TestMLDSAEnroll(t *testing.T) {
	e := newMLDSAEnv(t)
	code := e.code("alice", "Phone")
	key := newKey(t, elliptic.P384())
	csr := csrBody(t, key, "x")

	// None of these use up the code.
	wantRefusal(t, "no ML-DSA key", e.send(signedReq{path: "device/simpleenroll", bearer: code, body: csr}),
		403, "ml_dsa_key_required")
	k65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, "ML-DSA-65 key", e.send(signedReq{path: "device/simpleenroll", bearer: code, body: csr,
		newKey: genMLDSAKey(t), newKeyChain: keyChain(t, k65)}), 400, "bad_ml_dsa_key")
	pq := genMLDSAKey(t)
	wantRefusal(t, "proof over another path", e.send(signedReq{path: "device/simpleenroll", bearer: code, body: csr,
		newKey: pq, sign: func(m []byte) []byte {
			return bytes.Replace(m, []byte("simpleenroll"), []byte("simplereenroll"), 1)
		}}), 400, "bad_ml_dsa_key")
	wantRefusal(t, "no proof", e.send(signedReq{path: "device/simpleenroll", bearer: code, body: csr,
		newKey: pq, headers: func(h http.Header) { h.Del("ML-DSA-Key-Proof") }}), 400, "bad_ml_dsa_key")
	wantRefusal(t, "not a certificate", e.send(signedReq{path: "device/simpleenroll", bearer: code, body: csr,
		newKey: pq, newKeyChain: base64.StdEncoding.EncodeToString([]byte("junk"))}), 400, "bad_ml_dsa_key")

	r := e.send(signedReq{path: "device/simpleenroll", bearer: code, body: csr, newKey: pq})
	if r.status != 200 {
		t.Fatalf("enroll with ML-DSA key: %d %s", r.status, r.body)
	}
	if !strings.Contains(e.logs.String(), `"ml_dsa_key":"`) {
		t.Error("enroll_device doesn't log the ML-DSA key")
	}
	// A P-256 device key is fine with an ML-DSA key when attestation is
	// off.
	key256 := newKey(t, elliptic.P256())
	if r := e.send(signedReq{path: "device/simpleenroll", bearer: e.code("alice", "Phone 2"),
		body: csrBody(t, key256, "x"), newKey: genMLDSAKey(t)}); r.status != 200 {
		t.Errorf("P-256 with ML-DSA key: %d %s", r.status, r.body)
	}
}

func TestMLDSASignedRequests(t *testing.T) {
	e := newMLDSAEnv(t)
	d := e.enrollMLDSA("alice")
	wifi := func() []byte { return csrBody(t, newKey(t, elliptic.P384()), "x") }

	if r := e.send(signedReq{path: "wifi/simpleenroll", body: wifi(), cert: d.cert, key: d.key}); r.status != 200 {
		t.Fatalf("signed wifi/simpleenroll: %d %s", r.status, r.body)
	}
	wantRefusal(t, "unsigned", e.send(signedReq{path: "wifi/simpleenroll", body: wifi(), cert: d.cert}),
		401, "bad_signature")
	wantRefusal(t, "signed by another key", e.send(signedReq{path: "wifi/simpleenroll", body: wifi(),
		cert: d.cert, key: genMLDSAKey(t)}), 401, "bad_signature")
	wantRefusal(t, "signed for another path", e.send(signedReq{path: "wifi/simpleenroll", body: wifi(),
		cert: d.cert, key: d.key, sign: func(m []byte) []byte {
			return bytes.Replace(m, []byte("wifi/simpleenroll"), []byte("wifi/confirm"), 1)
		}}), 401, "bad_signature")
	wantRefusal(t, "signed for another body", e.send(signedReq{path: "wifi/simpleenroll", body: wifi(),
		cert: d.cert, key: d.key, sign: func(m []byte) []byte {
			h := sha256.Sum256(wifi())
			out := bytes.Clone(m)
			copy(out[32+64:], h[:])
			return out
		}}), 401, "bad_signature")
	wantRefusal(t, "signed for another connection", e.send(signedReq{path: "wifi/simpleenroll", body: wifi(),
		cert: d.cert, key: d.key, sign: func(m []byte) []byte {
			out := bytes.Clone(m)
			out[32] ^= 1
			return out
		}}), 401, "bad_signature")
	wantRefusal(t, "two signatures", e.send(signedReq{path: "wifi/simpleenroll", body: wifi(),
		cert: d.cert, key: d.key, headers: func(h http.Header) {
			h.Add("ML-DSA-Signature", h.Get("ML-DSA-Signature"))
		}}), 401, "bad_signature")

	// A replayed signature from an earlier connection doesn't verify.
	var captured string
	body := wifi()
	e.send(signedReq{path: "wifi/simpleenroll", body: body, cert: d.cert, key: d.key,
		headers: func(h http.Header) { captured = h.Get("ML-DSA-Signature") }})
	wantRefusal(t, "replayed", e.send(signedReq{path: "wifi/simpleenroll", body: body, cert: d.cert,
		headers: func(h http.Header) { h.Set("ML-DSA-Signature", captured) }}), 401, "bad_signature")

	// None of that disabled the device.
	if r := e.send(signedReq{path: "wifi/simpleenroll", body: wifi(), cert: d.cert, key: d.key}); r.status != 200 {
		t.Errorf("after refused signatures: %d %s", r.status, r.body)
	}
	if !strings.Contains(e.logs.String(), `"reason":"bad_signature"`) {
		t.Error("bad_signature not logged")
	}
}

func TestMLDSAReenroll(t *testing.T) {
	e := newMLDSAEnv(t)
	d := e.enrollMLDSA("alice")
	newEC := newKey(t, elliptic.P384())
	csr := csrBody(t, newEC, "x")

	wantRefusal(t, "renewal without a new ML-DSA key", e.send(signedReq{path: "device/simplereenroll", body: csr,
		cert: d.cert, key: d.key}), 403, "ml_dsa_key_required")
	wantRefusal(t, "renewal with the current ML-DSA key", e.send(signedReq{path: "device/simplereenroll", body: csr,
		cert: d.cert, key: d.key, newKey: d.key}), 400, "bad_ml_dsa_key")
	wantRefusal(t, "unsigned renewal", e.send(signedReq{path: "device/simplereenroll", body: csr,
		cert: d.cert, newKey: genMLDSAKey(t)}), 401, "bad_signature")

	pq := genMLDSAKey(t)
	r := e.send(signedReq{path: "device/simplereenroll", body: csr, cert: d.cert, key: d.key, newKey: pq})
	if r.status != 200 {
		t.Fatalf("renewal: %d %s", r.status, r.body)
	}
	renewed := device{tlsCert(r.certs, newEC), pq}
	wantRefusal(t, "renewed credential with the old ML-DSA key", e.send(signedReq{path: "wifi/simpleenroll",
		body: csrBody(t, newKey(t, elliptic.P384()), "x"), cert: renewed.cert, key: d.key}), 401, "bad_signature")
	if r := e.send(signedReq{path: "wifi/simpleenroll", body: csrBody(t, newKey(t, elliptic.P384()), "x"),
		cert: renewed.cert, key: renewed.key}); r.status != 200 {
		t.Fatalf("renewed credential: %d %s", r.status, r.body)
	}

	// The old credential is superseded now. Without its ML-DSA key it
	// changes nothing: not a reuse alarm, the device stays enabled.
	wantRefusal(t, "superseded credential, unsigned", e.send(signedReq{path: "wifi/simpleenroll",
		body: csrBody(t, newKey(t, elliptic.P384()), "x"), cert: d.cert}), 401, "bad_signature")
	if r := e.send(signedReq{path: "wifi/simpleenroll", body: csrBody(t, newKey(t, elliptic.P384()), "x"),
		cert: renewed.cert, key: renewed.key}); r.status != 200 {
		t.Fatalf("after an unsigned superseded credential: %d %s", r.status, r.body)
	}
	// With its ML-DSA key it is a copy of the whole credential.
	wantRefusal(t, "superseded credential, signed", e.send(signedReq{path: "wifi/simpleenroll",
		body: csrBody(t, newKey(t, elliptic.P384()), "x"), cert: d.cert, key: d.key}), 403, "credential_reuse")
}

// Without require_ml_dsa_key, credentials without a key keep working, but
// one with a key always needs it.
func TestMLDSAOptional(t *testing.T) {
	e := newEnv(t)
	legacyCert, _ := e.enrollDevice("alice")
	legacy := device{cert: legacyCert}
	if r := e.send(signedReq{path: "wifi/simpleenroll", body: csrBody(t, newKey(t, elliptic.P384()), "x"),
		cert: legacy.cert}); r.status != 200 {
		t.Fatalf("credential without ML-DSA key: %d %s", r.status, r.body)
	}
	d := e.enrollMLDSA("alice")
	wantRefusal(t, "unsigned with a key", e.send(signedReq{path: "wifi/simpleenroll",
		body: csrBody(t, newKey(t, elliptic.P384()), "x"), cert: d.cert}), 401, "bad_signature")
	wantRefusal(t, "renewal dropping the key", e.send(signedReq{path: "device/simplereenroll",
		body: csrBody(t, newKey(t, elliptic.P384()), "x"), cert: d.cert, key: d.key}), 403, "ml_dsa_key_required")

	// A credential without a key can add one by renewing.
	newEC := newKey(t, elliptic.P384())
	pq := genMLDSAKey(t)
	r := e.send(signedReq{path: "device/simplereenroll", body: csrBody(t, newEC, "x"), cert: legacy.cert, newKey: pq})
	if r.status != 200 {
		t.Fatalf("renewal adding a key: %d %s", r.status, r.body)
	}
	upgraded := device{tlsCert(r.certs, newEC), pq}
	wantRefusal(t, "upgraded credential unsigned", e.send(signedReq{path: "wifi/simpleenroll",
		body: csrBody(t, newKey(t, elliptic.P384()), "x"), cert: upgraded.cert}), 401, "bad_signature")

	// Once keys are required, a credential without one is refused, and
	// that doesn't disable the device.
	other, _ := e.enrollDevice("carol")
	e.svc.cfg.RequireMLDSAKey = true
	wantRefusal(t, "credential without key, required", e.send(signedReq{path: "wifi/simpleenroll",
		body: csrBody(t, newKey(t, elliptic.P384()), "x"), cert: other}), 403, "ml_dsa_key_required")
	if r := e.send(signedReq{path: "wifi/simpleenroll", body: csrBody(t, newKey(t, elliptic.P384()), "x"),
		cert: upgraded.cert, key: upgraded.key}); r.status != 200 {
		t.Fatalf("credential with key, required: %d %s", r.status, r.body)
	}

	// Even on a new connection the retired EC-only credential must
	// neither disable the device nor spend its tokens.
	e.advance(time.Minute)
	old := signedReq{path: "wifi/simpleenroll", cert: legacy.cert, burst: true}
	for range postBurst {
		wantRefusal(t, "retired EC key", e.send(old), 403, "ml_dsa_key_required")
	}
	wantRefusal(t, "address exhausted", e.send(old), 429, "rate_limited")
	if r := e.send(signedReq{path: "wifi/simpleenroll", body: csrBody(t, newKey(t, elliptic.P384()), "x"),
		cert: upgraded.cert, key: upgraded.key, burst: true}); r.status != 200 {
		t.Errorf("upgraded credential after EC-only requests: %d %s", r.status, r.body)
	}
}

func TestMLDSAAttestation(t *testing.T) {
	e, root, inter := newAttestationEnv(t, false)
	e.svc.cfg.RequireMLDSAKey = true
	enroll := func(ecCurve elliptic.Curve, ecLevel int, pqDescription func(challenge []byte) []byte, pqChain func(pq *mldsa.PrivateKey, challenge []byte) string) result {
		code := e.code("alice", "Phone")
		challenge := sha256.Sum256([]byte(code))
		ec := newKey(t, ecCurve)
		pq := genMLDSAKey(t)
		chain := ""
		if pqChain != nil {
			chain = pqChain(pq, challenge[:])
		} else {
			chain = attestationHeaderFor(t, root, inter, pq, pqDescription(challenge[:]))
		}
		return e.send(signedReq{path: "device/simpleenroll", bearer: code, body: csrBody(t, ec, "x"),
			attestation: attestationHeaderFor(t, root, inter, ec,
				attKeyDescriptionWith(challenge[:], testAppPackage, ecLevel, testBootKey, 1)),
			newKey: pq, newKeyChain: chain})
	}
	tee := func(challenge []byte) []byte { return attKeyDescription(challenge) }

	if r := enroll(elliptic.P384(), 1, tee, nil); r.status != 200 {
		t.Fatalf("P-384 TEE + ML-DSA TEE: %d %s", r.status, r.body)
	}
	if !strings.Contains(e.logs.String(), `"ml_dsa_attestation_security_level":"TrustedEnvironment"`) {
		t.Error("ML-DSA key's attestation not logged")
	}
	if r := enroll(elliptic.P256(), 2, tee, nil); r.status != 200 {
		t.Errorf("P-256 StrongBox + ML-DSA TEE: %d %s", r.status, r.body)
	}
	wantRefusal(t, "P-256 in TEE", enroll(elliptic.P256(), 1, tee, nil), 400, "bad_csr")
	wantRefusal(t, "ML-DSA key from another root of trust", enroll(elliptic.P384(), 1, func(challenge []byte) []byte {
		return attKeyDescriptionWith(challenge, testAppPackage, 1, bytes.Repeat([]byte{0x77}, 32), 0)
	}, nil), 403, "attestation_refused")
	if !strings.Contains(e.logs.String(), "different roots of trust") {
		t.Error("root of trust mismatch not the logged reason")
	}
	wantRefusal(t, "ML-DSA key from another app version", enroll(elliptic.P384(), 1, func(challenge []byte) []byte {
		return attKeyDescriptionApp(challenge, attAppID(testAppPackage, 2), 1, testBootKey, 1)
	}, nil), 403, "attestation_refused")
	if !strings.Contains(e.logs.String(), "different apps") {
		t.Error("app ID mismatch not the logged reason")
	}
	wantRefusal(t, "ML-DSA key with another challenge", enroll(elliptic.P384(), 1, func([]byte) []byte {
		wrong := sha256.Sum256([]byte("wrong"))
		return attKeyDescription(wrong[:])
	}, nil), 403, "attestation_refused")
	wantRefusal(t, "unattested ML-DSA key", enroll(elliptic.P384(), 1, nil,
		func(pq *mldsa.PrivateKey, _ []byte) string { return keyChain(t, pq) }), 403, "attestation_refused")
}

// Two full chains and all signatures fit in the server's header limit.
func TestHeaderLimit(t *testing.T) {
	size := base64.StdEncoding.EncodedLen
	need := 2*maxChainHeader + 2*size(mldsa.MLDSA87SignatureSize) + 2*size(slhdsa.SignatureSize) + size(slhdsa.PublicKeySize)
	if need != 178152 { // docs/protocol.md, "Requests"
		t.Errorf("binary headers may need %d bytes, the protocol says 178152", need)
	}
	if need+4<<10 > maxHeaderBytes {
		t.Errorf("headers may need %d bytes, limit %d", need+4<<10, maxHeaderBytes)
	}

	// The server takes that much, and answers 431 to more than its limit.
	e := newEnv(t)
	for size, want := range map[int]int{need + 4<<10: 200, maxHeaderBytes + 8<<10: 431} {
		req, _ := http.NewRequest(http.MethodGet, "https://enroll.test"+estPrefix+"wifi/cacerts", nil)
		req.Header.Set("Padding", strings.Repeat("a", size))
		if r := e.dial(nil, nil).roundTrip(req); r.status != want {
			t.Errorf("%d bytes of headers: %d %v, want %d", size, r.status, r.err, want)
		}
	}
}

// The body is read only once the client certificate names a known
// credential of an enabled device, with each endpoint's own limit, and
// before the credential is marked used.
func TestBodyReadAfterCredential(t *testing.T) {
	e := newMLDSAEnv(t)
	big := bytes.Repeat([]byte("A"), maxBody+1)
	// Through the handler: over TLS, the server answers without reading
	// the body and the client may get a reset while still sending it.
	wantRefusal(t, "large body without client certificate",
		e.postDirect("192.0.2.1:1234", "wifi/simpleenroll", "", big), 401, "no_client_cert")

	d := e.enrollMLDSA("alice")
	newEC := newKey(t, elliptic.P384())
	pq := genMLDSAKey(t)
	r := e.send(signedReq{path: "device/simplereenroll", body: csrBody(t, newEC, "x"), cert: d.cert, key: d.key, newKey: pq})
	if r.status != 200 {
		t.Fatalf("renewal: %d %s", r.status, r.body)
	}
	renewed := device{tlsCert(r.certs, newEC), pq}
	wantRefusal(t, "confirm body over its limit", e.send(signedReq{path: "wifi/confirm",
		body: bytes.Repeat([]byte("a"), maxConfirmBody+1), cert: renewed.cert, key: renewed.key}), 413, "body_too_large")
	serial := openbao.SerialText(renewed.cert.Leaf.SerialNumber)
	if c, err := e.store.Certificate(context.Background(), store.KindDevice, serial); err != nil || c.Used != nil {
		t.Errorf("refused request marked the credential used: %+v %v", c, err)
	}
	wantRefusal(t, "missing signature with a large body", e.send(signedReq{path: "wifi/simpleenroll", body: big,
		cert: renewed.cert}), 401, "bad_signature")
}

// wifi/profile (no body) and wifi/confirm are signed like the rest.
func TestMLDSAProfileAndConfirm(t *testing.T) {
	e := newEnvWith(t, func(cfg map[string]any, dir string) {
		cfg["require_ml_dsa_key"] = true
		cfg["wifi_profile"] = map[string]any{
			"ssid": "Home Net", "server_domain": "radius.example.org",
			"server_ca_file": writeFile(t, dir, "radius-ca.pem", pemCert(newRoot(t, "RADIUS CA").cert)),
		}
	})
	d := e.enrollMLDSA("alice")
	if r := e.send(signedReq{method: http.MethodGet, path: "wifi/profile", cert: d.cert, key: d.key}); r.status != 200 ||
		!strings.Contains(r.body, "Home Net") {
		t.Errorf("signed profile: %d %s", r.status, r.body)
	}
	wantRefusal(t, "unsigned profile", e.send(signedReq{method: http.MethodGet, path: "wifi/profile", cert: d.cert}),
		401, "bad_signature")
	wantRefusal(t, "profile with a body", e.send(signedReq{method: http.MethodGet, path: "wifi/profile",
		body: []byte("x"), cert: d.cert, key: d.key}), 413, "body_too_large")

	r := e.send(signedReq{path: "wifi/simpleenroll", body: csrBody(t, newKey(t, elliptic.P384()), "x"), cert: d.cert, key: d.key})
	if r.status != 200 {
		t.Fatalf("wifi enroll: %d %s", r.status, r.body)
	}
	serial := []byte(r.certs[0].SerialNumber.Text(16))
	wantRefusal(t, "unsigned confirm", e.send(signedReq{path: "wifi/confirm", body: serial, cert: d.cert}),
		401, "bad_signature")
	if r := e.send(signedReq{path: "wifi/confirm", body: serial, cert: d.cert, key: d.key}); r.status != 204 {
		t.Errorf("signed confirm: %d %s", r.status, r.body)
	}
}

// Bad signatures, which someone holding only the EC key can send, don't
// use up the device's own rate limit.
func TestBadSignatureNotChargedToDevice(t *testing.T) {
	e := newMLDSAEnv(t)
	d := e.enrollMLDSA("alice")
	for range 2 * deviceBurst {
		r := e.send(signedReq{path: "wifi/simpleenroll", body: csrBody(t, newKey(t, elliptic.P384()), "x"),
			cert: d.cert, key: genMLDSAKey(t), burst: true})
		if r.status != 401 && r.status != 429 {
			t.Fatalf("bad signature: %d %s", r.status, r.body)
		}
	}
	if r := e.send(signedReq{path: "wifi/simpleenroll", body: csrBody(t, newKey(t, elliptic.P384()), "x"),
		cert: d.cert, key: d.key, burst: true}); r.status != 200 {
		t.Errorf("device after bad signatures: %d %q %s", r.status, r.header.Get("Enroll-Error"), r.body)
	}
}

// malleatedKeyChain is keyChain with a trailing NULL inside the leaf's
// SubjectPublicKeyInfo, which crypto/x509 still parses as the same key.
func malleatedKeyChain(t testing.TB, k *mldsa.PrivateKey) string {
	t.Helper()
	issuer := newRoot(t, "Keystore")
	leaf := issue(t, issuer, &x509.Certificate{Subject: pkix.Name{CommonName: "Android Keystore Key"}}, k.Public())
	var outer struct {
		TBS asn1.RawValue
		Alg asn1.RawValue
		Sig asn1.BitString
	}
	if _, err := asn1.Unmarshal(leaf.Raw, &outer); err != nil {
		t.Fatal(err)
	}
	var elems [][]byte
	found := false
	for rest := outer.TBS.Bytes; len(rest) > 0; {
		var v asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &v); err != nil {
			t.Fatal(err)
		}
		el := v.FullBytes
		if bytes.Equal(el, leaf.RawSubjectPublicKeyInfo) {
			el = attTLV(0x30, append(bytes.Clone(v.Bytes), 0x05, 0x00))
			found = true
		}
		elems = append(elems, el)
	}
	if !found {
		t.Fatal("no SubjectPublicKeyInfo in the TBS")
	}
	tbs := attTLV(0x30, bytes.Join(elems, nil))
	h := sha512.Sum384(tbs)
	sig, err := ecdsa.SignASN1(rand.Reader, issuer.key.(*ecdsa.PrivateKey), h[:])
	if err != nil {
		t.Fatal(err)
	}
	bits, _ := asn1.Marshal(asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)})
	der := attSequence(tbs, outer.Alg.FullBytes, bits)
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("malleated certificate doesn't parse: %v", err)
	}
	if bytes.Equal(c.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) || !k.PublicKey().Equal(c.PublicKey) {
		t.Fatal("malleated certificate doesn't hold the same key in another encoding")
	}
	return base64.StdEncoding.EncodeToString(der)
}

// The same ML-DSA key in another encoding is still the same key: it is
// stored canonically and can't pass for a new key at renewal.
func TestMLDSAKeyEncoding(t *testing.T) {
	e := newMLDSAEnv(t)
	ec := newKey(t, elliptic.P384())
	pq := genMLDSAKey(t)
	r := e.send(signedReq{path: "device/simpleenroll", bearer: e.code("alice", "Phone"), body: csrBody(t, ec, "x"),
		newKey: pq, newKeyChain: malleatedKeyChain(t, pq)})
	if r.status != 200 {
		t.Fatalf("enroll: %d %s", r.status, r.body)
	}
	d := device{tlsCert(r.certs, ec), pq}
	canonical, err := x509.MarshalPKIXPublicKey(pq.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	c, err := e.store.Certificate(context.Background(), store.KindDevice, openbao.SerialText(r.certs[0].SerialNumber))
	if err != nil || !bytes.Equal(c.MLDSAKey, canonical) {
		t.Errorf("stored key isn't the canonical encoding: %v", err)
	}
	wantRefusal(t, "renewal with the current key in another encoding", e.send(signedReq{path: "device/simplereenroll",
		body: csrBody(t, newKey(t, elliptic.P384()), "x"), cert: d.cert, key: d.key,
		newKey: pq, newKeyChain: malleatedKeyChain(t, pq)}), 400, "bad_ml_dsa_key")
	wantRefusal(t, "renewal with the current key, canonical", e.send(signedReq{path: "device/simplereenroll",
		body: csrBody(t, newKey(t, elliptic.P384()), "x"), cert: d.cert, key: d.key,
		newKey: pq}), 400, "bad_ml_dsa_key")
}

func TestHeaderParsing(t *testing.T) {
	sig := base64.StdEncoding.EncodeToString(make([]byte, mldsa.MLDSA87SignatureSize))
	for _, c := range []struct {
		values []string
		want   string
	}{
		{nil, "missing"},
		{[]string{""}, "missing"},
		{[]string{"", sig}, "more than one"},
		{[]string{sig, sig}, "more than one"},
		{[]string{sig[:100] + "\n" + sig[100:]}, "line break"},
		{[]string{sig[:100] + "\r" + sig[100:]}, "line break"},
		{[]string{sig[4:]}, "characters"},
		{[]string{strings.TrimRight(sig, "=")}, "characters"},
		{[]string{sig[:100] + " " + sig[101:]}, "not standard base64"},
		{[]string{sig}, ""},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		for _, v := range c.values {
			r.Header.Add(headerMLDSASignature, v)
		}
		_, err := fixedHeader(r, headerMLDSASignature, mldsa.MLDSA87SignatureSize)
		if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%q: %v, want %q", c.values, err, c.want)
		}
		r = httptest.NewRequest(http.MethodGet, "/", nil)
		for _, v := range c.values {
			r.Header.Add("Key-Attestation", v)
		}
		if _, err := certificateChain(r, "Key-Attestation"); c.want != "" && c.want != "characters" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("chain %q: %v, want %q", c.values, err, c.want)
		}
	}
}

// A proof without the key it proves is a client bug, not a request
// without a key.
func TestOrphanKeyProof(t *testing.T) {
	e := newEnv(t)
	wantRefusal(t, "proof without key", e.send(signedReq{path: "device/simpleenroll", bearer: e.code("alice", "Phone"),
		body: csrBody(t, newKey(t, elliptic.P384()), "x"), newKey: genMLDSAKey(t),
		headers: func(h http.Header) { h.Del("ML-DSA-Key") }}), 400, "bad_ml_dsa_key")
}

// attestedKeys is the Key-Attestation and ML-DSA-Key headers for a new EC
// key at level (1 TEE, 2 StrongBox) and a new TEE ML-DSA key, both with
// challenge.
func attestedKeys(t *testing.T, root, inter *ca, ec *ecdsa.PrivateKey, level int, pq *mldsa.PrivateKey, challenge []byte) (string, string) {
	t.Helper()
	return attestationHeaderFor(t, root, inter, ec, attKeyDescriptionWith(challenge, testAppPackage, level, testBootKey, 1)),
		attestationHeaderFor(t, root, inter, pq, attKeyDescription(challenge))
}

func TestMLDSAAttestedReenroll(t *testing.T) {
	e, root, inter := newAttestationEnv(t, false)
	e.svc.cfg.RequireMLDSAKey = true
	code := e.code("alice", "Phone")
	challenge := sha256.Sum256([]byte(code))
	ec, pq := newKey(t, elliptic.P384()), genMLDSAKey(t)
	att, pqChain := attestedKeys(t, root, inter, ec, 1, pq, challenge[:])
	r := e.send(signedReq{path: "device/simpleenroll", bearer: code, body: csrBody(t, ec, "x"),
		attestation: att, newKey: pq, newKeyChain: pqChain})
	if r.status != 200 {
		t.Fatalf("enroll: %d %s", r.status, r.body)
	}
	d := device{tlsCert(r.certs, ec), pq}

	// The ML-DSA key of a renewal must name the presented credential too.
	renewal := sha256.Sum256(r.certs[0].Raw)
	ec2, pq2 := newKey(t, elliptic.P384()), genMLDSAKey(t)
	att2, _ := attestedKeys(t, root, inter, ec2, 1, pq2, renewal[:])
	_, oldChain := attestedKeys(t, root, inter, ec2, 1, pq2, challenge[:])
	wantRefusal(t, "ML-DSA key attested for the code", e.send(signedReq{path: "device/simplereenroll",
		body: csrBody(t, ec2, "x"), cert: d.cert, key: d.key, attestation: att2, newKey: pq2, newKeyChain: oldChain}),
		403, "attestation_refused")
	_, pqChain2 := attestedKeys(t, root, inter, ec2, 1, pq2, renewal[:])
	r = e.send(signedReq{path: "device/simplereenroll", body: csrBody(t, ec2, "x"), cert: d.cert, key: d.key,
		attestation: att2, newKey: pq2, newKeyChain: pqChain2})
	if r.status != 200 {
		t.Fatalf("attested renewal: %d %s", r.status, r.body)
	}
	if !strings.Contains(e.logs.String(), `"msg":"reenroll_device"`) ||
		!strings.Contains(e.logs.String(), `"ml_dsa_attestation_security_level":"TrustedEnvironment"`) {
		t.Error("renewal's keys not logged")
	}
}

// require_strongbox applies to the EC key only; StrongBox has no ML-DSA.
func TestMLDSARequireStrongBox(t *testing.T) {
	e, root, inter := newAttestationEnv(t, false)
	e.svc.cfg.RequireMLDSAKey = true
	e.svc.attestation.RequireStrongBox = true
	enroll := func(curve elliptic.Curve, level int) result {
		code := e.code("alice", "Phone")
		challenge := sha256.Sum256([]byte(code))
		ec, pq := newKey(t, curve), genMLDSAKey(t)
		att, pqChain := attestedKeys(t, root, inter, ec, level, pq, challenge[:])
		return e.send(signedReq{path: "device/simpleenroll", bearer: code, body: csrBody(t, ec, "x"),
			attestation: att, newKey: pq, newKeyChain: pqChain})
	}
	if r := enroll(elliptic.P256(), 2); r.status != 200 {
		t.Errorf("StrongBox P-256 + TEE ML-DSA: %d %s", r.status, r.body)
	}
	wantRefusal(t, "TEE P-384 + TEE ML-DSA", enroll(elliptic.P384(), 1), 403, "attestation_refused")
}

// An ML-DSA key any certificate has had is refused before OpenBao signs,
// for a first enrollment (without using up the code) and for a renewal
// back to an older key.
func TestMLDSAKeyReuseRefusedBeforeSigning(t *testing.T) {
	e := newMLDSAEnv(t)
	d := e.enrollMLDSA("alice")
	signed := func() int {
		e.bao.mu.Lock()
		defer e.bao.mu.Unlock()
		return len(e.bao.issued)
	}

	before := signed()
	code := e.code("carol", "Phone")
	wantRefusal(t, "enrollment with another device's ML-DSA key", e.send(signedReq{path: "device/simpleenroll",
		bearer: code, body: csrBody(t, newKey(t, elliptic.P384()), "x"), newKey: d.key}), 400, "bad_ml_dsa_key")
	if n := signed(); n != before {
		t.Errorf("OpenBao signed %d certificates for a reused key", n-before)
	}
	if r := e.send(signedReq{path: "device/simpleenroll", bearer: code,
		body: csrBody(t, newKey(t, elliptic.P384()), "x"), newKey: genMLDSAKey(t)}); r.status != 200 {
		t.Fatalf("code after a refused reused key: %d %s", r.status, r.body)
	}

	// A -> B, then back to A.
	ecB := newKey(t, elliptic.P384())
	pqB := genMLDSAKey(t)
	r := e.send(signedReq{path: "device/simplereenroll", body: csrBody(t, ecB, "x"), cert: d.cert, key: d.key, newKey: pqB})
	if r.status != 200 {
		t.Fatalf("renewal: %d %s", r.status, r.body)
	}
	b := device{tlsCert(r.certs, ecB), pqB}
	before = signed()
	wantRefusal(t, "renewal back to the older ML-DSA key", e.send(signedReq{path: "device/simplereenroll",
		body: csrBody(t, newKey(t, elliptic.P384()), "x"), cert: b.cert, key: b.key, newKey: d.key}), 400, "bad_ml_dsa_key")
	if n := signed(); n != before {
		t.Errorf("OpenBao signed %d certificates for a reused key", n-before)
	}
}

// The Content-Type of an authenticated CSR POST is checked only after the
// ML-DSA signature: a wrong signature with a wrong type is still 401
// bad_signature, so a stolen EC key alone learns nothing more.
func TestMLDSASignatureCheckedBeforeContentType(t *testing.T) {
	e := newMLDSAEnv(t)
	d := e.enrollMLDSA("alice")
	textPlain := func(h http.Header) { h.Set("Content-Type", "text/plain") }
	wantRefusal(t, "wrong signature and type", e.send(signedReq{path: "wifi/simpleenroll", body: csrBody(t, newKey(t, elliptic.P384()), "x"),
		cert: d.cert, key: genMLDSAKey(t), headers: textPlain}), 401, "bad_signature")
	wantRefusal(t, "wrong signature and type on renewal", e.send(signedReq{path: "device/simplereenroll", body: csrBody(t, newKey(t, elliptic.P384()), "x"),
		cert: d.cert, key: genMLDSAKey(t), newKey: genMLDSAKey(t), headers: textPlain}), 401, "bad_signature")
	wantRefusal(t, "right signature, wrong type", e.send(signedReq{path: "wifi/simpleenroll", body: csrBody(t, newKey(t, elliptic.P384()), "x"),
		cert: d.cert, key: d.key, headers: textPlain}), 415, "unsupported_media_type")
}
