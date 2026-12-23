// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package enroll

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nosini/eap-enroll-server/internal/openbao"
	"github.com/nosini/eap-enroll-server/internal/slhdsa"
	"github.com/nosini/eap-enroll-server/internal/store"
)

// clientMessageV2 builds the version 2 message from the protocol
// description, independently of the service's signedMessageV2.
func clientMessageV2(purpose string, exporter, cert, keyHash, body []byte, method, path string) []byte {
	m := append([]byte("eap-enroll signature v2"), 0)
	m = append(m, (purpose + strings.Repeat("\x00", 16-len(purpose)))...)
	m = append(m, exporter...)
	if cert == nil {
		m = append(m, make([]byte, 64)...)
	} else {
		h := sha512.Sum512(cert)
		m = append(m, h[:]...)
	}
	m = append(m, keyHash...)
	h := sha512.Sum512(body)
	m = append(m, h[:]...)
	return append(m, method+" "+path...)
}

// clientKeyHash is item 5 of that message for the headers as sent.
func clientKeyHash(t testing.TB, h http.Header, path string) []byte {
	t.Helper()
	var all []byte
	present := false
	for _, name := range []string{"Key-Attestation", "ML-DSA-Key", "SLH-DSA-Key"} {
		v, err := base64.StdEncoding.DecodeString(h.Get(name))
		if err != nil {
			t.Fatal(err)
		}
		present = present || h.Get(name) != ""
		all = binary.BigEndian.AppendUint32(all, uint32(len(v)))
		all = append(all, v...)
	}
	if !present || !strings.HasPrefix(path, "device/") {
		return make([]byte, 64)
	}
	sum := sha512.Sum512(all)
	return sum[:]
}

func genSLHKey(t testing.TB) *slhdsa.PrivateKey {
	t.Helper()
	k, err := slhdsa.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func slhSign(t testing.TB, k *slhdsa.PrivateKey, message []byte) string {
	t.Helper()
	sig, err := k.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

// serverKeyConfig configures a new server key (and the Wi-Fi profile it
// needs), and returns it.
func serverKeyConfig(t *testing.T, cfg map[string]any, dir string) *slhdsa.PrivateKey {
	t.Helper()
	k := genSLHKey(t)
	pem, err := k.PEM()
	if err != nil {
		t.Fatal(err)
	}
	cfg["server_slh_dsa"] = map[string]any{
		"key_file": writeFile(t, dir, "slh-dsa.pem", string(pem)), "standby_key": strings.Repeat("ab", 32),
	}
	cfg["wifi_profile"] = map[string]any{
		"ssid": "Home Net", "server_domain": "radius.example.org",
		"server_ca_file": writeFile(t, dir, "radius-ca.pem", pemCert(newRoot(t, "RADIUS CA").cert)),
	}
	return k
}

func newSLHEnv(t *testing.T, require bool) *env {
	t.Helper()
	return newEnvWith(t, func(cfg map[string]any, dir string) {
		serverKeyConfig(t, cfg, dir)
		cfg["require_slh_dsa_key"] = require
	})
}

// enrollSLH enrolls a device with all three keys, or without an ML-DSA key.
func (e *env) enrollSLH(user string, withMLDSA bool) (device, *slhdsa.PrivateKey) {
	e.t.Helper()
	ec, slh := newKey(e.t, elliptic.P384()), genSLHKey(e.t)
	q := signedReq{path: "device/simpleenroll", bearer: e.code(user, "Phone"), body: csrBody(e.t, ec, "x"), newSLHKey: slh}
	if withMLDSA {
		q.newKey = genMLDSAKey(e.t)
	}
	r := e.send(q)
	if r.status != 200 {
		e.t.Fatalf("device enroll: %d %q %s %v", r.status, r.header.Get("Enroll-Error"), r.body, r.err)
	}
	return device{tlsCert(r.certs, ec), q.newKey}, slh
}

func TestSignedMessageV2Vectors(t *testing.T) {
	seq := func(from, to int) (b []byte) {
		for i := from; i < to; i++ {
			b = append(b, byte(i))
		}
		return b
	}
	root, _ := hex.DecodeString("42cffe64ddbd6731063752684df77c8b58c225dc6b491208916b654ea1393176")
	slhKey := append(seq(0x40, 0x60), root...)
	const est = "/.well-known/est/"
	for _, v := range []struct {
		name, purpose string
		cert          []byte
		keys          keyHeaders
		body, path    string
		want          string
	}{
		{"renewal", "request", []byte("client certificate"),
			keyHeaders{[]byte("attestation chain"), []byte("ML-DSA key chain"), slhKey},
			"TUlJQg==", est + "device/simplereenroll", `
6561702d656e726f6c6c207369676e6174757265207632007265717565737400
0000000000000000000102030405060708090a0b0c0d0e0f1011121314151617
18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637
38393a3b3c3d3e3faf077d55ba93d17a0b8db74ae34936605cb93b0e2f914d4a
f4e60719621fbaa887aae24db3e9a02248f5f5db38fb5d6aa44cc6f1ff1dcc45
4a0bd1fbd9d55394780552e7caaec5be1e9e3fafb98bbb56f14b2306bdb4aeae
dec06914e0353f9d9449d7a59b88fa850c7c2da361075d11c1abb66dc770e8d2
99d88c27bb85e02ed71706aae611d591ea9ad06ee71b5c03e14dac0271880e7d
d8bcdc1bf0cbf9a9ac718939b5a1f6effa4ff6926d556af60be503de2bba4db3
294745370cf7e427504f5354202f2e77656c6c2d6b6e6f776e2f6573742f6465
766963652f73696d706c657265656e726f6c6c`},
		{"setup", "new-key", nil, keyHeaders{slhdsaKey: slhKey},
			"TUlJQg==", est + "device/simpleenroll", `
6561702d656e726f6c6c207369676e6174757265207632006e65772d6b657900
0000000000000000000102030405060708090a0b0c0d0e0f1011121314151617
18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637
38393a3b3c3d3e3f000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000000
0000000000000000f4b9e67fa947361080b0a7b9a37cc158705babcb8834aaa9
751be531ed6c7cf658ee61b6b3fdbedb4ff6e78d8a25fced1cf9c78a17772aae
a79ff36630fe09cbd71706aae611d591ea9ad06ee71b5c03e14dac0271880e7d
d8bcdc1bf0cbf9a9ac718939b5a1f6effa4ff6926d556af60be503de2bba4db3
294745370cf7e427504f5354202f2e77656c6c2d6b6e6f776e2f6573742f6465
766963652f73696d706c65656e726f6c6c`},
		{"server", "server", []byte("server certificate"), keyHeaders{},
			"", est + "server/proof", `
6561702d656e726f6c6c207369676e6174757265207632007365727665720000
0000000000000000000102030405060708090a0b0c0d0e0f1011121314151617
18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637
38393a3b3c3d3e3f5de467f4a21e590767a7913c191f2408c7fc4fa38d5387e6
450a57d57cdec70dc54060231dad2e081ddbd992928a858f70fdbf34424ba81f
6bd3b1a7ad3c7b86000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000000
0000000000000000cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc
83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81
a538327af927da3e504f5354202f2e77656c6c2d6b6e6f776e2f6573742f7365
727665722f70726f6f66`},
	} {
		got := signedMessageV2(v.purpose, seq(0, 64), v.cert, v.keys, []byte(v.body), "POST", v.path)
		if want := strings.ReplaceAll(v.want, "\n", ""); hex.EncodeToString(got) != want {
			t.Errorf("%s:\n got %x\nwant %s", v.name, got, want)
		}
	}
}

func TestSLHDSAEnroll(t *testing.T) {
	e := newSLHEnv(t, true)
	code := e.code("alice", "Phone")
	ec, pq, slh := newKey(t, elliptic.P384()), genMLDSAKey(t), genSLHKey(t)
	good := signedReq{path: "device/simpleenroll", bearer: code, body: csrBody(t, ec, "x"), newKey: pq, newSLHKey: slh}

	// None of these use up the code.
	for _, c := range []struct {
		what   string
		change func(*signedReq)
		status int
		reason string
	}{
		{"no SLH-DSA key", func(q *signedReq) { q.newSLHKey = nil }, 403, "slh_dsa_key_required"},
		{"no proof", func(q *signedReq) {
			q.headers = func(h http.Header) { h.Del("SLH-DSA-Key-Proof") }
		}, 400, "bad_slh_dsa_key"},
		{"proof without key", func(q *signedReq) {
			q.newSLHKey = nil
			q.headers = func(h http.Header) { h.Set("SLH-DSA-Key-Proof", "AAAA") }
		}, 400, "bad_slh_dsa_key"},
		{"empty key", func(q *signedReq) {
			q.headers = func(h http.Header) { h.Set("SLH-DSA-Key", "") }
		}, 400, "bad_slh_dsa_key"},
		{"two keys", func(q *signedReq) {
			q.headers = func(h http.Header) { h.Add("SLH-DSA-Key", h.Get("SLH-DSA-Key")) }
		}, 400, "bad_slh_dsa_key"},
		{"short key", func(q *signedReq) {
			q.headers = func(h http.Header) { h.Set("SLH-DSA-Key", h.Get("SLH-DSA-Key")[4:]) }
		}, 400, "bad_slh_dsa_key"},
		// The ML-DSA proof is checked first, and covers the SLH-DSA key.
		{"SLH-DSA key replaced", func(q *signedReq) {
			q.headers = func(h http.Header) {
				h.Set("SLH-DSA-Key", base64.StdEncoding.EncodeToString(genSLHKey(t).Public()))
			}
		}, 400, "bad_ml_dsa_key"},
		{"attestation not covered", func(q *signedReq) {
			q.headers = func(h http.Header) { h.Set("Key-Attestation", "AAAA") }
		}, 400, "bad_ml_dsa_key"},
		// Not required here, but the message covers its value.
		{"malformed attestation", func(q *signedReq) {
			q.headers = func(h http.Header) { h.Set("Key-Attestation", "not base64") }
		}, 400, "bad_attestation"},
		{"empty attestation", func(q *signedReq) {
			q.headers = func(h http.Header) { h.Set("Key-Attestation", "") }
		}, 400, "bad_attestation"},
		{"malformed ML-DSA key", func(q *signedReq) {
			q.headers = func(h http.Header) { h.Set("ML-DSA-Key", "not base64") }
		}, 400, "bad_ml_dsa_key"},
		{"purpose request", func(q *signedReq) {
			q.newKey = nil
			q.sign = func(m []byte) []byte {
				return bytes.Replace(m, []byte("new-key"), []byte("request"), 1)
			}
		}, 400, "bad_slh_dsa_key"},
	} {
		q := good
		c.change(&q)
		wantRefusal(t, c.what, e.send(q), c.status, c.reason)
	}

	// Attestation that isn't required may be sent, and is then covered.
	good.attestation = "AAAA"
	r := e.send(good)
	if r.status != 200 {
		t.Fatalf("enroll: %d %q %s", r.status, r.header.Get("Enroll-Error"), r.body)
	}
	if !strings.Contains(e.logs.String(), `"slh_dsa_key":"`+slhdsa.Fingerprint(slh.Public())) {
		t.Error("enroll_device doesn't log the SLH-DSA key")
	}
	c, err := e.store.Certificate(context.Background(), store.KindDevice, openbao.SerialText(r.certs[0].SerialNumber))
	if err != nil || !bytes.Equal(c.SLHDSAKey, slh.Public()) || c.MLDSAKey == nil {
		t.Errorf("stored keys: %+v %v", c, err)
	}

	// The key can't be used for another device, and trying doesn't use up
	// the code.
	code = e.code("carol", "Phone")
	reuse := signedReq{path: "device/simpleenroll", bearer: code, body: csrBody(t, newKey(t, elliptic.P384()), "x"),
		newKey: genMLDSAKey(t), newSLHKey: slh}
	wantRefusal(t, "another device's key", e.send(reuse), 400, "bad_slh_dsa_key")
	reuse.newSLHKey = genSLHKey(t)
	if r := e.send(reuse); r.status != 200 {
		t.Errorf("code after refusals: %d %s", r.status, r.body)
	}
}

func TestSLHDSAAttestedRenewal(t *testing.T) {
	var root, inter *ca
	e := newEnvWith(t, func(cfg map[string]any, dir string) {
		root, inter = attestationConfig(t, cfg, dir)
		serverKeyConfig(t, cfg, dir)
		cfg["require_ml_dsa_key"] = true
		cfg["require_slh_dsa_key"] = true
	})
	e.svc.attestStatus = nil

	q := signedReq{path: "device/simpleenroll", bearer: e.code("alice", "Phone")}
	challenge := sha256.Sum256([]byte(q.bearer))
	for _, event := range []string{"enroll_device", "reenroll_device"} {
		ec, pq, slh := newKey(t, elliptic.P384()), genMLDSAKey(t), genSLHKey(t)
		q.body, q.newKey, q.newSLHKey = csrBody(t, ec, "x"), pq, slh
		q.attestation, q.newKeyChain = attestedKeys(t, root, inter, ec, 1, pq, challenge[:])
		r := e.send(q)
		if r.status != 200 {
			t.Fatalf("%s: %d %q %s %v", event, r.status, r.header.Get("Enroll-Error"), r.body, r.err)
		}

		spki, err := x509.MarshalPKIXPublicKey(pq.Public())
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(spki)
		var entry map[string]any
		for line := range strings.SplitSeq(e.logs.String(), "\n") {
			entry = nil
			if json.Unmarshal([]byte(line), &entry) == nil && entry["msg"] == event {
				break
			}
		}
		if entry["msg"] != event || entry["attestation_security_level"] != "TrustedEnvironment" ||
			entry["ml_dsa_attestation_security_level"] != "TrustedEnvironment" ||
			entry["ml_dsa_key"] != hex.EncodeToString(sum[:]) || entry["slh_dsa_key"] != slhdsa.Fingerprint(slh.Public()) {
			t.Errorf("%s missing attestation or key fingerprints: %v", event, entry)
		}
		challenge = sha256.Sum256(r.certs[0].Raw)
		q = signedReq{path: "device/simplereenroll", cert: tlsCert(r.certs, ec), key: pq, slhKey: slh}
	}
	q.method, q.path = http.MethodGet, "wifi/profile"
	if r := e.send(q); r.status != 200 {
		t.Errorf("renewed credential: %d %s", r.status, r.body)
	}
}

func TestSLHDSASignedRequests(t *testing.T) {
	e := newSLHEnv(t, true)
	d, slh := e.enrollSLH("alice", true)
	profile := signedReq{method: http.MethodGet, path: "wifi/profile", cert: d.cert, key: d.key, slhKey: slh}
	if r := e.send(profile); r.status != 200 {
		t.Fatalf("signed profile: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
	// The new keys' headers mean nothing here, and the message has none.
	ignored := profile
	ignored.headers = func(h http.Header) { h.Set("SLH-DSA-Key", "junk") }
	if r := e.send(ignored); r.status != 200 {
		t.Errorf("profile with a new key's header: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
	for _, c := range []struct {
		what   string
		change func(*signedReq)
	}{
		{"no signatures", func(q *signedReq) { q.key, q.slhKey = nil, nil }},
		{"no SLH-DSA signature", func(q *signedReq) {
			q.headers = func(h http.Header) { h.Del("SLH-DSA-Signature") }
		}},
		{"no ML-DSA signature", func(q *signedReq) { q.key = nil }},
		{"another SLH-DSA key", func(q *signedReq) { q.slhKey = genSLHKey(t) }},
		{"another ML-DSA key", func(q *signedReq) { q.key = genMLDSAKey(t) }},
		{"empty signature", func(q *signedReq) {
			q.headers = func(h http.Header) { h.Set("SLH-DSA-Signature", "") }
		}},
		{"two signatures", func(q *signedReq) {
			q.headers = func(h http.Header) { h.Add("SLH-DSA-Signature", h.Get("SLH-DSA-Signature")) }
		}},
		{"another connection", func(q *signedReq) {
			q.sign = func(m []byte) []byte { m[40] ^= 1; return m }
		}},
		{"purpose new-key", func(q *signedReq) {
			q.sign = func(m []byte) []byte { return bytes.Replace(m, []byte("request"), []byte("new-key"), 1) }
		}},
		// No fallback to version 1, not for the ML-DSA signature either.
		{"version 1 ML-DSA signature", func(q *signedReq) {
			c := e.dial(d.cert, nil)
			m := clientMessage(c.export("EXPORTER-eap-enroll-request-signature", 32), c.cert, nil, "GET", estPrefix+"wifi/profile")
			q.headers = func(h http.Header) { h.Set("ML-DSA-Signature", mldsaSign(t, d.key, m)) }
		}},
	} {
		q := profile
		c.change(&q)
		wantRefusal(t, c.what, e.send(q), 401, "bad_signature")
	}
	if r := e.send(profile); r.status != 200 {
		t.Errorf("after refused signatures: %d %s", r.status, r.body)
	}
}

func TestSLHDSAReenroll(t *testing.T) {
	e := newSLHEnv(t, false)
	d, slh := e.enrollSLH("alice", true)
	ec := newKey(t, elliptic.P384())
	good := signedReq{path: "device/simplereenroll", body: csrBody(t, ec, "x"), cert: d.cert, key: d.key, slhKey: slh,
		newKey: genMLDSAKey(t), newSLHKey: genSLHKey(t)}

	for _, c := range []struct {
		what   string
		change func(*signedReq)
		status int
		reason string
	}{
		{"no new SLH-DSA key", func(q *signedReq) { q.newSLHKey = nil }, 403, "slh_dsa_key_required"},
		{"current SLH-DSA key", func(q *signedReq) { q.newSLHKey = slh }, 400, "bad_slh_dsa_key"},
		{"unsigned", func(q *signedReq) { q.key, q.slhKey = nil, nil }, 401, "bad_signature"},
		// The request signatures cover the new keys too.
		{"new key replaced", func(q *signedReq) {
			q.headers = func(h http.Header) {
				h.Set("SLH-DSA-Key", base64.StdEncoding.EncodeToString(genSLHKey(t).Public()))
			}
		}, 401, "bad_signature"},
		// Decoded before the signatures that cover it, also without an
		// SLH-DSA-Key.
		{"malformed attestation", func(q *signedReq) {
			q.newSLHKey = nil
			q.headers = func(h http.Header) { h.Set("Key-Attestation", "not base64") }
		}, 400, "bad_attestation"},
		{"malformed new key", func(q *signedReq) {
			q.headers = func(h http.Header) { h.Set("SLH-DSA-Key", "AAAA") }
		}, 400, "bad_slh_dsa_key"},
	} {
		q := good
		c.change(&q)
		wantRefusal(t, c.what, e.send(q), c.status, c.reason)
	}

	r := e.send(good)
	if r.status != 200 {
		t.Fatalf("renewal: %d %q %s", r.status, r.header.Get("Enroll-Error"), r.body)
	}
	renewed := signedReq{method: http.MethodGet, path: "wifi/profile", cert: tlsCert(r.certs, ec), key: good.newKey, slhKey: slh}
	wantRefusal(t, "renewed credential with the old SLH-DSA key", e.send(renewed), 401, "bad_signature")
	renewed.slhKey = good.newSLHKey
	if r := e.send(renewed); r.status != 200 {
		t.Errorf("renewed credential: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
}

// A credential without an SLH-DSA key keeps signing version 1, may add a
// key by renewing, and is refused once keys are required.
func TestSLHDSAUpgrade(t *testing.T) {
	e := newSLHEnv(t, false)
	d := e.enrollMLDSA("alice")
	other := e.enrollMLDSA("carol")
	profile := func(d device, slh *slhdsa.PrivateKey) result {
		return e.send(signedReq{method: http.MethodGet, path: "wifi/profile", cert: d.cert, key: d.key, slhKey: slh})
	}
	if r := profile(d, nil); r.status != 200 {
		t.Fatalf("version 1: %d %q", r.status, r.header.Get("Enroll-Error"))
	}

	// ML-DSA-Signature is version 1 (slhKey is nil), both proofs are
	// version 2.
	ec, pq, slh := newKey(t, elliptic.P384()), genMLDSAKey(t), genSLHKey(t)
	r := e.send(signedReq{path: "device/simplereenroll", body: csrBody(t, ec, "x"), cert: d.cert, key: d.key,
		newKey: pq, newSLHKey: slh})
	if r.status != 200 {
		t.Fatalf("renewal adding an SLH-DSA key: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
	upgraded := device{tlsCert(r.certs, ec), pq}

	e.svc.cfg.RequireSLHDSAKey = true
	wantRefusal(t, "credential without a key, required", profile(other, nil), 403, "slh_dsa_key_required")
	if r := profile(upgraded, slh); r.status != 200 {
		t.Errorf("credential with a key, required: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
	if n := e.events("credential_reuse") + e.events("device_disabled"); n != 0 {
		t.Errorf("%d devices disabled", n)
	}

	// A new connection with the retired EC key alone cannot affect the
	// upgraded credential. A copy with its ML-DSA key still counts as reuse.
	e.advance(time.Minute)
	unsigned := signedReq{method: http.MethodGet, path: "wifi/profile", cert: d.cert, burst: true}
	for range postBurst {
		wantRefusal(t, "old EC key alone", e.send(unsigned), 401, "bad_signature")
	}
	wantRefusal(t, "address exhausted", e.send(unsigned), 429, "rate_limited")
	if r := e.send(signedReq{method: http.MethodGet, path: "wifi/profile", cert: upgraded.cert,
		key: pq, slhKey: slh, burst: true}); r.status != 200 {
		t.Fatalf("upgraded credential after unsigned requests: %d %s", r.status, r.body)
	}
	unsigned.key = d.key
	wantRefusal(t, "signed with retired credential", e.send(unsigned), 403, "credential_reuse")
	if e.events("credential_reuse") != 1 {
		t.Error("reuse not logged")
	}
	wantRefusal(t, "device after reuse", profile(upgraded, slh), 403, "device_disabled")
}

// A phone that can't make an ML-DSA key can have an SLH-DSA key.
func TestSLHDSAWithoutMLDSA(t *testing.T) {
	e := newSLHEnv(t, true)
	d, slh := e.enrollSLH("alice", false)
	q := signedReq{path: "wifi/simpleenroll", body: csrBody(t, newKey(t, elliptic.P384()), "x"), cert: d.cert, slhKey: slh}
	if r := e.send(q); r.status != 200 {
		t.Errorf("SLH-DSA only: %d %q", r.status, r.header.Get("Enroll-Error"))
	}
	e.svc.cfg.RequireMLDSAKey = true
	wantRefusal(t, "signed but missing ML-DSA key", e.send(q), 403, "ml_dsa_key_required")
	q.slhKey = nil
	wantRefusal(t, "unsigned", e.send(q), 401, "bad_signature")
}

func TestCorruptStoredSLHDSAKey(t *testing.T) {
	s := new(Service)
	for _, size := range []int{0, slhdsa.PublicKeySize - 1, slhdsa.PublicKeySize + 1} {
		cred := store.Certificate{SLHDSAKey: make([]byte, size)}
		r := httptest.NewRequest(http.MethodGet, estPrefix+"wifi/profile", nil)
		_, err := s.readSignedRequest(httptest.NewRecorder(), r, cred, 0)
		var f *Failure
		if !errors.As(err, &f) || f.Status != 500 || f.Reason != "store_error" {
			t.Errorf("stored key of %d bytes: got %v, want 500 store_error", size, err)
		}
	}
}
