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
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nosini/eap-enroll-server/internal/attest"
	"github.com/nosini/eap-enroll-server/internal/config"
	"github.com/nosini/eap-enroll-server/internal/openbao"
	"github.com/nosini/eap-enroll-server/internal/slhdsa"
	"github.com/nosini/eap-enroll-server/internal/store"
)

// maxBody bounds an EST request body (a base64 CSR is well below 2 KiB).
const maxBody = 16 << 10

// maxConfirmBody bounds a wifi/confirm body, a serial in hex.
const maxConfirmBody = 256

// maxChainHeader bounds the base64 text of each certificate chain header
// (Key-Attestation, ML-DSA-Key). A longer one is refused with 400.
const maxChainHeader = 16 << 10

// maxHeaderBytes is the server's limit for all request headers. A renewal
// with two chains and two signatures each of ML-DSA and SLH-DSA needs 174
// KiB for those.
const maxHeaderBytes = 192 << 10

const estPrefix = "/.well-known/est/"

const pkcs7Type = "application/pkcs7-mime; smime-type=certs-only"

// encodeCerts is the EST response body: base64 of a certs-only PKCS#7,
// without line breaks. Strict decoders (Java's Base64.getDecoder(), GNU
// base64) reject CR, so no MIME-style lines.
func encodeCerts(certs []*x509.Certificate) ([]byte, error) {
	der, err := certsOnly(certs)
	if err != nil {
		return nil, err
	}
	return []byte(base64.StdEncoding.EncodeToString(der)), nil
}

// Handler returns the EST HTTP handler.
func (s *Service) Handler() (http.Handler, error) {
	wifiCA, err := cacertsBody(s.cfg.WifiCACertsFile)
	if err != nil {
		return nil, err
	}
	deviceCA, err := cacertsBody(s.cfg.DeviceCACertsFile)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	if s.prover != nil {
		mux.HandleFunc("POST "+estPrefix+"server/proof", s.handleServerProof)
	}
	mux.HandleFunc("GET "+estPrefix+"wifi/cacerts", s.static(wifiCA))
	mux.HandleFunc("GET "+estPrefix+"device/cacerts", s.static(deviceCA))
	mux.HandleFunc("POST "+estPrefix+"device/simpleenroll", s.handleDeviceEnroll)
	mux.HandleFunc("POST "+estPrefix+"wifi/simpleenroll", s.handleEnroll("enroll_wifi", s.wifiProfile()))
	mux.HandleFunc("POST "+estPrefix+"device/simplereenroll", s.handleEnroll("reenroll_device", s.deviceProfile()))
	mux.HandleFunc("POST "+estPrefix+"wifi/confirm", s.authenticated("confirm_wifi", maxConfirmBody, s.handleConfirm))
	if s.cfg.WifiProfile != nil {
		var pins []string
		if s.prover != nil {
			pins = s.prover.pins
		}
		profile, err := profileBody(s.cfg.WifiProfile, s.cfg.WifiKeyCurves, pins)
		if err != nil {
			return nil, err
		}
		mux.HandleFunc("GET "+estPrefix+"wifi/profile", s.authenticated("wifi_profile", 0,
			func(w http.ResponseWriter, r *http.Request, a authRequest) {
				s.log.Info("wifi_profile", "remote", r.RemoteAddr, "device", a.dev.ID,
					"username", a.dev.Username, "key_exchange", keyExchange(r))
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.Write(profile)
			}))
	}
	// Every answer carries nosniff, so a client never sniffs a body
	// into a different type than the one it was sent as.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// Before everything else, server/proof included, so the app stops
		// before it sends a setup code.
		if s.cfg.RequirePQKeyExchange && !pqKeyExchange(r) {
			s.refuse(w, r, "request", fail(403, "pq_key_exchange_required", "a key exchange with ML-KEM is required", nil))
			return
		}
		// Signatures cover the path the mux routes by. Anything the mux
		// would decode, clean or ignore (a query) is refused, so that is
		// also exactly what was sent.
		if r.RequestURI != r.URL.Path || path.Clean(r.URL.Path) != r.URL.Path {
			s.refuse(w, r, "request", fail(400, "bad_path", "the request target must be an endpoint's exact path", nil))
			return
		}
		mux.ServeHTTP(w, r)
	}), nil
}

func cacertsBody(path string) ([]byte, error) {
	certs, err := config.ReadCertificates(path)
	if err != nil {
		return nil, err
	}
	return encodeCerts(certs)
}

func (s *Service) static(body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.logSampled("cacerts", func(log *slog.Logger) {
			log.Info("cacerts", "remote", r.RemoteAddr, "path", r.URL.Path, "key_exchange", keyExchange(r))
		})
		w.Header().Set("Content-Type", pkcs7Type)
		w.Header().Set("Content-Transfer-Encoding", "base64")
		w.Write(body)
	}
}

// logSampled lets write log one line if the sampler for name allows it,
// followed by <name>_suppressed with the number of lines dropped in the
// last window, if any. Without a sampler for name, it always logs.
func (s *Service) logSampled(name string, write func(*slog.Logger)) {
	allowed, suppressed := s.samplers[name].allow(s.clockNow())
	if !allowed {
		return
	}
	write(s.log)
	if suppressed > 0 {
		s.log.Warn(name+"_suppressed", "count", suppressed)
	}
}

// refuse logs a refusal and answers with its status.
func (s *Service) refuse(w http.ResponseWriter, r *http.Request, event string, err error, attrs ...any) {
	var f *Failure
	if !errors.As(err, &f) {
		f = fail(500, "internal_error", "internal error", err)
	}
	attrs = append(attrs, "remote", r.RemoteAddr, "reason", f.Reason, "status", f.Status,
		"key_exchange", keyExchange(r))
	if f.Err != nil {
		attrs = append(attrs, "error", f.Err.Error())
	}
	level := slog.LevelWarn
	if f.Status >= 500 {
		level = slog.LevelError
	}
	// The reasons in newSamplers are sampled: an unauthenticated flood of
	// them must not drown the audit events that follow. Every other
	// refusal is always logged.
	s.logSampled(f.Reason, func(log *slog.Logger) {
		log.Log(r.Context(), level, event+"_refused", attrs...)
	})
	if f.Reason == "credential_superseded" {
		// Close keep-alive connections opened before the credential was
		// replaced, so the phone reconnects with the current one.
		w.Header().Set("Connection", "close")
	}
	if f.Status == http.StatusUnauthorized && r.URL != nil && r.URL.Path == estPrefix+"device/simpleenroll" {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	if f.Reason == "too_many_certificates" {
		w.Header().Set("Retry-After", strconv.Itoa(tooManyCertificatesRetry))
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// The reason is a fixed code the client can act on (the app tells a
	// disabled account or a refused attestation from a disabled device,
	// which all answer 403); the body is text meant for logs.
	w.Header().Set("Enroll-Error", f.Reason)
	w.WriteHeader(f.Status)
	io.WriteString(w, f.Message+"\n")
}

func (s *Service) rateLimited(w http.ResponseWriter, r *http.Request, event string, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
	s.refuse(w, r, event, fail(429, "rate_limited", "too many requests", nil))
}

// readBody reads the request body, at most limit bytes.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return nil, fail(413, "body_too_large", "request too large", nil)
	}
	if err != nil {
		return nil, fail(400, "bad_request", "could not read request", nil)
	}
	return body, nil
}

// readCSR checks the request body as a CSR.
func readCSR(body []byte, p profile) (*x509.CertificateRequest, error) {
	csr, err := parseCSR(body, p)
	if err != nil {
		return nil, fail(400, "bad_csr", err.Error(), nil)
	}
	return csr, nil
}

// signedRequest is what a request signature covers; message is nil for a
// request that didn't come over TLS.
func signedRequest(r *http.Request, body []byte) ([]byte, error) {
	if r.TLS == nil {
		return nil, nil
	}
	m, err := requestMessage(r, body)
	if err != nil {
		return nil, fail(500, "internal_error", "internal error", err)
	}
	return m, nil
}

// readNewKey reads the ML-DSA key a device/simpleenroll or
// device/simplereenroll registers. current is the presented credential's
// key (nil for none or for an enrollment): a credential with a key can
// only be renewed with a new, different one.
func (s *Service) readNewKey(r *http.Request, message, current []byte) (*newMLDSAKey, error) {
	k, err := readNewMLDSAKey(r, message)
	if err != nil {
		return nil, fail(400, "bad_ml_dsa_key", "invalid ML-DSA key", err)
	}
	if k == nil {
		if s.cfg.RequireMLDSAKey || len(current) > 0 {
			return nil, fail(403, "ml_dsa_key_required", "an ML-DSA key is required", nil)
		}
		return nil, nil
	}
	if len(current) > 0 {
		cur, err := parseMLDSAKey(current)
		if err != nil {
			return nil, fail(500, "store_error", "internal error", fmt.Errorf("stored ML-DSA key: %w", err))
		}
		if k.pub.Equal(cur) {
			return nil, fail(400, "bad_ml_dsa_key", "invalid ML-DSA key",
				errors.New("the new ML-DSA key is the current credential's"))
		}
	}
	return k, nil
}

// checkDeviceKeys verifies the key attestations of a new device
// credential (when required) and the P-256 rule: a P-256 device key that
// comes with an ML-DSA key must be in StrongBox when attestation is
// required. It returns the attestation results of the CSR's key and of
// the ML-DSA key (nil without one).
func (s *Service) checkDeviceKeys(r *http.Request, csr *x509.CertificateRequest, k *newMLDSAKey, challenge []byte) (attest.Result, *attest.Result, error) {
	if s.attestation == nil {
		return attest.Result{}, nil, nil
	}
	chain, err := certificateChain(r, headerKeyAttestation)
	if err != nil {
		return attest.Result{}, nil, fail(400, "bad_attestation", "invalid key attestation", err)
	}
	res, err := s.verifyAttestation(chain, csr.PublicKey, challenge, *s.attestation)
	if err != nil {
		return res, nil, err
	}
	if k == nil {
		return res, nil, nil
	}
	// StrongBox has no ML-DSA; require_strongbox is about the TLS key.
	policy := *s.attestation
	policy.RequireStrongBox = false
	kres, err := s.verifyAttestation(k.chain, k.pub, challenge, policy)
	if err != nil {
		return res, nil, err
	}
	if kres.VerifiedBootKey != res.VerifiedBootKey || kres.VerifiedBootState != res.VerifiedBootState ||
		kres.DeviceLocked != res.DeviceLocked {
		return res, nil, fail(403, "attestation_refused", "key attestation refused",
			errors.New("the device key and the ML-DSA key attestations name different roots of trust"))
	}
	if !bytes.Equal(kres.ApplicationID, res.ApplicationID) {
		return res, nil, fail(403, "attestation_refused", "key attestation refused",
			errors.New("the device key and the ML-DSA key attestations name different apps"))
	}
	if ec, ok := csr.PublicKey.(*ecdsa.PublicKey); ok && ec.Curve == elliptic.P256() &&
		(res.SecurityLevel != "StrongBox" || res.KeyMintSecurityLevel != "StrongBox") {
		return res, nil, fail(400, "bad_csr", "a P-256 device key must be in StrongBox; use P-384", nil)
	}
	return res, &kres, nil
}

func (s *Service) verifyAttestation(chain []*x509.Certificate, pub crypto.PublicKey, challenge []byte, policy attest.Policy) (attest.Result, error) {
	res, err := attest.Verify(chain, pub, challenge, policy, s.attestStatus, s.now())
	if err != nil {
		if errors.Is(err, attest.ErrStatusUnavailable) {
			return attest.Result{}, fail(502, "attestation_status_unavailable",
				"key attestation status unavailable", err)
		}
		return attest.Result{}, fail(403, "attestation_refused", "key attestation refused", err)
	}
	return res, nil
}

func attestationLogAttrs(res attest.Result) []any {
	return []any{
		"attestation_security_level", res.SecurityLevel,
		"attestation_verified_boot_state", res.VerifiedBootState,
		"attestation_device_locked", res.DeviceLocked,
		"attestation_verified_boot_key", res.VerifiedBootKey,
		"attestation_version", res.AttestationVersion,
		"attestation_os_version", res.OSVersion,
		"attestation_os_patch_level", res.OSPatchLevel,
		"attestation_vendor_patch_level", res.VendorPatchLevel,
		"attestation_boot_patch_level", res.BootPatchLevel,
	}
}

// keyLogAttrs logs the keys a device credential got: the SHA-256 of the
// ML-DSA key's SubjectPublicKeyInfo with, given attestation, its security
// levels, and the SHA-256 of the raw SLH-DSA key.
func keyLogAttrs(k newKeys, res *attest.Result) []any {
	attrs := []any{"slh_dsa_key", false}
	if k.slhdsa != nil {
		attrs = []any{"slh_dsa_key", slhdsa.Fingerprint(k.slhdsa)}
	}
	if k.mldsa == nil {
		return append(attrs, "ml_dsa_key", false)
	}
	sum := sha256.Sum256(k.mldsa.spki)
	attrs = append(attrs, "ml_dsa_key", hex.EncodeToString(sum[:]))
	if res != nil {
		attrs = append(attrs,
			"ml_dsa_attestation_security_level", res.SecurityLevel,
			"ml_dsa_keymint_security_level", res.KeyMintSecurityLevel)
	}
	return attrs
}

func (s *Service) respond(w http.ResponseWriter, certs []*x509.Certificate) {
	body, err := encodeCerts(certs)
	if err != nil {
		// Can't happen for certificates that parsed; nothing sensible
		// to send.
		http.Error(w, "internal error", 500)
		return
	}
	w.Header().Set("Content-Type", pkcs7Type)
	w.Header().Set("Content-Transfer-Encoding", "base64")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(body)
}

func bearer(r *http.Request) (string, bool) {
	// More than one Authorization header is refused like a missing or
	// invalid bearer, so a second value can't be smuggled past the
	// first (the same strictness as the ML-DSA headers).
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	scheme, value, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	value = strings.TrimSpace(value)
	return value, value != ""
}

// checkCSRContentType requires a CSR POST to carry
// Content-Type: application/pkcs10 (parameters allowed).
func checkCSRContentType(r *http.Request) error {
	values := r.Header.Values("Content-Type")
	if len(values) != 1 {
		return fail(http.StatusUnsupportedMediaType, "unsupported_media_type", "unsupported media type", nil)
	}
	media, _, err := mime.ParseMediaType(values[0])
	if err != nil || !strings.EqualFold(media, "application/pkcs10") {
		return fail(http.StatusUnsupportedMediaType, "unsupported_media_type", "unsupported media type", nil)
	}
	return nil
}

// codeFailed records a wrong, used or expired code and logs the one
// global warning per window when the failure count gets high.
func (s *Service) codeFailed(key string, now time.Time) {
	if s.limits.codeFailed(key, now) {
		s.warnCodeFailures()
	}
}

func (s *Service) warnCodeFailures() {
	s.log.Warn("code_failures_high", "count", globalFailLimit, "window", globalFailWindow.String())
}

// refuseCode answers an unusable code after charging the per-IP limits:
// a blocked client gets 429 for the rest of its block. It reads the clock
// itself, after the database lookup that found the code unusable.
func (s *Service) refuseCode(w http.ResponseWriter, r *http.Request, event, key string, f *Failure) {
	ok, wait, warn := s.limits.codeRefused(key, s.now())
	if warn {
		s.warnCodeFailures()
	}
	if !ok {
		s.rateLimited(w, r, event, wait)
		return
	}
	s.refuse(w, r, event, f)
}

func (s *Service) handleDeviceEnroll(w http.ResponseWriter, r *http.Request) {
	const event = "enroll_device"
	key := clientKey(r.RemoteAddr)
	now := s.now()
	code, ok := bearer(r)
	if !ok {
		// No code: the per-IP bucket still applies to this unauthenticated
		// request.
		if ok, wait := s.limits.allow(key, now); !ok {
			s.rateLimited(w, r, event, wait)
			return
		}
		s.refuse(w, r, event, fail(401, "no_code", "one-time code required", nil))
		return
	}
	switch err := s.store.CheckCode(r.Context(), hashCode(code), now); {
	case err == nil:
		// A usable code is an unguessable secret, so it bypasses the
		// per-IP limits: they would only lock out the user behind a
		// shared address.
	case errors.Is(err, store.ErrCodeInvalid):
		s.refuseCode(w, r, event, key, fail(401, "bad_code", "invalid code", nil))
		return
	case errors.Is(err, store.ErrCodeUsed):
		s.refuseCode(w, r, event, key, fail(401, "code_used", "invalid code", nil))
		return
	case errors.Is(err, store.ErrCodeExpired):
		s.refuseCode(w, r, event, key, fail(401, "code_expired", "invalid code", nil))
		return
	default:
		s.refuse(w, r, event, fail(500, "store_error", "internal error", err))
		return
	}
	// The Content-Type is checked after the code (so a wrong one learns
	// nothing about it) and before the body is read; it uses up no code.
	if err := checkCSRContentType(r); err != nil {
		s.refuse(w, r, event, err)
		return
	}
	// Nothing up to EnrollDevice uses up the code: a bad CSR, ML-DSA key
	// or attestation can be fixed and sent again with it.
	body, err := readBody(w, r, maxBody)
	if err != nil {
		s.refuse(w, r, event, err)
		return
	}
	csr, err := readCSR(body, s.deviceProfile())
	if err != nil {
		s.refuse(w, r, event, err)
		return
	}
	keys, err := s.readNewKeys(r, body, store.Certificate{})
	if err != nil {
		s.refuse(w, r, event, err)
		return
	}
	attResult, keyResult, err := s.checkDeviceKeys(r, csr, keys.mldsa, hashCode(code))
	if err != nil {
		s.refuse(w, r, event, err)
		return
	}
	dev, certs, err := s.EnrollDevice(r.Context(), code, csr, keys.record())
	if err != nil {
		var f *Failure
		if errors.As(err, &f) && f.Status == 401 {
			// The code became unusable since CheckCode: lost a race.
			s.codeFailed(key, s.now())
		}
		s.refuse(w, r, event, err, "device", dev.ID, "username", dev.Username, "label", dev.Label)
		return
	}
	attrs := []any{"remote", r.RemoteAddr, "device", dev.ID, "username", dev.Username, "label", dev.Label,
		"key_exchange", keyExchange(r)}
	if s.attestation != nil {
		attrs = append(attrs, attestationLogAttrs(attResult)...)
	}
	attrs = append(attrs, keyLogAttrs(keys, keyResult)...)
	s.log.Info(event, attrs...)
	s.respond(w, certs)
}

// authRequest is a request authenticated with a device credential.
type authRequest struct {
	dev  store.Device
	cred store.Certificate // the credential presented
	body []byte
}

// authenticated wraps a handler that needs the device credential:
// authentication including the request signatures, a per-device
// rate limit, the user check, and revoking superseded device credentials
// in OpenBao. The body, at most limit bytes, is read once the client
// certificate names a known credential of an enabled device, since the
// signature covers it; a client without one never gets that far.
func (s *Service) authenticated(event string, limit int64, next func(http.ResponseWriter, *http.Request, authRequest)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var chains [][]*x509.Certificate
		if r.TLS != nil {
			chains = r.TLS.VerifiedChains
		}
		var body []byte
		dev, cred, err := s.Authenticate(r.Context(), chains, func(cred store.Certificate) error {
			var err error
			body, err = s.readSignedRequest(w, r, cred, limit)
			return err
		})
		if err != nil {
			if ok, wait := s.authFailureAllowed(r, dev, err); !ok {
				s.rateLimited(w, r, event, wait)
				return
			}
			s.refuse(w, r, event, err, "device", dev.ID, "username", dev.Username)
			return
		}
		if ok, wait := s.devices.allow(dev.ID, s.now()); !ok {
			s.rateLimited(w, r, event, wait)
			return
		}
		if !s.checkUser(w, r, event, dev) {
			return
		}
		// Authenticate superseded the older credentials in the database;
		// revoke them in OpenBao too. A failure is retried on the next
		// request.
		if err := s.retireSuperseded(r.Context(), dev); err != nil {
			s.log.Error("revoke_failed", "device", dev.ID, "kind", store.KindDevice, "error", err.Error())
		}
		next(w, r, authRequest{dev: dev, cred: cred, body: body})
	}
}

// readSignedRequest reads the body of a request made with the credential
// cred and checks its signatures, ML-DSA first: one by each key the
// credential has. A credential without a key the service requires is
// refused. A missing or malformed signature is refused before the body is
// read. It returns the body.
func (s *Service) readSignedRequest(w http.ResponseWriter, r *http.Request, cred store.Certificate, limit int64) ([]byte, error) {
	if s.cfg.RequireMLDSAKey && len(cred.MLDSAKey) == 0 {
		return nil, fail(403, "ml_dsa_key_required", "an ML-DSA key is required", nil)
	}
	if s.cfg.RequireSLHDSAKey && len(cred.SLHDSAKey) == 0 {
		return nil, fail(403, "slh_dsa_key_required", "an SLH-DSA key is required", nil)
	}
	bad := func(err error) ([]byte, error) {
		return nil, fail(401, "bad_signature", "invalid request signature", err)
	}
	var (
		pub                 *mldsa.PublicKey
		mldsaSig, slhdsaSig []byte
		keys                keyHeaders
		err                 error
	)
	if len(cred.MLDSAKey) > 0 {
		if pub, err = parseMLDSAKey(cred.MLDSAKey); err != nil {
			return nil, fail(500, "store_error", "internal error", fmt.Errorf("stored ML-DSA key: %w", err))
		}
		if mldsaSig, err = fixedHeader(r, headerMLDSASignature, mldsaParams.SignatureSize()); err != nil {
			return bad(err)
		}
	}
	v2 := len(cred.SLHDSAKey) > 0
	if v2 {
		if slhdsaSig, err = fixedHeader(r, headerSLHDSASignature, slhdsa.SignatureSize); err != nil {
			return bad(err)
		}
		// On other endpoints these headers mean nothing, and the message
		// has none.
		if r.URL.Path == estPrefix+"device/simplereenroll" {
			if keys, err = readKeyHeaders(r); err != nil {
				return nil, err
			}
		}
	}
	body, err := readBody(w, r, limit)
	if err != nil {
		return nil, err
	}
	if pub == nil && !v2 {
		return body, nil
	}
	var message []byte
	if v2 {
		message, err = requestMessageV2(r, purposeRequest, keys, body)
	} else {
		message, err = signedRequest(r, body)
	}
	if err != nil {
		return nil, err
	}
	if message == nil {
		return bad(errors.New("not a TLS connection"))
	}
	if pub != nil {
		if err := mldsa.Verify(pub, message, mldsaSig, nil); err != nil {
			return bad(fmt.Errorf("%s does not verify: %w", headerMLDSASignature, err))
		}
	}
	if v2 {
		if err := slhdsa.Verify(cred.SLHDSAKey, message, slhdsaSig); err != nil {
			return bad(fmt.Errorf("%s does not verify: %w", headerSLHDSASignature, err))
		}
	}
	return body, nil
}

// authFailureAllowed charges a failed authentication to a rate limit and
// reports whether it may be answered as it is, or else how long to wait.
// Only work without a valid device credential is limited per client
// address, so a shared address can't lock out a phone that has one or
// hide what happened to it:
//   - credential_superseded is the device's credential, replaced while
//     the connection was open; it is charged to the device, and so is
//     ml_dsa_key_required and slh_dsa_key_required, the state of the
//     device's own credential.
//   - bad_signature is charged to the client address: whoever sends it
//     may hold the EC key without the others, and mustn't use up the
//     device's own requests. Valid requests never take from the
//     address's bucket, so this doesn't limit a phone behind a shared
//     address.
//   - credential_reuse has already disabled the device, and a server
//     error isn't the client's doing; both are answered as they are.
func (s *Service) authFailureAllowed(r *http.Request, dev store.Device, err error) (bool, time.Duration) {
	var f *Failure
	errors.As(err, &f)
	switch {
	case f != nil && (f.Reason == "credential_superseded" || f.Reason == "ml_dsa_key_required" ||
		f.Reason == "slh_dsa_key_required"):
		return s.devices.allow(dev.ID, s.now())
	case f == nil || f.Reason == "credential_reuse" || f.Status >= 500:
		return true, 0
	}
	return s.limits.allow(clientKey(r.RemoteAddr), s.now())
}

// checkUser makes sure the device's user is still enabled; a disabled
// user's phone must not get Wi-Fi settings or confirm certificates. It
// answers the request itself and returns false on failure.
func (s *Service) checkUser(w http.ResponseWriter, r *http.Request, event string, dev store.Device) bool {
	_, err := s.bao.EnabledUser(r.Context(), dev.Username)
	switch {
	case errors.Is(err, openbao.ErrUserNotEnabled):
		s.refuse(w, r, event, fail(403, "user_disabled", "user is not enabled", nil),
			"device", dev.ID, "username", dev.Username)
		return false
	case err != nil:
		s.refuse(w, r, event, fail(502, "openbao_error", "certificate authority unavailable", err),
			"device", dev.ID, "username", dev.Username)
		return false
	}
	return true
}

func (s *Service) handleEnroll(event string, p profile) http.HandlerFunc {
	return s.authenticated(event, maxBody, func(w http.ResponseWriter, r *http.Request, a authRequest) {
		dev := a.dev
		// Checked only once the request is fully authenticated (the signatures
		// verified, the device's own rate limit charged), so a wrong type
		// can't stand in for bad_signature.
		if err := checkCSRContentType(r); err != nil {
			s.refuse(w, r, event, err, "device", dev.ID, "username", dev.Username)
			return
		}
		csr, err := readCSR(a.body, p)
		if err != nil {
			s.refuse(w, r, event, err, "device", dev.ID, "username", dev.Username)
			return
		}
		if p.kind == store.KindWifi {
			certs, err := s.EnrollWifi(r.Context(), dev, a.cred.Serial, csr)
			if err != nil {
				s.refuse(w, r, event, err, "device", dev.ID, "username", dev.Username)
				return
			}
			s.log.Info(event, "remote", r.RemoteAddr, "device", dev.ID, "username", dev.Username, "label", dev.Label,
				"key_exchange", keyExchange(r))
			s.respond(w, certs)
			return
		}
		keys, err := s.readNewKeys(r, a.body, a.cred)
		if err != nil {
			s.refuse(w, r, event, err, "device", dev.ID, "username", dev.Username)
			return
		}
		// The challenge is fixed when the new keys are generated, so it
		// can only name the credential presented now.
		leaf := r.TLS.VerifiedChains[0][0]
		challenge := sha256.Sum256(leaf.Raw)
		attResult, keyResult, err := s.checkDeviceKeys(r, csr, keys.mldsa, challenge[:])
		if err != nil {
			s.refuse(w, r, event, err, "device", dev.ID, "username", dev.Username)
			return
		}
		certs, err := s.ReenrollDevice(r.Context(), dev, a.cred.Serial, csr, keys.record())
		if err != nil {
			s.refuse(w, r, event, err, "device", dev.ID, "username", dev.Username)
			return
		}
		attrs := []any{"remote", r.RemoteAddr, "device", dev.ID, "username", dev.Username, "label", dev.Label,
			"key_exchange", keyExchange(r)}
		if s.attestation != nil {
			attrs = append(attrs, attestationLogAttrs(attResult)...)
		}
		attrs = append(attrs, keyLogAttrs(keys, keyResult)...)
		s.log.Info(event, attrs...)
		s.respond(w, certs)
	})
}

// handleConfirm takes the serial (hex, colons allowed) of a Wi-Fi
// certificate the phone has connected with and revokes the older ones.
func (s *Service) handleConfirm(w http.ResponseWriter, r *http.Request, a authRequest) {
	const event = "confirm_wifi"
	dev := a.dev
	serial := strings.TrimSpace(string(a.body))
	if err := s.ConfirmWifi(r.Context(), dev, serial); err != nil {
		s.refuse(w, r, event, err, "device", dev.ID, "username", dev.Username)
		return
	}
	s.log.Info(event, "remote", r.RemoteAddr, "device", dev.ID, "username", dev.Username, "serial", normalizeSerial(serial),
		"key_exchange", keyExchange(r))
	w.WriteHeader(http.StatusNoContent)
}

// wifiProfile is the body of wifi/profile.
type wifiProfile struct {
	SSID                 string   `json:"ssid"`
	ServerDomain         string   `json:"server_domain"`
	ServerCACertificates [][]byte `json:"server_ca_certificates"`
	// WifiKeyCurves are the curves accepted for Wi-Fi keys, strongest first.
	WifiKeyCurves []string `json:"wifi_key_curves"`
	// ServerSLHDSAKeys are the fingerprints phones pin for server/proof.
	ServerSLHDSAKeys []string `json:"server_slh_dsa_keys,omitempty"`
}

func profileBody(p *config.WifiProfile, curves, serverKeys []string) ([]byte, error) {
	certs, err := config.ReadCertificates(p.ServerCAFile)
	if err != nil {
		return nil, err
	}
	body := wifiProfile{SSID: p.SSID, ServerDomain: p.ServerDomain, ServerSLHDSAKeys: serverKeys}
	for _, name := range config.WifiKeyCurveNames {
		if slices.Contains(curves, name) {
			body.WifiKeyCurves = append(body.WifiKeyCurves, name)
		}
	}
	for _, c := range certs {
		body.ServerCACertificates = append(body.ServerCACertificates, c.Raw)
	}
	return json.Marshal(body)
}

// keyReloader serves the server certificate and reloads it when the
// files' modification times change, checked at most once a minute.
type keyReloader struct {
	certFile, keyFile string
	anchor            []byte // DER of the setup CA, which the chain must contain
	log               *slog.Logger

	mu        sync.Mutex
	cert      *tls.Certificate
	stamp     string
	lastCheck time.Time
}

func fileStamp(paths ...string) (string, error) {
	var parts []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return "", err
		}
		parts = append(parts, fmt.Sprintf("%d:%d", st.ModTime().UnixNano(), st.Size()))
	}
	return strings.Join(parts, "/"), nil
}

func (k *keyReloader) load() error {
	stamp, err := fileStamp(k.certFile, k.keyFile)
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(k.certFile, k.keyFile)
	if err != nil {
		return err
	}
	// The client knows only the setup CA's fingerprint, so the served
	// chain has to include that certificate.
	if !slices.ContainsFunc(cert.Certificate, func(c []byte) bool { return bytes.Equal(c, k.anchor) }) {
		return fmt.Errorf("%s doesn't contain the setup CA certificate (setup_ca_file)", k.certFile)
	}
	k.cert, k.stamp = &cert, stamp
	return nil
}

func (k *keyReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if now := time.Now(); now.Sub(k.lastCheck) >= time.Minute {
		k.lastCheck = now
		if stamp, err := fileStamp(k.certFile, k.keyFile); err == nil && stamp != k.stamp {
			if err := k.load(); err != nil {
				k.log.Error("tls_reload_failed", "error", err.Error())
			} else {
				k.log.Info("tls_reloaded")
			}
		}
	}
	return k.cert, nil
}

// TLSConfig is the server's TLS configuration: client certificates are
// optional at the TLS level (the bearer-code and cacerts endpoints don't
// use them) and, when sent, must chain to device_ca_file.
func (s *Service) TLSConfig() (*tls.Config, error) {
	anchor, err := config.ReadCertificates(s.cfg.SetupCAFile)
	if err != nil {
		return nil, err
	}
	k := &keyReloader{certFile: s.cfg.TLSCertFile, keyFile: s.cfg.TLSKeyFile, anchor: anchor[0].Raw, log: s.log}
	if err := k.load(); err != nil {
		return nil, err
	}
	pool, err := clientCAPool(s.cfg.DeviceCAFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: k.get,
		ClientAuth:     tls.VerifyClientCertIfGiven,
		ClientCAs:      pool,
		NextProtos:     []string{"http/1.1"},
		// Hybrid post-quantum key exchange first; the classical floor
		// is P-384. No P-256 and no plain X25519 are offered, so a
		// phone without hybrid PQ falls back to P-384.
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.CurveP384, tls.CurveP521,
		},
		// A resumed session carries the client certificate of its first
		// handshake, which may be a device credential the phone has
		// since replaced; presenting that is reuse.
		SessionTicketsDisabled: true,
	}, nil
}

// connOpenedKey is the context key for when a connection was accepted.
type connOpenedKey struct{}

// ConnContext records when a connection was accepted, so a device
// credential that was superseded after that can be told from one that
// was presented again later; http.Server.ConnContext.
func (s *Service) ConnContext(ctx context.Context, _ net.Conn) context.Context {
	return context.WithValue(ctx, connOpenedKey{}, s.now())
}

// connOpened returns when the request's connection was accepted, if known.
func connOpened(ctx context.Context) (time.Time, bool) {
	t, ok := ctx.Value(connOpenedKey{}).(time.Time)
	return t, ok
}

// clientCAPool loads the device CA. It refuses self-signed certificates:
// the device CA shares a root with the Wi-Fi CA, and trusting the root
// would let certificates from other intermediates through.
func clientCAPool(path string) (*x509.CertPool, error) {
	certs, err := config.ReadCertificates(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	for _, c := range certs {
		if !c.IsCA {
			return nil, fmt.Errorf("%s: %q is not a CA certificate", path, c.Subject)
		}
		if bytes.Equal(c.RawIssuer, c.RawSubject) {
			return nil, fmt.Errorf("%s: %q is self-signed; list only the device intermediate", path, c.Subject)
		}
		pool.AddCert(c)
	}
	return pool, nil
}

// Server is the HTTP server with its timeouts.
func (s *Service) Server() (*http.Server, error) {
	handler, err := s.Handler()
	if err != nil {
		return nil, err
	}
	tlsConfig, err := s.TLSConfig()
	if err != nil {
		return nil, err
	}
	if s.handshakeLog == nil {
		s.handshakeLog = newLogSampler(sampleLimit, sampleWindow)
	}
	errorLog := log.New(&sampledErrorWriter{
		log:     s.log,
		sampler: s.handshakeLog,
		now:     func() time.Time { return s.clockNow() },
	}, "", 0)
	// No HTTP/2: the app doesn't speak it, and its streams would multiply
	// the memory a connection's headers can take.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Server{
		Addr:        s.cfg.Listen,
		Handler:     handler,
		TLSConfig:   tlsConfig,
		ConnContext: s.ConnContext,
		// The headers may take 180 KB, from a phone with bad reception.
		ReadHeaderTimeout: 30 * time.Second,
		ReadTimeout:       60 * time.Second,
		// Counts from the end of the headers, so it includes reading the
		// body.
		WriteTimeout: 90 * time.Second,
		// Between server/proof and the request it is for, the phone only
		// signs. Anyone can hold a connection this long.
		IdleTimeout:    30 * time.Second,
		MaxHeaderBytes: maxHeaderBytes,
		ErrorLog:       errorLog,
		Protocols:      protocols,
	}, nil
}
