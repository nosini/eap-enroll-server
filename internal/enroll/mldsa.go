// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package enroll

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Request signatures with a device credential's ML-DSA key
// (docs/protocol.md, "ML-DSA keys and request signatures").
const (
	// signatureLabel starts every signed message, followed by a zero byte.
	signatureLabel = "eap-enroll request signature v1"
	// exporterLabel and exporterLength give the TLS exporter value that
	// binds a signature to its connection (RFC 8446, section 7.5).
	exporterLabel  = "EXPORTER-eap-enroll-request-signature"
	exporterLength = 32

	headerMLDSAKey       = "ML-DSA-Key"
	headerMLDSAKeyProof  = "ML-DSA-Key-Proof"
	headerMLDSASignature = "ML-DSA-Signature"
)

// maxSignatureHeader bounds a signature header: base64 of an ML-DSA-87
// signature is 6172 bytes.
const maxSignatureHeader = 8 << 10

// mldsaParams is the only parameter set accepted.
var mldsaParams = mldsa.MLDSA87()

// signedMessage builds the message a request signature covers. clientCert
// is the DER of the client certificate presented in the handshake, or
// nil.
func signedMessage(exporter, clientCert, body []byte, method, path string) []byte {
	certHash := make([]byte, sha256.Size)
	if clientCert != nil {
		h := sha256.Sum256(clientCert)
		certHash = h[:]
	}
	bodyHash := sha256.Sum256(body)
	var m bytes.Buffer
	m.WriteString(signatureLabel)
	m.WriteByte(0)
	m.Write(exporter)
	m.Write(certHash)
	m.Write(bodyHash[:])
	m.WriteString(method)
	m.WriteByte(' ')
	m.WriteString(path)
	return m.Bytes()
}

// requestMessage is signedMessage for a request over TLS with the body
// already read. The path is the one the handler was routed by, which the
// mux only matches in its clean form.
func requestMessage(r *http.Request, body []byte) ([]byte, error) {
	if r.TLS == nil {
		return nil, errors.New("not a TLS connection")
	}
	exporter, err := r.TLS.ExportKeyingMaterial(exporterLabel, []byte{}, exporterLength)
	if err != nil {
		return nil, fmt.Errorf("TLS exporter: %w", err)
	}
	var clientCert []byte
	if len(r.TLS.PeerCertificates) > 0 {
		clientCert = r.TLS.PeerCertificates[0].Raw
	}
	return signedMessage(exporter, clientCert, body, r.Method, r.URL.Path), nil
}

// headerSignature decodes a signature header: standard base64 of an
// ML-DSA-87 signature.
func headerSignature(r *http.Request, name string) ([]byte, error) {
	values := r.Header.Values(name)
	switch {
	case len(values) > 1:
		return nil, fmt.Errorf("more than one %s header", name)
	case len(values) == 0 || values[0] == "":
		return nil, fmt.Errorf("missing %s header", name)
	case len(values[0]) > maxSignatureHeader:
		return nil, fmt.Errorf("%s header is too long", name)
	case strings.ContainsAny(values[0], "\r\n"):
		return nil, fmt.Errorf("%s header contains a line break", name)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(values[0])
	if err != nil {
		return nil, fmt.Errorf("%s header is not standard base64: %w", name, err)
	}
	if len(sig) != mldsaParams.SignatureSize() {
		return nil, fmt.Errorf("%s header is not an %v signature", name, mldsaParams)
	}
	return sig, nil
}

// verifySignature checks the signature in header name over message.
func verifySignature(r *http.Request, name string, pub *mldsa.PublicKey, message []byte) error {
	sig, err := headerSignature(r, name)
	if err != nil {
		return err
	}
	if err := mldsa.Verify(pub, message, sig, nil); err != nil {
		return fmt.Errorf("%s does not verify: %w", name, err)
	}
	return nil
}

// parseMLDSAKey parses a stored or presented ML-DSA public key (DER
// SubjectPublicKeyInfo) and checks its parameter set.
func parseMLDSAKey(spki []byte) (*mldsa.PublicKey, error) {
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, err
	}
	return checkMLDSAKey(pub)
}

func checkMLDSAKey(pub any) (*mldsa.PublicKey, error) {
	k, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key is %T, not ML-DSA", pub)
	}
	if k.Parameters() != mldsaParams {
		return nil, fmt.Errorf("key is %v, not %v", k.Parameters(), mldsaParams)
	}
	return k, nil
}

// newMLDSAKey is the ML-DSA key a device/simpleenroll or
// device/simplereenroll registers for the new credential.
type newMLDSAKey struct {
	pub   *mldsa.PublicKey
	spki  []byte              // canonical DER SubjectPublicKeyInfo
	chain []*x509.Certificate // the Keystore chain, leaf first
}

// readNewMLDSAKey parses the ML-DSA-Key header and checks the
// ML-DSA-Key-Proof signature over message. It returns nil, nil if the
// request has no ML-DSA-Key header; the caller decides whether that is
// allowed.
func readNewMLDSAKey(r *http.Request, message []byte) (*newMLDSAKey, error) {
	if len(r.Header.Values(headerMLDSAKey)) == 0 {
		if len(r.Header.Values(headerMLDSAKeyProof)) > 0 {
			return nil, fmt.Errorf("%s without %s", headerMLDSAKeyProof, headerMLDSAKey)
		}
		return nil, nil
	}
	chain, err := certificateChain(r, headerMLDSAKey)
	if err != nil {
		return nil, err
	}
	pub, err := checkMLDSAKey(chain[0].PublicKey)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", headerMLDSAKey, err)
	}
	if message == nil {
		return nil, errors.New("no TLS connection to bind the proof to")
	}
	if err := verifySignature(r, headerMLDSAKeyProof, pub, message); err != nil {
		return nil, err
	}
	// Re-encoded rather than copied from the certificate: crypto/x509
	// accepts a SubjectPublicKeyInfo with trailing data, so the same key
	// could come in different encodings.
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return &newMLDSAKey{pub: pub, spki: spki, chain: chain}, nil
}

// certificateChain parses a header of standard base64 of concatenated DER
// certificates, leaf first (Key-Attestation, ML-DSA-Key).
func certificateChain(r *http.Request, name string) ([]*x509.Certificate, error) {
	values := r.Header.Values(name)
	if len(values) > 1 {
		return nil, fmt.Errorf("more than one %s header", name)
	}
	if len(values) == 0 || values[0] == "" {
		return nil, fmt.Errorf("missing %s header", name)
	}
	h := values[0]
	if len(h) > maxAttestationHeader {
		return nil, fmt.Errorf("%s header is longer than %d bytes", name, maxAttestationHeader)
	}
	if strings.ContainsAny(h, "\r\n") {
		return nil, fmt.Errorf("%s header contains a line break", name)
	}
	der, err := base64.StdEncoding.Strict().DecodeString(h)
	if err != nil {
		return nil, fmt.Errorf("%s header is not standard base64: %w", name, err)
	}
	certs, err := x509.ParseCertificates(der)
	if err != nil {
		return nil, fmt.Errorf("%s header is not a certificate chain: %w", name, err)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%s header has no certificates", name)
	}
	return certs, nil
}
