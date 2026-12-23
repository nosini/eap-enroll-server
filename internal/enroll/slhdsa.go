// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package enroll

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"

	"github.com/nosini/eap-enroll-server/internal/slhdsa"
	"github.com/nosini/eap-enroll-server/internal/store"
)

// SLH-DSA keys and the version 2 signed message (docs/protocol.md,
// "SLH-DSA keys").
const (
	// signatureLabelV2 starts every version 2 message, followed by a zero
	// byte and the purpose, padded with zero bytes to purposeLength.
	signatureLabelV2 = "eap-enroll signature v2"
	purposeLength    = 16

	purposeRequest = "request" // by the current credential's keys
	purposeNewKey  = "new-key" // by the keys being registered
	purposeServer  = "server"  // by the service (server/proof)

	exporterLabelV2     = "EXPORTER-eap-enroll-signature-v2"
	exporterLabelServer = "EXPORTER-eap-enroll-server-proof"
	exporterLengthV2    = 64

	headerKeyAttestation  = "Key-Attestation"
	headerSLHDSAKey       = "SLH-DSA-Key"
	headerSLHDSAKeyProof  = "SLH-DSA-Key-Proof"
	headerSLHDSASignature = "SLH-DSA-Signature"
)

// keyHeaders are the decoded values of the headers that register a new
// credential's keys, nil for an absent one.
type keyHeaders struct {
	attestation, mldsaKey, slhdsaKey []byte
}

// hash is what a version 2 message covers of the new keys.
func (k keyHeaders) hash() (sum [sha512.Size]byte) {
	if k.attestation == nil && k.mldsaKey == nil && k.slhdsaKey == nil {
		return sum
	}
	h := sha512.New()
	for _, v := range [][]byte{k.attestation, k.mldsaKey, k.slhdsaKey} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(v)))
		h.Write(length[:])
		h.Write(v)
	}
	h.Sum(sum[:0])
	return sum
}

// readKeyHeaders decodes the new keys' headers without looking into their
// values. A header that is present must be well-formed, also a
// Key-Attestation the service doesn't need.
func readKeyHeaders(r *http.Request) (k keyHeaders, err error) {
	for _, h := range []struct {
		name, reason, message string
		value                 *[]byte
		decode                func(*http.Request, string) ([]byte, error)
	}{
		{headerKeyAttestation, "bad_attestation", "invalid key attestation", &k.attestation, chainHeader},
		{headerMLDSAKey, "bad_ml_dsa_key", "invalid ML-DSA key", &k.mldsaKey, chainHeader},
		{headerSLHDSAKey, "bad_slh_dsa_key", "invalid SLH-DSA key", &k.slhdsaKey,
			func(r *http.Request, name string) ([]byte, error) {
				return fixedHeader(r, name, slhdsa.PublicKeySize)
			}},
	} {
		if !hasHeader(r, h.name) {
			continue
		}
		if *h.value, err = h.decode(r, h.name); err != nil {
			return keyHeaders{}, fail(400, h.reason, h.message, err)
		}
	}
	return k, nil
}

// signedMessageV2 builds a version 2 message. cert is the DER of the leaf
// certificate the signer presented in the handshake, or nil.
func signedMessageV2(purpose string, exporter, cert []byte, keys keyHeaders, body []byte, method, path string) []byte {
	var padded [purposeLength]byte
	copy(padded[:], purpose)
	var certHash [sha512.Size]byte
	if cert != nil {
		certHash = sha512.Sum512(cert)
	}
	keyHash := keys.hash()
	bodyHash := sha512.Sum512(body)
	var m bytes.Buffer
	m.WriteString(signatureLabelV2)
	m.WriteByte(0)
	m.Write(padded[:])
	m.Write(exporter)
	m.Write(certHash[:])
	m.Write(keyHash[:])
	m.Write(bodyHash[:])
	m.WriteString(method)
	m.WriteByte(' ')
	m.WriteString(path)
	return m.Bytes()
}

// requestMessageV2 is signedMessageV2 for a request with the body already
// read. Like signedRequest, it returns nil for a request that didn't come
// over TLS.
func requestMessageV2(r *http.Request, purpose string, keys keyHeaders, body []byte) ([]byte, error) {
	if r.TLS == nil {
		return nil, nil
	}
	label := exporterLabelV2
	var cert []byte
	if purpose == purposeServer {
		label = exporterLabelServer
		// The certificate of this handshake: the configured one may have
		// been reloaded since.
		if len(r.TLS.LocalCertificate) == 0 {
			return nil, fail(500, "internal_error", "internal error", errors.New("no server certificate in the TLS state"))
		}
		cert = r.TLS.LocalCertificate[0]
	} else if len(r.TLS.PeerCertificates) > 0 {
		cert = r.TLS.PeerCertificates[0].Raw
	}
	exporter, err := r.TLS.ExportKeyingMaterial(label, []byte{}, exporterLengthV2)
	if err != nil {
		return nil, fail(500, "internal_error", "internal error", fmt.Errorf("TLS exporter: %w", err))
	}
	return signedMessageV2(purpose, exporter, cert, keys, body, r.Method, r.URL.Path), nil
}

// newKeys are the keys a device/simpleenroll or device/simplereenroll
// registers for the new credential besides the CSR's: nil for none.
type newKeys struct {
	mldsa  *newMLDSAKey
	slhdsa []byte
}

// credentialKeys are the keys recorded with a new device credential, nil
// for none: the ML-DSA key as DER SubjectPublicKeyInfo, the SLH-DSA key
// raw.
type credentialKeys struct {
	mldsa, slhdsa []byte
}

func (k newKeys) record() credentialKeys {
	out := credentialKeys{slhdsa: k.slhdsa}
	if k.mldsa != nil {
		out.mldsa = k.mldsa.spki
	}
	return out
}

// readNewKeys reads the keys a request registers and checks their proofs.
// cred is the presented credential, zero for an enrollment: a key it has
// must be replaced by a new one.
func (s *Service) readNewKeys(r *http.Request, body []byte, cred store.Certificate) (k newKeys, err error) {
	// With an SLH-DSA key, both proofs cover the version 2 message and so
	// vouch for all the new keys; without one, they cover version 1.
	var message []byte
	registersSLHDSA := hasHeader(r, headerSLHDSAKey)
	if registersSLHDSA {
		keys, err := readKeyHeaders(r)
		if err != nil {
			return newKeys{}, err
		}
		if message, err = requestMessageV2(r, purposeNewKey, keys, body); err != nil {
			return newKeys{}, err
		}
		k.slhdsa = keys.slhdsaKey
	} else if message, err = signedRequest(r, body); err != nil {
		return newKeys{}, err
	}
	if k.mldsa, err = s.readNewKey(r, message, cred.MLDSAKey); err != nil {
		return newKeys{}, err
	}
	bad := func(err error) (newKeys, error) {
		return newKeys{}, fail(400, "bad_slh_dsa_key", "invalid SLH-DSA key", err)
	}
	if !registersSLHDSA {
		if hasHeader(r, headerSLHDSAKeyProof) {
			return bad(fmt.Errorf("%s without %s", headerSLHDSAKeyProof, headerSLHDSAKey))
		}
		if s.cfg.RequireSLHDSAKey || len(cred.SLHDSAKey) > 0 {
			return newKeys{}, fail(403, "slh_dsa_key_required", "an SLH-DSA key is required", nil)
		}
		return k, nil
	}
	if bytes.Equal(k.slhdsa, cred.SLHDSAKey) {
		return bad(errors.New("the new SLH-DSA key is the current credential's"))
	}
	proof, err := fixedHeader(r, headerSLHDSAKeyProof, slhdsa.SignatureSize)
	if err != nil {
		return bad(err)
	}
	if message == nil {
		return bad(errors.New("no TLS connection to bind the proof to"))
	}
	if err := slhdsa.Verify(k.slhdsa, message, proof); err != nil {
		return bad(fmt.Errorf("%s does not verify: %w", headerSLHDSAKeyProof, err))
	}
	return k, nil
}
