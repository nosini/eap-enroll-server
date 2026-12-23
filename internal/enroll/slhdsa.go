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
)

// The version 2 signed message (docs/protocol.md, "Signed message, version
// 2").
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
