// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package enroll

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/nosini/eap-enroll-server/internal/config"
	"github.com/nosini/eap-enroll-server/internal/slhdsa"
)

// The server proof (docs/protocol.md, "Server proof"): anyone may ask for
// a signature, each of which costs some 50 ms of CPU time.
const (
	// maxProofs is how many proofs are signed at the same time.
	maxProofs = 2
	// proofWait is how long a request waits for its turn before it gets
	// 503 busy.
	proofWait = 5 * time.Second
	// proofBusyRetry is the Retry-After of that answer, in seconds.
	proofBusyRetry = 10
)

// serverProver signs connections with the service's SLH-DSA key.
type serverProver struct {
	key   *slhdsa.PrivateKey
	slots chan struct{} // one element per signature in progress
	wait  time.Duration
	// pins are the fingerprints phones may pin: the active key's and, if
	// configured, the standby key's.
	pins []string
}

func newServerProver(c *config.ServerSLHDSA) (*serverProver, error) {
	key, err := slhdsa.ReadFile(c.KeyFile)
	if err != nil {
		return nil, err
	}
	p := &serverProver{key: key, slots: make(chan struct{}, maxProofs), wait: proofWait,
		pins: []string{slhdsa.Fingerprint(key.Public())}}
	if c.StandbyKey != "" {
		if c.StandbyKey == p.pins[0] {
			return nil, errors.New("server_slh_dsa.standby_key is the active key's fingerprint")
		}
		p.pins = append(p.pins, c.StandbyKey)
	}
	return p, nil
}

// sign makes one proof: the public key and the signature over message. It
// waits for a free slot, but not longer than p.wait.
func (p *serverProver) sign(ctx context.Context, message []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wait, cancel := context.WithTimeout(ctx, p.wait)
	defer cancel()
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	case <-wait.Done():
	}
	// A slot and cancellation can become ready together.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if wait.Err() != nil {
		return nil, fail(503, "busy", "too many server proofs in progress", nil)
	}
	sig, err := p.key.Sign(message)
	if err != nil {
		return nil, fail(500, "internal_error", "internal error", err)
	}
	return append(p.key.Public(), sig...), nil
}

// handleServerProof answers server/proof. It must not look at the client
// certificate: the app acts on nothing it hears before the proof, so a
// disabled device or a superseded credential is refused by the next
// request, and asking for a proof isn't using the credential.
func (s *Service) handleServerProof(w http.ResponseWriter, r *http.Request) {
	const event = "server_proof"
	if ok, wait := s.proofs.allow(clientKey(r.RemoteAddr), s.now()); !ok {
		s.rateLimited(w, r, event, wait)
		return
	}
	if _, err := readBody(w, r, 0); err != nil {
		s.refuse(w, r, event, err)
		return
	}
	message, err := requestMessageV2(r, purposeServer, keyHeaders{}, nil)
	if err == nil && message == nil {
		err = errors.New("not a TLS connection")
	}
	if err != nil {
		s.refuse(w, r, event, err)
		return
	}
	proof, err := s.prover.sign(r.Context(), message)
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		var f *Failure
		if errors.As(err, &f) && f.Reason == "busy" {
			w.Header().Set("Retry-After", strconv.Itoa(proofBusyRetry))
		}
		s.refuse(w, r, event, err)
		return
	}
	s.metrics.request(event, "success")
	s.logSampled(event, func(log *slog.Logger) {
		log.Info(event, "remote", r.RemoteAddr, "key_exchange", keyExchange(r))
	})
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(proof)))
	w.Header().Set("Cache-Control", "no-store")
	w.Write(proof)
}

// keyExchange names the key exchange group of the request's connection,
// for the log.
func keyExchange(r *http.Request) string {
	if r.TLS == nil {
		return "none"
	}
	return r.TLS.CurveID.String()
}

// pqKeyExchange reports whether the connection's key exchange has ML-KEM.
func pqKeyExchange(r *http.Request) bool {
	return r.TLS != nil && (r.TLS.CurveID == tls.X25519MLKEM768 || r.TLS.CurveID == tls.SecP384r1MLKEM1024)
}
