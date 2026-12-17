package client

import (
	"bytes"
	"errors"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/shared/peerauth"
)

// proofRefreshInterval keeps one proof per window, so Signal can cache its verification. It
// stays well below peerauth.DefaultSkew.
const proofRefreshInterval = 5 * time.Minute

// authCredentials holds the auth token and the proof presented with it on every Signal call.
type authCredentials struct {
	mu       sync.Mutex
	key      *peerauth.PrivateKey
	hostname string
	token    []byte
	proof    peerauth.Proof
	digest   peerauth.Digest
	// accepted is set once Signal accepted the token and the proof.
	accepted bool
}

// callCredentials are what one Signal call presents: the token and the proof, or their digest.
type callCredentials struct {
	pairs  []string
	digest peerauth.Digest
	full   bool
}

// update replaces the auth token; an empty one means none, so Signal is called as by a legacy peer.
// It reports whether a token appeared or was withdrawn, which changes how the stream must register.
func (a *authCredentials) update(token []byte) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	// Management re-sends the same token on every config update; a new proof would miss Signal's cache.
	if bytes.Equal(a.token, token) {
		return false
	}
	had := a.token != nil
	a.token = nil
	if len(token) > 0 {
		a.token = append([]byte(nil), token...)
	}
	a.proof = peerauth.Proof{}
	a.digest = peerauth.Digest{}
	a.accepted = false
	return had != (a.token != nil)
}

// credentials returns the gRPC metadata of one call: the token and a proof, or only their digest
// when digestOK is set and Signal accepted them. Without an auth token it holds nothing.
func (a *authCredentials) credentials(now time.Time, digestOK bool) (callCredentials, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token == nil {
		return callCredentials{}, nil
	}
	if a.key == nil {
		return callCredentials{}, errors.New("auth token without auth key")
	}
	// A negative age means the clock stepped back: the cached proof would look stale to Signal.
	if age := now.Sub(a.proof.Timestamp); a.proof.Signature == nil || age < 0 || age >= proofRefreshInterval {
		proof, err := peerauth.SignProof(a.key, peerauth.ServiceSignal, a.token, a.hostname, now)
		if err != nil {
			return callCredentials{}, err
		}
		a.proof = proof
		a.digest = peerauth.CredentialsDigest(a.token, proof)
		a.accepted = false
	}
	if digestOK && a.accepted {
		return callCredentials{pairs: peerauth.DigestMetadataPairs(a.digest), digest: a.digest}, nil
	}
	return callCredentials{pairs: peerauth.MetadataPairs(a.token, a.proof), digest: a.digest, full: true}, nil
}

// answered records Signal's answer to a call made with c: accepted credentials let later calls
// present their digest, and a refused digest makes the next call present them again.
func (a *authCredentials) answered(c callCredentials, err error) {
	if c.pairs == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token == nil || a.digest != c.digest {
		return
	}
	switch {
	case c.full && err == nil:
		a.accepted = true
	case !c.full && status.Code(err) == codes.Unauthenticated:
		a.accepted = false
	}
}

// signalHostname returns the host part of the Signal address, which may carry a scheme and a port.
func signalHostname(addr string) string {
	if strings.Contains(addr, "://") {
		if u, err := url.Parse(addr); err == nil {
			return u.Hostname()
		}
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}
