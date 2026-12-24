package client

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/netbirdio/netbird/shared/peerauth"
)

// proofRefreshInterval keeps one proof per window, so Signal can cache its verification. It
// stays well below peerauth.DefaultSkew.
const proofRefreshInterval = 5 * time.Minute

// authCredentials holds the auth token and the proof presented with it on every Signal call.
type authCredentials struct {
	mu       sync.Mutex
	key      ed25519.PrivateKey
	hostname string
	token    []byte
	proof    peerauth.Proof
}

// tokenChange is how an auth token update changed the token.
type tokenChange int

const (
	tokenUnchanged tokenChange = iota
	// tokenRotated replaced a token with another one.
	tokenRotated
	// tokenAppearedOrWithdrawn changes how the stream must register.
	tokenAppearedOrWithdrawn
)

// update replaces the auth token; an empty one means none, so Signal is called as by a legacy peer.
func (a *authCredentials) update(token []byte) tokenChange {
	a.mu.Lock()
	defer a.mu.Unlock()
	// Management re-sends the same token on every config update; a new proof would miss Signal's cache.
	if bytes.Equal(a.token, token) {
		return tokenUnchanged
	}
	had := a.token != nil
	a.token = nil
	if len(token) > 0 {
		a.token = append([]byte(nil), token...)
	}
	a.proof = peerauth.Proof{}
	if had != (a.token != nil) {
		return tokenAppearedOrWithdrawn
	}
	return tokenRotated
}

// metadataPairs returns the token and a proof as gRPC metadata, or nil without an auth token.
func (a *authCredentials) metadataPairs(now time.Time) ([]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token == nil {
		return nil, nil
	}
	if a.key == nil {
		return nil, errors.New("auth token without auth key")
	}
	// A negative age means the clock stepped back: the cached proof would look stale to Signal.
	if age := now.Sub(a.proof.Timestamp); a.proof.Signature == nil || age < 0 || age >= proofRefreshInterval {
		proof, err := peerauth.SignProof(a.key, peerauth.ServiceSignal, a.token, a.hostname, now)
		if err != nil {
			return nil, err
		}
		a.proof = proof
	}
	return peerauth.MetadataPairs(a.token, a.proof), nil
}

// probeCredentials returns the token and a proof keyed as the metadata, for a stream
// probe to carry, or nil without an auth token.
func (a *authCredentials) probeCredentials(now time.Time) (map[string][]byte, error) {
	pairs, err := a.metadataPairs(now)
	if err != nil || pairs == nil {
		return nil, err
	}
	creds := make(map[string][]byte, len(pairs)/2)
	for i := 0; i < len(pairs); i += 2 {
		creds[pairs[i]] = []byte(pairs[i+1])
	}
	return creds, nil
}

// rotatedSince reports whether the token changed after creds were built, so a stream
// registered with creds carries an older token than the current one.
func (a *authCredentials) rotatedSince(creds map[string][]byte) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return creds != nil && a.token != nil && !bytes.Equal(creds[peerauth.MetadataToken], a.token)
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
