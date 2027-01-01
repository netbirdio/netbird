package auth

import (
	"crypto/sha256"
	"errors"
	"net/http"
	"sync"

	"github.com/netbirdio/netbird/proxy/auth"
	"github.com/netbirdio/netbird/shared/hash/argon2id"
)

// Header implements header-based authentication. The service mapping carries
// the argon2id hash of every value accepted for the header, so the proxy
// verifies the credential locally rather than round-tripping to management.
type Header struct {
	headerName string
	hashes     []string
	verified   *verifiedValues
}

// NewHeader creates a Header authentication scheme accepting any value whose
// argon2id hash appears in hashes. An empty hashes slice rejects every request
// carrying the header, so a mapping that arrived without its hashes fails
// closed instead of leaving the service unprotected.
func NewHeader(headerName string, hashes []string) Header {
	return Header{
		headerName: http.CanonicalHeaderKey(headerName),
		hashes:     hashes,
		verified: &verifiedValues{
			seen:     make(map[[32]byte]struct{}, len(hashes)),
			inflight: make(map[[32]byte]chan struct{}),
		},
	}
}

// Type returns auth.MethodHeader.
func (Header) Type() auth.Method {
	return auth.MethodHeader
}

// HeaderName returns the request header this scheme reads its credential from.
func (h Header) HeaderName() string {
	return h.headerName
}

// Authenticate satisfies Scheme. Header credentials are resolved by Verify
// before the scheme loop runs, so a request that reaches here never carries
// the header and there is no credential to prompt for.
func (Header) Authenticate(*http.Request) (string, string, error) {
	return "", "", nil
}

// Verify reports whether the request carries the configured header and, when
// it does, whether the value matches one of the service's hashes.
//
// A non-nil unusable is a diagnostic rather than a request error: a stored hash
// could not be decoded, so no credential can ever match it and the header stays
// unauthenticatable until the service is saved again. Folding that into an
// ordinary mismatch would hide the misconfiguration behind a permanent 401.
func (h Header) Verify(r *http.Request) (present, matched bool, unusable error) {
	value := h.value(r)
	if value == "" {
		return false, false, nil
	}
	if h.verified.has(headerDigest(value)) {
		return true, true, nil
	}
	matched, unusable = h.verify(value)
	return true, matched, unusable
}

func (h Header) value(r *http.Request) string {
	return r.Header.Get(h.headerName)
}

// verify checks value against every configured hash and remembers a match.
func (h Header) verify(value string) (matched bool, unusable error) {
	for _, hash := range h.hashes {
		err := argon2id.Verify(value, hash)
		if err == nil {
			h.verified.add(headerDigest(value))
			return true, nil
		}
		if !errors.Is(err, argon2id.ErrMismatchedHashAndPassword) {
			unusable = err
		}
	}
	return false, unusable
}

func headerDigest(value string) [32]byte {
	return sha256.Sum256([]byte(value))
}

// verifiedValues remembers which header values already passed argon2id
// verification. argon2id is deliberately expensive (19 MiB, two passes) and
// header credentials repeat on every request, so re-deriving per request would
// dominate the hot path. The set cannot outgrow the number of configured
// hashes, and a mapping update builds a fresh scheme with an empty set.
// Values are keyed by digest so the plaintext credential is not retained.
type verifiedValues struct {
	mu       sync.Mutex
	seen     map[[32]byte]struct{}
	inflight map[[32]byte]chan struct{}
}

func (v *verifiedValues) has(digest [32]byte) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	_, ok := v.seen[digest]
	return ok
}

func (v *verifiedValues) add(digest [32]byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.seen[digest] = struct{}{}
}

// claim makes the caller the only verifier of digest, or returns the channel
// that closes when the current verifier settles. Requests repeating a value
// that is being verified wait instead of each spending a check on it. The
// cache is checked under the same lock, so a value verified since the
// caller's own lookup is reported instead of claimed again.
func (v *verifiedValues) claim(digest [32]byte) (wait <-chan struct{}, claimed, verified bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, ok := v.seen[digest]; ok {
		return nil, false, true
	}
	if done, ok := v.inflight[digest]; ok {
		return done, false, false
	}
	v.inflight[digest] = make(chan struct{})
	return nil, true, false
}

// settle releases a claim, waking every request that waited on it.
func (v *verifiedValues) settle(digest [32]byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if done, ok := v.inflight[digest]; ok {
		close(done)
		delete(v.inflight, digest)
	}
}
