package server

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"golang.org/x/time/rate"

	"github.com/netbirdio/netbird/shared/peerauth"
)

// proofCacheSweepInterval is how often expired verifications are dropped from the cache.
const proofCacheSweepInterval = 10 * time.Minute

// repeatedRefusalLogInterval bounds a refusal logged on every peer retry, as a misconfigured
// hostname list or peer clock causes.
const repeatedRefusalLogInterval = time.Minute

var (
	errPeerAuthRequired = errors.New("peer auth credentials required")
	errPeerIDMismatch   = errors.New("token is bound to another peer")
	errUnverifiedDigest = errors.New("credentials digest not verified")
)

// PeerAuthConfig configures the check of the token bound to the peer keys. Without keys Signal
// ignores the credentials and serves every peer as a legacy one.
type PeerAuthConfig struct {
	Keys peerauth.TokenKeys
	// Hostnames, if set, are the only hostnames accepted in proofs.
	Hostnames []string
	// Required refuses peers that present no credentials.
	Required bool
	// CheckTime bounds the proof timestamp to peerauth.DefaultSkew from Signal's clock. Off, a
	// proof is valid as long as its token, so peer clocks need not be in sync.
	CheckTime bool
}

// peerAuth verifies the credentials sent with ConnectStream and Send.
type peerAuth struct {
	verifier    *peerauth.Verifier
	required    bool
	cache       *proofCache
	hostnameLog *rate.Sometimes
	clockLog    *rate.Sometimes
}

// newPeerAuth returns nil when no keys are configured.
func newPeerAuth(cfg PeerAuthConfig) (*peerAuth, error) {
	if len(cfg.Keys.ByID) == 0 {
		if cfg.Required {
			return nil, errors.New("peer auth required without keys")
		}
		return nil, nil //nolint:nilnil // no keys: credentials are ignored
	}
	if err := cfg.Keys.Validate(); err != nil {
		return nil, err
	}
	if err := peerauth.ValidateHostnames(cfg.Hostnames); err != nil {
		return nil, err
	}
	verifier := &peerauth.Verifier{
		Service:   peerauth.ServiceSignal,
		Keys:      cfg.Keys,
		Hostnames: cfg.Hostnames,
	}
	if cfg.CheckTime {
		verifier.Skew = peerauth.DefaultSkew
	}
	return &peerAuth{
		verifier:    verifier,
		required:    cfg.Required,
		cache:       newProofCache(),
		hostnameLog: &rate.Sometimes{First: 1, Interval: repeatedRefusalLogInterval},
		clockLog:    &rate.Sometimes{First: 1, Interval: repeatedRefusalLogInterval},
	}, nil
}

// start sweeps the proof cache until the returned stop is called; stop waits for the sweeper.
func (a *peerAuth) start() (stop func()) {
	if a == nil {
		return func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go a.cache.sweepLoop(ctx, proofCacheSweepInterval, done)
	return func() {
		cancel()
		<-done
	}
}

// authenticate reports whether the call carries valid credentials for peerKey. A call without
// credentials is a legacy one, refused only when they are required; invalid ones are refused.
func (a *peerAuth) authenticate(md metadata.MD, peerKey string) (bool, error) {
	if a == nil {
		return false, nil
	}
	token, proof, err := peerauth.FromMetadata(md)
	switch {
	case errors.Is(err, peerauth.ErrMissingCredentials):
		return a.authenticateDigest(md, peerKey)
	case err != nil:
		return false, a.refused(peerKey, err)
	}

	now := time.Now()
	digest := peerauth.CredentialsDigest(token, proof)
	if a.cache.valid(peerKey, digest, now) {
		return true, nil
	}
	if err := a.verify(peerKey, token, proof, digest, now); err != nil {
		return false, a.refused(peerKey, err)
	}
	return true, nil
}

// authenticateDigest checks a call that presents the digest of credentials verified before in
// place of them. A call with neither is a legacy one.
func (a *peerAuth) authenticateDigest(md metadata.MD, peerKey string) (bool, error) {
	digest, err := peerauth.DigestFromMetadata(md)
	switch {
	case errors.Is(err, peerauth.ErrMissingCredentials) && !a.required:
		return false, nil
	case errors.Is(err, peerauth.ErrMissingCredentials):
		return false, a.refused(peerKey, errPeerAuthRequired)
	case err != nil:
		return false, a.refused(peerKey, err)
	}
	if !a.cache.valid(peerKey, digest, time.Now()) {
		return false, a.refused(peerKey, errUnverifiedDigest)
	}
	return true, nil
}

func (a *peerAuth) verify(peerKey string, token []byte, proof peerauth.Proof, digest peerauth.Digest, now time.Time) error {
	t, err := a.verifier.Verify(token, proof, now)
	if err != nil {
		return err
	}
	if t.WGPub.String() != peerKey {
		return errPeerIDMismatch
	}
	expiry := t.Expiry
	if skew := a.verifier.Skew; skew > 0 && proof.Timestamp.Add(skew).Before(expiry) {
		expiry = proof.Timestamp.Add(skew)
	}
	a.cache.store(peerKey, digest, expiry)
	return nil
}

// proofCache keeps the last verified credentials of each peer, so a proof reused within its window
// is verified once. One entry per peer: a newer proof replaces the older one.
type proofCache struct {
	mu      sync.Mutex
	entries map[string]proofCacheEntry
}

type proofCacheEntry struct {
	digest peerauth.Digest
	expiry time.Time
}

func newProofCache() *proofCache {
	return &proofCache{entries: make(map[string]proofCacheEntry)}
}

func (c *proofCache) valid(peerKey string, digest peerauth.Digest, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[peerKey]
	return ok && subtle.ConstantTimeCompare(e.digest[:], digest[:]) == 1 && now.Before(e.expiry)
}

func (c *proofCache) store(peerKey string, digest peerauth.Digest, expiry time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[peerKey] = proofCacheEntry{digest: digest, expiry: expiry}
}

// sweep drops expired entries, so peers that went away do not stay in memory.
func (c *proofCache) sweep(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.entries {
		if !now.Before(e.expiry) {
			delete(c.entries, k)
		}
	}
}

func (c *proofCache) sweepLoop(ctx context.Context, interval time.Duration, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			c.sweep(now)
		}
	}
}

// refused logs refused credentials at debug when a peer repeats them on every retry (none, or an
// expired token) or presents a digest Signal does not hold, at info when they do not verify, and
// at info once per interval when a hostname list or a peer clock makes every retry fail.
func (a *peerAuth) refused(peerKey string, err error) error {
	switch {
	case errors.Is(err, errPeerAuthRequired), errors.Is(err, peerauth.ErrTokenExpired), errors.Is(err, errUnverifiedDigest):
		log.Debugf("refused peer [%s]: %v", peerKey, err)
	case errors.Is(err, peerauth.ErrHostMismatch):
		logRepeatedRefusal(a.hostnameLog, "refused peer [%s], check --peer-auth-hostnames: %v", peerKey, err)
	case errors.Is(err, peerauth.ErrStaleProof):
		logRepeatedRefusal(a.clockLog, "refused peer [%s], check the peer clock: %v", peerKey, err)
	default:
		log.Infof("refused peer [%s]: %v", peerKey, err)
	}
	return status.Error(codes.Unauthenticated, err.Error())
}

// legacyTakeoverError refuses a legacy call that claims a peer currently connected with credentials.
func legacyTakeoverError(peerKey string) error {
	err := fmt.Errorf("peer [%s] is connected with peer auth credentials", peerKey)
	log.Infof("refused legacy peer: %v", err)
	return status.Error(codes.PermissionDenied, err.Error())
}

// logRepeatedRefusal logs at info once per interval of s and at debug otherwise.
func logRepeatedRefusal(s *rate.Sometimes, format string, args ...any) {
	logged := false
	s.Do(func() {
		logged = true
		log.Infof(format, args...)
	})
	if !logged {
		log.Debugf(format, args...)
	}
}
