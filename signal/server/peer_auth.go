package server

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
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
	if len(cfg.Keys.Ed25519) == 0 {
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

// authenticate reports whether the call carries valid credentials for peerKey, and when an
// authenticated call's token expires. A call without credentials is a legacy one, refused only
// when they are required; invalid ones are refused.
func (a *peerAuth) authenticate(md metadata.MD, peerKey string) (bool, time.Time, error) {
	if a == nil {
		return false, time.Time{}, nil
	}
	token, proof, err := peerauth.FromMetadata(md)
	switch {
	case errors.Is(err, peerauth.ErrMissingCredentials) && !a.required:
		return false, time.Time{}, nil
	case errors.Is(err, peerauth.ErrMissingCredentials):
		return false, time.Time{}, a.refused(peerKey, errPeerAuthRequired)
	case err != nil:
		return false, time.Time{}, a.refused(peerKey, err)
	}

	now := time.Now()
	digest := credentialsDigest(token, proof)
	if tokenExpiry, ok := a.cache.lookup(peerKey, digest, now); ok {
		return true, tokenExpiry, nil
	}
	tokenExpiry, err := a.verify(peerKey, token, proof, digest, now)
	if err != nil {
		return false, time.Time{}, a.refused(peerKey, err)
	}
	return true, tokenExpiry, nil
}

// verify checks the credentials and returns the token's expiry. The cached verification may
// end earlier, with the proof's time window.
func (a *peerAuth) verify(peerKey string, token []byte, proof peerauth.Proof, digest [sha256.Size]byte, now time.Time) (time.Time, error) {
	t, err := a.verifier.Verify(token, proof, now)
	if err != nil {
		return time.Time{}, err
	}
	if t.WGPub.String() != peerKey {
		return time.Time{}, errPeerIDMismatch
	}
	expiry := t.Expiry
	if skew := a.verifier.Skew; skew > 0 && proof.Timestamp.Add(skew).Before(expiry) {
		expiry = proof.Timestamp.Add(skew)
	}
	a.cache.store(peerKey, digest, expiry, t.Expiry)
	return t.Expiry, nil
}

// credentialsDigest covers every presented byte a verification depends on, so a cache hit stands
// for exactly the credentials that were verified.
func credentialsDigest(token []byte, p peerauth.Proof) [sha256.Size]byte {
	h := sha256.New()
	for _, field := range [][]byte{token, []byte(p.Hostname), p.Signature} {
		_ = binary.Write(h, binary.BigEndian, uint32(len(field)))
		h.Write(field)
	}
	_ = binary.Write(h, binary.BigEndian, p.Timestamp.Unix())
	var d [sha256.Size]byte
	h.Sum(d[:0])
	return d
}

// proofCache keeps the last verified credentials of each peer, so a proof reused within its window
// is verified once. One entry per peer: a newer proof replaces the older one.
type proofCache struct {
	mu      sync.Mutex
	entries map[string]proofCacheEntry
}

type proofCacheEntry struct {
	digest      [sha256.Size]byte
	expiry      time.Time
	tokenExpiry time.Time
}

func newProofCache() *proofCache {
	return &proofCache{entries: make(map[string]proofCacheEntry)}
}

func (c *proofCache) valid(peerKey string, digest [sha256.Size]byte, now time.Time) bool {
	_, ok := c.lookup(peerKey, digest, now)
	return ok
}

// lookup returns the token expiry of a cached verification still valid at now.
func (c *proofCache) lookup(peerKey string, digest [sha256.Size]byte, now time.Time) (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[peerKey]
	if !ok || e.digest != digest || !now.Before(e.expiry) {
		return time.Time{}, false
	}
	return e.tokenExpiry, true
}

func (c *proofCache) store(peerKey string, digest [sha256.Size]byte, expiry, tokenExpiry time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[peerKey] = proofCacheEntry{digest: digest, expiry: expiry, tokenExpiry: tokenExpiry}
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
// expired token), at info when they do not verify, and at info once per interval when a hostname
// list or a peer clock makes every retry fail.
func (a *peerAuth) refused(peerKey string, err error) error {
	switch {
	case errors.Is(err, errPeerAuthRequired), errors.Is(err, peerauth.ErrTokenExpired):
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
