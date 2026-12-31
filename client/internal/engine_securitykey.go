package internal

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal/securitykey"
	cProto "github.com/netbirdio/netbird/client/proto"
	mgm "github.com/netbirdio/netbird/shared/management/client"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

const (
	// securityKeyPollInterval is how often the engine looks for inserted and removed
	// security keys while a security key check applies.
	securityKeyPollInterval = 5 * time.Second
	// securityKeyDefaultInterval is the proof interval until management states its TTL.
	securityKeyDefaultInterval = 15 * time.Minute
	// securityKeyRetryInterval is how long after a proof that could not be made or sent
	// it is tried again.
	securityKeyRetryInterval = 30 * time.Second
	// securityKeyCollectTimeout bounds how long the keys are waited for per proof.
	securityKeyCollectTimeout = 30 * time.Second
	// securityKeyClockJump is how far the wall clock may run ahead of the monotonic clock
	// between two polls before the device counts as resumed from sleep.
	securityKeyClockJump = 30 * time.Second
)

// securityKeyState is what the security key watcher knows between polls.
type securityKeyState struct {
	active bool
	// stopped is set when management or the platform does not support security keys; it
	// lasts until the security key check stops and starts applying again.
	stopped  bool
	presence []string
	due      time.Time
	// attempted is whether management accepted a proof set since the check applied, and
	// proven whether the last one held a proof.
	attempted bool
	proven    bool
	// notice is the last problem told to the user, so each is told once.
	notice string
	// refreshAfter is the earliest a network map update may trigger another proof.
	refreshAfter time.Time
}

// securityKeyPlan is what to do with the outcome of asking the security keys for proofs.
type securityKeyPlan struct {
	send      bool
	retrySoon bool
}

// planSecurityKeyProofs decides what to do with the proofs collected. noKey is whether
// the presence probe found no security key. Management keeps only the proofs of the
// latest set, so an empty one is sent only when it is certain that no key can prove:
// sending it over a passing device error would revoke the access of a plugged in key. A
// misconfigured key does not heal on its own, so it is not retried before the next round.
func planSecurityKeyProofs(noKey bool, proofs int, keyErr error) securityKeyPlan {
	return securityKeyPlan{
		send:      proofs > 0 || keyErr == nil || noKey || onlySecurityKeysMisconfigured(keyErr),
		retrySoon: keyErr != nil && !onlySecurityKeysMisconfigured(keyErr),
	}
}

// nextDelay is how long after a sent proof set the keys are asked again, given the TTL
// management accepts it for.
func (p securityKeyPlan) nextDelay(ttl time.Duration) time.Duration {
	if p.retrySoon {
		return securityKeyRetryInterval
	}
	return nextProofDelay(ttl)
}

// delivered records a proof set management accepted and reports whether the user is to
// be told that no key proves the device anymore, or that one does again.
func (s *securityKeyState) delivered(proven bool, keyErr error) bool {
	changed := s.attempted && s.proven != proven || !s.attempted && !proven
	s.attempted, s.proven = true, proven
	return changed && (proven || !isSecurityKeyMisconfigured(keyErr))
}

// refreshDue reports whether a network map update is to trigger a proof now. A key that
// is plugged in but proved nothing may have been approved or registered since, and only
// a new challenge carries its credential.
func (s *securityKeyState) refreshDue(now time.Time) bool {
	return s.attempted && !s.proven && len(s.presence) > 0 && !now.Before(s.refreshAfter)
}

// hasSecurityKeyChallenge reports whether a security key check applies to the peer.
func hasSecurityKeyChallenge(checks []*mgmProto.Checks) bool {
	return slices.ContainsFunc(checks, func(check *mgmProto.Checks) bool {
		return check.GetSecurityKeyChallenge() != nil
	})
}

// wakeSecurityKeys asks the security key watcher to look at the checks now. It never
// blocks.
func (e *Engine) wakeSecurityKeys() {
	if e.securityKeyWake == nil {
		return
	}
	select {
	case e.securityKeyWake <- struct{}{}:
	default:
	}
}

// refreshSecurityKeys tells the security key watcher that a network map arrived. It never
// blocks.
func (e *Engine) refreshSecurityKeys() {
	if e.securityKeyRefresh == nil {
		return
	}
	select {
	case e.securityKeyRefresh <- struct{}{}:
	default:
	}
}

// watchSecurityKeys proves the security keys present to management until ctx is done,
// while a security key check applies: every half TTL, right after a key is inserted or
// removed, after the device resumes from sleep, and on a network map update while a
// plugged in key proves nothing. It holds no engine lock while it
// talks to the keys.
func (e *Engine) watchSecurityKeys(ctx context.Context) {
	ticker := time.NewTicker(securityKeyPollInterval)
	defer ticker.Stop()

	var s securityKeyState
	last := time.Now()
	for {
		refresh := false
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-e.securityKeyWake:
		case <-e.securityKeyRefresh:
			refresh = true
		}
		now := time.Now()
		resumed := clockJumped(last, now)
		last = now

		active := hasSecurityKeyChallenge(e.appliedChecks())
		if active != s.active {
			s = securityKeyState{active: active}
		}
		if !active || s.stopped {
			continue
		}

		presence, err := securitykey.Present()
		switch {
		case errors.Is(err, securitykey.ErrUnsupported):
			s.stopped = true
			e.publishSecurityKeyNotice(&s, "security key: not supported on this device",
				"Your organization requires a security key, which NetBird cannot use on this device. "+
					"Access to some resources may be blocked.")
			continue
		case err != nil:
			log.Debugf("security key: presence probe: %v", err)
			presence = s.presence
		}
		changed := !slices.Equal(presence, s.presence)
		s.presence = presence

		refreshed := refresh && s.refreshDue(now)
		if refreshed {
			s.refreshAfter = now.Add(securityKeyRetryInterval)
		}
		if changed || resumed || refreshed || !now.Before(s.due) {
			e.proveSecurityKeys(ctx, &s, err == nil && len(presence) == 0)
		}
	}
}

// clockJumped reports whether the wall clock advanced well beyond the monotonic clock
// between before and now. The monotonic clock stops while the device sleeps.
func clockJumped(before, now time.Time) bool {
	return wallAheadOfMonotonic(now.Round(0).Sub(before.Round(0)), now.Sub(before))
}

func wallAheadOfMonotonic(wall, monotonic time.Duration) bool {
	return wall-monotonic > securityKeyClockJump
}

// proveSecurityKeys asks the security keys for proofs, sends them to management and
// schedules the next proof.
func (e *Engine) proveSecurityKeys(ctx context.Context, s *securityKeyState, noKey bool) {
	s.due = time.Now().Add(securityKeyRetryInterval)

	err := e.sendSecurityKeyProofs(ctx, s, noKey)
	switch {
	case errors.Is(err, mgm.ErrSecurityKeysUnsupported):
		log.Warnf("security key: the management server does not support security keys")
		s.stopped = true
	case err != nil && ctx.Err() == nil:
		log.Warnf("security key: %v", err)
	}
}

// sendSecurityKeyProofs has every security key present sign a fresh nonce with a
// registered credential and sends the proofs as planSecurityKeyProofs decides.
func (e *Engine) sendSecurityKeyProofs(ctx context.Context, s *securityKeyState, noKey bool) error {
	challenge, err := e.mgmClient.GetSecurityKeyChallenge(ctx)
	if err != nil {
		return fmt.Errorf("get challenge: %w", err)
	}
	var creds []securitykey.Credential
	for _, c := range challenge.GetCredentials() {
		creds = append(creds, securitykey.Credential{ID: c.GetId(), RPID: c.GetRpId()})
	}

	peerKey := e.config.WgPrivateKey.PublicKey()
	collectCtx, cancel := context.WithTimeout(ctx, securityKeyCollectTimeout)
	defer cancel()
	proofs, keyErr := securitykey.Collect(collectCtx, challenge.GetNonce(), peerKey[:], creds)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if keyErr != nil {
		log.Debugf("security key: %v", keyErr)
		e.publishSecurityKeyError(s, keyErr)
	}

	plan := planSecurityKeyProofs(noKey, len(proofs), keyErr)
	if !plan.send {
		return nil
	}
	ttl, err := e.mgmClient.ProveSecurityKeys(ctx, proofs)
	if err != nil {
		return fmt.Errorf("prove: %w", err)
	}
	log.Debugf("security key: proved %d keys, valid for %s", len(proofs), ttl)
	s.due = time.Now().Add(plan.nextDelay(ttl))

	if keyErr == nil {
		s.notice = ""
	}
	proven := len(proofs) > 0
	if s.delivered(proven, keyErr) {
		e.publishSecurityKeyPresence(proven)
	}
	return nil
}

// publishSecurityKeyError tells the user once why a security key could not sign.
func (e *Engine) publishSecurityKeyError(s *securityKeyState, keyErr error) {
	switch {
	case errors.Is(keyErr, securitykey.ErrBusy):
		e.publishSecurityKeyNotice(s, "security key: cannot be used", securitykey.BusyHint)
	case isSecurityKeyMisconfigured(keyErr):
		e.publishSecurityKeyNotice(s, "security key: asks for a PIN",
			"This security key asks for a PIN on every use; turn off always-UV.")
	}
}

// onlySecurityKeysMisconfigured reports whether every error joined in err names a key
// that cannot sign unattended.
func onlySecurityKeysMisconfigured(err error) bool {
	var joined interface {
		error
		Unwrap() []error
	}
	if !errors.As(err, &joined) {
		return isSecurityKeyMisconfigured(err)
	}
	return !slices.ContainsFunc(joined.Unwrap(), func(err error) bool {
		return !isSecurityKeyMisconfigured(err)
	})
}

// isSecurityKeyMisconfigured reports whether err names a key that is present but cannot
// sign unattended.
func isSecurityKeyMisconfigured(err error) bool {
	return errors.Is(err, securitykey.ErrUserVerificationRequired)
}

// nextProofDelay is half the TTL management accepts a proof for, with 10% jitter so
// peers that proved together spread out.
func nextProofDelay(ttl time.Duration) time.Duration {
	if ttl <= 0 {
		return securityKeyDefaultInterval
	}
	half := ttl / 2
	jitter := half / 10
	return half - jitter + rand.N(2*jitter+1)
}

// publishSecurityKeyNotice publishes a warning unless it is the last one published.
func (e *Engine) publishSecurityKeyNotice(s *securityKeyState, message, userMessage string) {
	if s.notice == message+userMessage {
		return
	}
	s.notice = message + userMessage
	if e.statusRecorder == nil {
		return
	}
	e.statusRecorder.PublishEvent(cProto.SystemEvent_WARNING, cProto.SystemEvent_SYSTEM, message, userMessage, nil)
}

// publishSecurityKeyPresence tells the user when no security key proves the device
// anymore, which fails every security key posture check, and when one does again.
func (e *Engine) publishSecurityKeyPresence(proven bool) {
	if e.statusRecorder == nil {
		return
	}
	if proven {
		e.statusRecorder.PublishEvent(cProto.SystemEvent_INFO, cProto.SystemEvent_SYSTEM,
			"security key: present again",
			"A security key required by your organization's device policy is present again.", nil)
		return
	}
	e.statusRecorder.PublishEvent(cProto.SystemEvent_WARNING, cProto.SystemEvent_SYSTEM,
		"security key: not present",
		"No security key required by your organization's device policy is present. "+
			"Access to some resources may be blocked until you plug one in.", nil)
}
