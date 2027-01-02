package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/cenkalti/backoff/v4"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	gstatus "google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/client/internal"
	"github.com/netbirdio/netbird/client/internal/auth"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/mdm"
)

// errMDMEnrolled tells connectOnce to connect again right away, with the
// registration the MDM setup key just made.
var errMDMEnrolled = errors.New("peer enrolled with the MDM setup key")

// mdmEnrollment tracks the setup-key enrollment of one connection run. A
// refused key is not tried again until the run restarts, which a policy change
// does, so an exhausted key cannot drive a login loop. The machine tunnel also
// restarts by itself, after machineTunnelRefusedDelay.
type mdmEnrollment struct {
	settled bool
	// machineKey is the setup key of the machine peer. Empty for a profile,
	// which enrolls with the setup key of the policy its config carries.
	machineKey string
}

func (e *mdmEnrollment) setupKey(cfg *profilemanager.Config) (string, bool) {
	if e.machineKey != "" {
		return e.machineKey, true
	}
	return mdmSetupKey(cfg)
}

// mdmSetupKey returns the setup key of the MDM policy cfg was resolved
// with. Reading it from cfg rather than the live policy keeps the key paired
// with the Management URL of that same policy, so a key pushed together with
// a new managementURL never reaches the previous server.
//
// The key is returned only when cfg uses the managementURL the same policy
// sets. Without that pin, a user who may change the Management URL could have
// the daemon send the key to a server of their choosing.
func mdmSetupKey(cfg *profilemanager.Config) (string, bool) {
	key, ok := policySetupKey(cfg.Policy())
	if !ok {
		return "", false
	}
	if !cfg.ManagementURLPinnedByMDM() {
		log.Warnf("MDM %s ignored: the policy does not set a usable %s", mdm.KeySetupKey, mdm.KeyManagementURL)
		return "", false
	}
	return key, true
}

func policySetupKey(policy *mdm.Policy) (string, bool) {
	key, _ := policy.GetString(mdm.KeySetupKey)
	key = strings.TrimSpace(key)
	return key, key != ""
}

// awaitingMDMEnrollment reports whether the daemon is parked waiting for a
// login that the MDM setup key can provide instead. It only triggers a
// restart, which resolves the config again before any key is sent.
func (s *Server) awaitingMDMEnrollment() bool {
	status, err := internal.CtxGetState(s.rootCtx).Status()
	if err != nil || status != internal.StatusNeedsLogin {
		return false
	}
	_, ok := policySetupKey(s.mdmLoader.Load())
	return ok
}

// afterPermissionDenied decides how connectWithRetryRuns continues once
// Management refused the peer: enroll with the MDM setup key when there is
// one, otherwise stop retrying and wait for a login.
func (s *Server) afterPermissionDenied(ctx context.Context, cfg *profilemanager.Config, e *mdmEnrollment, denied error) error {
	setupKey, ok := e.setupKey(cfg)
	if !ok || e.settled {
		log.Debugf("run client connection exited with PermissionDenied, waiting for login")
		return backoff.Permanent(denied)
	}
	// Management knows this peer and wants its user to sign in again; a
	// setup key cannot renew that session.
	if auth.IsPeerLoginExpired(denied) {
		log.Debugf("peer login expired, waiting for login")
		return backoff.Permanent(denied)
	}

	err := s.enrollWithSetupKey(ctx, cfg, setupKey)
	switch {
	case err == nil:
		e.settled = true
		log.Info("MDM setup key enrolled the peer, connecting")
		return errMDMEnrolled
	case isTransientEnrollError(err):
		log.Warnf("MDM enrollment did not reach Management, retrying: %v", err)
		return err
	default:
		e.settled = true
		log.Warnf("MDM setup key refused by Management, waiting for a login: %v", err)
		return backoff.Permanent(denied)
	}
}

// enrollWithSetupKey registers the peer with setupKey. Management knowing the
// peer already makes it a plain login that does not consume the key.
func (s *Server) enrollWithSetupKey(ctx context.Context, cfg *profilemanager.Config, setupKey string) error {
	if s.mdmEnrollFn != nil {
		return s.mdmEnrollFn(ctx, cfg, setupKey)
	}

	authClient, err := auth.NewAuth(ctx, cfg.PrivateKey, cfg.ManagementURL, cfg)
	if err != nil {
		return fmt.Errorf("create auth client: %w", err)
	}
	defer authClient.Close()

	if err, _ = authClient.Login(ctx, setupKey, ""); err != nil {
		return err
	}
	s.noteEnrollment(cfg, authClient.Registered())
	return nil
}

// isTransientEnrollError reports whether an enrollment failed before
// Management decided on the key. Any decision, such as an invalid, expired or
// revoked key, would come back the same on a retry.
func isTransientEnrollError(err error) bool {
	st, ok := gstatus.FromError(err)
	if !ok {
		return true
	}
	switch st.Code() {
	case codes.Unavailable, codes.DeadlineExceeded, codes.Canceled, codes.Aborted,
		codes.ResourceExhausted, codes.Internal, codes.Unknown:
		return true
	default:
		return false
	}
}
