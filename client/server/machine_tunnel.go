package server

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/cenkalti/backoff/v4"
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal"
	"github.com/netbirdio/netbird/client/internal/peer"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/mdm"
	"github.com/netbirdio/netbird/client/system"
)

const (
	// machineTunnelRetryDelay spaces out machine connections that ended on
	// their own, such as when the network failed during the enrollment.
	machineTunnelRetryDelay = time.Minute

	// machineTunnelRefusedDelay is the same after Management refused the peer
	// and its setup key, so that a fleet with an expired key does not keep
	// asking. A policy with another key is tried at once.
	machineTunnelRefusedDelay = time.Hour

	// machinePolicySettleDelay is how long a changed policy must stay the same
	// before it is acted on. Windows writes the values one by one, so a new
	// setup key can be next to the previous Management URL for a moment, and it
	// may be applying the group policy over this very connection.
	machinePolicySettleDelay = 15 * time.Second

	// machineTunnelStopTimeout is the default stopTimeout.
	machineTunnelStopTimeout = 10 * time.Second

	// machineHostnameSuffix tells the machine peer from the peers of the users
	// of the same device in the list of peers.
	machineHostnameSuffix = "-machine"
)

var errMachineTunnelBusy = errors.New("the machine connection did not stop in time")

// machineTunnel connects the device with its own peer while no profile is
// connected, so that a domain controller is reachable at the logon screen and
// until the user has signed in to NetBird. Access is what Management grants to
// the peers of the setup key.
//
// It has its own identity, status and state file and is not a profile: the
// status a user sees and every daemon request are about their profile only.
// Only one connection can hold the interface, so a profile that connects
// replaces the machine connection.
//
// All fields are guarded by Server.mutex. The connection goroutine must not
// take that mutex, since it is held while waiting for the goroutine to exit.
type machineTunnel struct {
	server *Server
	run    *machineRun
	// policy is the last policy reconcile acted on, nil before the first one.
	policy *mdm.Policy
	// pending is a policy that differs from policy, first seen at pendingSince.
	pending      *mdm.Policy
	pendingSince time.Time
	// settleDelay is how long pending must stay the same to be acted on.
	settleDelay time.Duration
	// retryAt is when a connection that ended on its own may start again.
	retryAt time.Time
	// reportedUp is the state status subscribers were last told about.
	reportedUp bool
	// closed is set when the daemon stops, so that nothing starts anymore.
	closed bool
	// stopTimeout bounds the wait for the connection to release the interface,
	// routes and DNS before another one takes them.
	stopTimeout time.Duration

	// connectFn stands in for one engine run. Tests set it.
	connectFn func(ctx context.Context) error
}

func newMachineTunnel(s *Server) *machineTunnel {
	return &machineTunnel{server: s, stopTimeout: machineTunnelStopTimeout, settleDelay: machinePolicySettleDelay}
}

// machineRun is one connection attempt series of the machine peer.
type machineRun struct {
	cancel context.CancelFunc
	// done is closed once the connection has been torn down.
	done chan struct{}
	// recorder holds the status of this connection.
	recorder *peer.Status
	// refused is set before done is closed when Management refused the peer.
	refused bool
	// stuck is set when the connection was told to stop and did not in time.
	// Guarded by Server.mutex.
	stuck bool
}

func (r *machineRun) finished() bool {
	select {
	case <-r.done:
		return true
	default:
		return false
	}
}

// machineSetupKey returns the setup key of the machine peer and whether it may be
// used. It needs the Management URL in the same policy, as the key must not
// reach another server, and with TLS, as it is sent before anyone is signed in,
// on whatever network the device is on.
func machineSetupKey(policy *mdm.Policy) (string, bool) {
	key, _ := policy.GetString(mdm.KeyMachineSetupKey)
	key = strings.TrimSpace(key)
	if key == "" {
		return "", false
	}
	raw, _ := policy.GetString(mdm.KeyManagementURL)
	managementURL, err := url.Parse(strings.TrimSpace(raw))
	return key, err == nil && managementURL.Scheme == "https" && managementURL.Host != ""
}

// reconcile starts or stops the machine connection to match the policy and the
// profile connection. An unreadable policy leaves a running connection alone
// and starts none.
func (m *machineTunnel) reconcile() {
	m.server.mutex.Lock()
	defer m.server.mutex.Unlock()
	defer m.reportLocked()

	if m.closed || m.server.mdmLoader == nil {
		return
	}
	policy, err := m.server.mdmLoader.LoadWithError()
	if err != nil {
		return
	}

	if m.run != nil && m.run.finished() {
		delay := machineTunnelRetryDelay
		if m.run.refused {
			delay = machineTunnelRefusedDelay
		}
		m.run = nil
		m.retryAt = time.Now().Add(delay)
		log.Infof("machine tunnel: connection ended, next attempt in %s", delay)
	}
	if m.run != nil && m.run.stuck {
		return
	}

	setupKey, wanted := machineSetupKey(policy)
	policyChanged := m.policy == nil || !policy.Equal(m.policy)
	// The first policy of a daemon start is usually an old one, and waiting
	// would delay the logon screen. On a new device it may still be arriving.
	settle := m.policy != nil || (wanted && !profilemanager.MachineIdentityExists())
	if policyChanged && settle && !m.settledLocked(policy) {
		return
	}
	if !wanted || policyChanged {
		if err := m.stopLocked("the policy changed"); err != nil {
			log.Errorf("machine tunnel: %v", err)
			return
		}
		if policyChanged && setupKey != "" && !wanted {
			log.Errorf("machine tunnel: not connecting: the policy sets %s without an https %s", mdm.KeyMachineSetupKey, mdm.KeyManagementURL)
		}
		m.policy = policy
		m.retryAt = time.Time{}
	}
	if !policyChanged {
		m.pendingSince = time.Time{}
	}
	if !wanted || m.run != nil || m.server.connectionGoroutineRunning() || time.Now().Before(m.retryAt) {
		return
	}

	if err := m.startLocked(policy, setupKey); err != nil {
		m.retryAt = time.Now().Add(machineTunnelRetryDelay)
		log.Errorf("machine tunnel: not connecting, retrying in %s: %v", machineTunnelRetryDelay, err)
	}
}

// settledLocked reports whether policy has been the pending one for
// settleDelay. The caller holds Server.mutex.
func (m *machineTunnel) settledLocked(policy *mdm.Policy) bool {
	if m.pendingSince.IsZero() || !policy.Equal(m.pending) {
		m.pending, m.pendingSince = policy, time.Now()
	}
	return time.Since(m.pendingSince) >= m.settleDelay
}

// reportLocked wakes the status subscribers when the machine connection went up
// or down: its own recorder has none. The caller holds Server.mutex.
func (m *machineTunnel) reportLocked() {
	up := m.connectedLocked()
	if up == m.reportedUp {
		return
	}
	m.reportedUp = up
	m.server.statusRecorder.NotifyStateChange()
}

// holdsInterface reports whether the machine connection was started and has not
// been replaced. It is nil-safe.
func (m *machineTunnel) holdsInterface() bool {
	if m == nil {
		return false
	}
	m.server.mutex.Lock()
	defer m.server.mutex.Unlock()
	return m.run != nil
}

// connected reports whether the machine connection is up.
func (m *machineTunnel) connected() bool {
	m.server.mutex.Lock()
	defer m.server.mutex.Unlock()
	return m.connectedLocked()
}

// connectedLocked is connected for a caller that holds Server.mutex.
func (m *machineTunnel) connectedLocked() bool {
	return m.run != nil && !m.run.finished() && m.run.recorder.GetManagementState().Connected
}

// startLocked connects the machine peer. The caller holds Server.mutex.
func (m *machineTunnel) startLocked(policy *mdm.Policy, setupKey string) error {
	config, err := profilemanager.LoadMachineConfig(policy)
	if err != nil {
		return err
	}
	if !config.ManagementURLPinnedByMDM() {
		return fmt.Errorf("the policy does not set a usable %s", mdm.KeyManagementURL)
	}
	if err := profilemanager.DiscardForeignMachineState(); err != nil {
		return fmt.Errorf("check the state file: %w", err)
	}
	if err := RestoreResidualState(m.server.rootCtx, profilemanager.MachineStatePath()); err != nil {
		log.Warnf(errRestoreResidualState, err)
	}

	// A state of its own keeps the machine connection out of the status the
	// profile connection reports.
	ctx, cancel := context.WithCancel(internal.CtxInitState(m.server.rootCtx))
	if hostname := machineHostname(); hostname != "" {
		//nolint:staticcheck // the key is a plain string for every caller
		ctx = context.WithValue(ctx, system.DeviceNameCtxKey, hostname)
	}
	recorder := peer.NewRecorder(config.ManagementURL.String())
	recorder.UpdateRosenpass(config.RosenpassEnabled, config.RosenpassPermissive)
	recorder.UpdateMLKEM(config.MLKEMInEffect())
	run := &machineRun{cancel: cancel, done: make(chan struct{}), recorder: recorder}
	m.run = run

	log.Info("machine tunnel: no profile is connected, connecting the device")
	go m.connectOnce(ctx, config, setupKey, run)
	return nil
}

// stopLocked takes the machine connection down and waits until it released the
// interface. The caller holds Server.mutex. A connection that does not stop in
// time stays recorded, so that nothing starts next to it, and is not waited for
// again: the mutex is needed by every daemon request.
func (m *machineTunnel) stopLocked(reason string) error {
	if m.run == nil {
		return nil
	}
	if !m.run.finished() {
		if m.run.stuck {
			return errMachineTunnelBusy
		}
		log.Infof("machine tunnel: disconnecting the device: %s", reason)
	}
	start := time.Now()
	m.run.cancel()
	select {
	case <-m.run.done:
	case <-time.After(m.stopTimeout):
		m.run.stuck = true
		return errMachineTunnelBusy
	}
	log.Debugf("machine tunnel: disconnected in %s", time.Since(start).Round(time.Millisecond))
	m.run = nil
	return nil
}

// close takes the machine connection down for good.
func (m *machineTunnel) close() {
	m.server.mutex.Lock()
	defer m.server.mutex.Unlock()
	m.closed = true
	if err := m.stopLocked("the service is stopping"); err != nil {
		log.Errorf("machine tunnel: %v", err)
	}
}

// connectOnce keeps the machine peer connected until ctx ends or the connection
// fails for good. It leaves retrying to reconcile.
func (m *machineTunnel) connectOnce(ctx context.Context, config *profilemanager.Config, setupKey string, run *machineRun) {
	defer close(run.done)
	defer run.cancel()

	enrollment := mdmEnrollment{machineKey: setupKey}
	err := m.server.connectOnce(ctx, config, &enrollment, func() error {
		return m.connect(ctx, config, run.recorder)
	})
	if err == nil || ctx.Err() != nil {
		return
	}
	var permanent *backoff.PermanentError
	run.refused = errors.As(err, &permanent)
	log.Errorf("machine tunnel: %v", err)
}

func (m *machineTunnel) connect(ctx context.Context, config *profilemanager.Config, recorder *peer.Status) error {
	if m.connectFn != nil {
		return m.connectFn(ctx)
	}
	// No user stands behind this peer, so no user's certificates answer its
	// posture checks. Those of the machine store do.
	client := internal.NewConnectClient(ctx, config, recorder,
		internal.WithUnknownProfileOwner(),
		internal.WithNetEventsWhenUsed(m.server.netEvents),
		internal.WithStatePath(profilemanager.MachineStatePath()),
	)
	client.SetUpdateManager(m.server.updateManager)
	return client.Run(make(chan struct{}), m.server.logFile)
}

func machineHostname() string {
	hostname, err := os.Hostname()
	if err != nil {
		log.Warnf("machine tunnel: read the hostname: %v", err)
		return ""
	}
	return strings.ToLower(hostname) + machineHostnameSuffix
}

// machineTunnelConnected reports whether the device is connected with its own
// peer.
func (s *Server) machineTunnelConnected() bool {
	s.mutex.Lock()
	machine := s.machine
	s.mutex.Unlock()
	return machine != nil && machine.connected()
}

// StopMachineTunnel takes the machine connection down before the daemon exits.
func (s *Server) StopMachineTunnel() {
	s.mutex.Lock()
	machine := s.machine
	s.mutex.Unlock()
	if machine != nil {
		machine.close()
	}
}

// restoreMachineTunnelState cleans up what a machine connection left behind
// when the daemon was killed. The tunnel may not start again to do it: the
// policy may be gone, or a profile may connect first.
func (s *Server) restoreMachineTunnelState() {
	path := profilemanager.MachineStatePath()
	if err := profilemanager.DiscardForeignMachineState(); err != nil {
		log.Warnf("machine tunnel: not restoring its state: %v", err)
		return
	}
	if _, err := os.Stat(path); err != nil {
		return
	}
	if err := RestoreResidualState(s.rootCtx, path); err != nil {
		log.Warnf(errRestoreResidualState, err)
	}
}
