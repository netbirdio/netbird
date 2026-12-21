//go:build !js && !ios && !android

package internal

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	log "github.com/sirupsen/logrus"

	firewallManager "github.com/netbirdio/netbird/client/firewall/manager"
	"github.com/netbirdio/netbird/client/internal/approval"
	"github.com/netbirdio/netbird/client/internal/metrics"
	nftypes "github.com/netbirdio/netbird/client/internal/netflow/types"
	"github.com/netbirdio/netbird/client/internal/peer"
	"github.com/netbirdio/netbird/client/internal/statemanager"
	"github.com/netbirdio/netbird/client/vnc"
	vncserver "github.com/netbirdio/netbird/client/vnc/server"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	sshauth "github.com/netbirdio/netbird/shared/sessionauth"
	sshuserhash "github.com/netbirdio/netbird/shared/sshauth"
)

type vncServer interface {
	Start(ctx context.Context, addr netip.AddrPort, network netip.Prefix) error
	AddListener(ctx context.Context, addr netip.AddrPort, network netip.Prefix) error
	Stop() error
	ActiveSessions() []vncserver.ActiveSessionInfo
	UpdateVNCAuth(config *sshauth.Config)
	VNCAuth() *sshauth.Config
}

func (e *Engine) setupVNCPortRedirection() error {
	if e.firewall == nil || e.wgInterface == nil {
		return nil
	}

	localAddr := e.wgInterface.Address().IP
	if !localAddr.IsValid() {
		return errors.New("invalid local NetBird address")
	}

	if err := e.firewall.AddInboundDNAT(localAddr, firewallManager.ProtocolTCP, vnc.ExternalPort, vnc.InternalPort); err != nil {
		return fmt.Errorf("add VNC port redirection: %w", err)
	}
	log.Infof("VNC port redirection: %s:%d -> %s:%d", localAddr, vnc.ExternalPort, localAddr, vnc.InternalPort)

	if wgAddr := e.wgInterface.Address(); wgAddr.HasIPv6() {
		v6 := wgAddr.IPv6
		if err := e.firewall.AddInboundDNAT(v6, firewallManager.ProtocolTCP, vnc.ExternalPort, vnc.InternalPort); err != nil {
			log.Warnf("failed to add IPv6 VNC port redirection: %v", err)
		} else {
			log.Infof("VNC port redirection: [%s]:%d -> [%s]:%d", v6, vnc.ExternalPort, v6, vnc.InternalPort)
		}
	}

	return nil
}

func (e *Engine) cleanupVNCPortRedirection() error {
	if e.firewall == nil || e.wgInterface == nil {
		return nil
	}

	localAddr := e.wgInterface.Address().IP
	if !localAddr.IsValid() {
		return errors.New("invalid local NetBird address")
	}

	if err := e.firewall.RemoveInboundDNAT(localAddr, firewallManager.ProtocolTCP, vnc.ExternalPort, vnc.InternalPort); err != nil {
		return fmt.Errorf("remove VNC port redirection: %w", err)
	}

	if wgAddr := e.wgInterface.Address(); wgAddr.HasIPv6() {
		if err := e.firewall.RemoveInboundDNAT(wgAddr.IPv6, firewallManager.ProtocolTCP, vnc.ExternalPort, vnc.InternalPort); err != nil {
			log.Debugf("failed to remove IPv6 VNC port redirection: %v", err)
		}
	}

	return nil
}

// updateVNC handles starting/stopping the VNC server based on the config flag.
func (e *Engine) updateVNC() error {
	if !e.config.ServerVNCAllowed {
		if e.vncSrv != nil {
			log.Info("VNC server disabled, stopping")
		}
		return e.stopVNCServer()
	}

	if e.config.BlockInbound {
		log.Info("VNC server disabled because inbound connections are blocked")
		return e.stopVNCServer()
	}

	if e.vncSrv != nil {
		return nil
	}

	return e.startVNCServer(nil)
}

// restartVNCListeners rebuilds the VNC server so it listens on new sockets, on
// the same terms it was started with. No-op when it is not running. See
// Engine.rebindOverlayListeners for why this is needed.
func (e *Engine) restartVNCListeners() error {
	if e.vncSrv == nil {
		return nil
	}
	// Read from the server before it goes away. A rebuilt one starts with an
	// empty authorizer, which fails closed, so without carrying the
	// authorization over every authorized peer is refused until the next
	// network map happens to bring one.
	authConfig := e.vncSrv.VNCAuth()
	if err := e.stopVNCServer(); err != nil {
		return fmt.Errorf("rebind VNC listeners: %w", err)
	}
	if err := e.startVNCServer(authConfig); err != nil {
		return fmt.Errorf("rebind VNC listeners: %w", err)
	}
	return nil
}

// startVNCServer builds and starts the VNC server. authConfig is the
// fine-grained authorization to open with, and is applied before the server
// accepts anything: a server that starts listening with an empty authorizer
// refuses the connections that arrive in the meantime. Nil leaves it as
// management has not sent one yet.
func (e *Engine) startVNCServer(authConfig *sshauth.Config) error {
	if e.wgInterface == nil {
		return errors.New("wg interface not initialized")
	}

	capturer, injector, ok := newPlatformVNC()
	if !ok {
		log.Debug("VNC server not supported on this platform")
		return nil
	}

	netbirdIP := e.wgInterface.Address().IP

	var sessionRecorder func(vncserver.SessionTick)
	if e.clientMetrics != nil {
		sessionRecorder = func(t vncserver.SessionTick) {
			e.clientMetrics.RecordVNCSessionTick(e.ctx, metrics.VNCSessionTick{
				Period:        t.Period,
				BytesOut:      t.BytesOut,
				Writes:        t.Writes,
				FBUs:          t.FBUs,
				MaxFBUBytes:   t.MaxFBUBytes,
				MaxFBURects:   t.MaxFBURects,
				MaxWriteBytes: t.MaxWriteBytes,
				WriteNanos:    t.WriteNanos,
				FBUsTracked:   t.FBUsTracked,
			})
		}
	}
	serviceMode := vncNeedsServiceMode()
	if serviceMode {
		log.Info("VNC: running as system service, enabling service mode (per-session agent proxy)")
	}
	requireApproval := e.config.DisableVNCApproval == nil || !*e.config.DisableVNCApproval

	// Left nil when there is no broker to ask, so the server's own
	// no-approver refusal runs and the client is told which of the two it hit.
	// Wrapping a nil broker still denies, because Broker.Request reports one as
	// an error, but it denies as "approval denied" and hides the real reason.
	var approver vncserver.Approver
	if e.approvalBroker != nil {
		approver = &vncApprover{broker: e.approvalBroker, statusRecorder: e.statusRecorder}
	}

	srv := vncserver.New(vncserver.Config{
		Capturer:        capturer,
		Injector:        injector,
		IdentityKey:     e.config.WgPrivateKey[:],
		ServiceMode:     serviceMode,
		SessionRecorder: sessionRecorder,
		NetstackNet:     e.wgInterface.GetNet(),
		Auth:            authConfig,
		RequireApproval: requireApproval,
		Approver:        approver,
		// Session start/stop is invisible to the peer status recorder, so push a
		// snapshot ourselves; otherwise the UI's session list goes stale until an
		// unrelated peer change happens to fire one.
		OnSessionsChanged: e.statusRecorder.NotifyStateChange,
		// Persist the X server and desktop PIDs so a daemon that dies without
		// running Stop still cleans them up on the next start; otherwise they
		// keep a display and a full desktop session alive indefinitely.
		OnVirtualProcesses: e.persistVNCProcesses,
		// Persist the per-session agents for the same reason: an agent that
		// outlives the daemon keeps the desktop's screen and input grants.
		OnAgentState: e.vncAgentPersister(),
	})

	listenAddr := netip.AddrPortFrom(netbirdIP, vnc.InternalPort)
	network := e.wgInterface.Address().Network
	if err := srv.Start(e.ctx, listenAddr, network); err != nil {
		// The server never took ownership, so nothing else will release what
		// newPlatformVNC opened: the X11 injector's display connection, the
		// uinput device, the framebuffer mapping.
		closeVNCResources(capturer, injector)
		return fmt.Errorf("start VNC server: %w", err)
	}

	if wgAddr := e.wgInterface.Address(); wgAddr.HasIPv6() {
		v6Addr := netip.AddrPortFrom(wgAddr.IPv6, vnc.InternalPort)
		if err := srv.AddListener(e.ctx, v6Addr, wgAddr.IPv6Net); err != nil {
			log.Warnf("failed to add IPv6 VNC listener: %v", err)
		}
	}

	e.vncSrv = srv

	if netstackNet := e.wgInterface.GetNet(); netstackNet != nil {
		if registrar, ok := e.firewall.(interface {
			RegisterNetstackService(protocol nftypes.Protocol, port uint16)
		}); ok {
			registrar.RegisterNetstackService(nftypes.TCP, vnc.InternalPort)
			log.Debugf("registered VNC service with netstack for TCP:%d", vnc.InternalPort)
		}
	}

	if err := e.setupVNCPortRedirection(); err != nil {
		log.Warnf("setup VNC port redirection: %v", err)
	}

	log.Info("VNC server enabled")
	return nil
}

// updateVNCServerAuth updates VNC fine-grained access control from management.
// A nil vncAuth clears all authorized users and session pubkeys so management
// can revoke access by omitting the field on the next sync.
func (e *Engine) updateVNCServerAuth(vncAuth *mgmProto.VNCAuth) {
	if e.vncSrv == nil {
		return
	}

	if vncAuth == nil {
		e.vncSrv.UpdateVNCAuth(&sshauth.Config{})
		return
	}

	protoUsers := vncAuth.GetAuthorizedUsers()
	authorizedUsers := make([]sshuserhash.UserIDHash, len(protoUsers))
	for i, hash := range protoUsers {
		if len(hash) != 16 {
			log.Warnf("invalid VNC auth hash length %d, expected 16", len(hash))
			return
		}
		authorizedUsers[i] = sshuserhash.UserIDHash(hash)
	}

	machineUsers := make(map[string][]uint32)
	for osUser, indexes := range vncAuth.GetMachineUsers() {
		machineUsers[osUser] = indexes.GetIndexes()
	}

	sessionPubKeys := make([]sshauth.SessionPubKey, 0, len(vncAuth.GetSessionPubKeys()))
	for _, pk := range vncAuth.GetSessionPubKeys() {
		pub := pk.GetPubKey()
		if len(pub) != 32 {
			log.Warnf("VNC session pubkey wrong length %d", len(pub))
			continue
		}
		hash := pk.GetUserIdHash()
		if len(hash) != 16 {
			log.Warnf("VNC session user id hash wrong length %d", len(hash))
			continue
		}
		sessionPubKeys = append(sessionPubKeys, sshauth.SessionPubKey{
			PubKey:      pub,
			UserIDHash:  sshuserhash.UserIDHash(hash),
			DisplayName: pk.GetDisplayName(),
		})
	}

	e.vncSrv.UpdateVNCAuth(&sshauth.Config{
		AuthorizedUsers: authorizedUsers,
		MachineUsers:    machineUsers,
		SessionPubKeys:  sessionPubKeys,
	})
}

// GetVNCServerStatus returns whether the VNC server is running and the list
// of active VNC sessions. The pointer is captured under syncMsgMux so a
// concurrent updateVNC/stopVNCServer cannot swap it out between the nil
// check and the ActiveSessions call.
func (e *Engine) GetVNCServerStatus() (enabled bool, sessions []vncserver.ActiveSessionInfo) {
	e.syncMsgMux.Lock()
	vncSrv := e.vncSrv
	e.syncMsgMux.Unlock()
	if vncSrv == nil {
		return false, nil
	}
	return true, vncSrv.ActiveSessions()
}

func (e *Engine) stopVNCServer() error {
	if e.vncSrv == nil {
		return nil
	}

	if err := e.cleanupVNCPortRedirection(); err != nil {
		log.Warnf("cleanup VNC port redirection: %v", err)
	}

	if e.wgInterface != nil && e.wgInterface.GetNet() != nil {
		if registrar, ok := e.firewall.(interface {
			UnregisterNetstackService(protocol nftypes.Protocol, port uint16)
		}); ok {
			registrar.UnregisterNetstackService(nftypes.TCP, vnc.InternalPort)
		}
	}

	log.Info("stopping VNC server")
	err := e.vncSrv.Stop()
	e.vncSrv = nil
	if err != nil {
		return fmt.Errorf("stop VNC server: %w", err)
	}
	return nil
}

// vncApprover adapts the generic approval.Broker for the VNC server.
type vncApprover struct {
	broker         *approval.Broker
	statusRecorder *peer.Status
}

func (a *vncApprover) Request(ctx context.Context, info vncserver.ApprovalInfo) (vncserver.ApprovalDecision, error) {
	// Resolve the source overlay IP to a peer FQDN for the prompt label.
	if info.PeerName == "" && info.SourceIP != "" && a.statusRecorder != nil {
		if state, ok := a.statusRecorder.PeerStateByIP(info.SourceIP); ok {
			info.PeerName = state.FQDN
		}
	}
	subject := fmt.Sprintf("VNC connection from %s", displayPeer(info))
	meta := map[string]string{
		"peer_name":   info.PeerName,
		"peer_pubkey": info.PeerPubKey,
		"source_ip":   info.SourceIP,
		"mode":        info.Mode,
		"username":    info.Username,
		"initiator":   info.Initiator,
	}
	d, err := a.broker.Request(ctx, approval.Prompt{
		Kind:     approval.KindVNC,
		Subject:  subject,
		Metadata: meta,
	})
	if err != nil {
		return vncserver.ApprovalDecision{}, approvalCause(err)
	}
	return vncserver.ApprovalDecision{ViewOnly: d.ViewOnly}, nil
}

// approvalCause restates a broker failure as the cause the VNC server
// classifies, so the peer that dialled learns whether the user refused or
// never answered. The broker's denial and timeout carry nothing beyond the
// sentinel, so those are returned as the server's own; the two unavailable
// cases differ in a way worth keeping, so they are wrapped.
func approvalCause(err error) error {
	switch {
	case errors.Is(err, approval.ErrDenied):
		return vncserver.ErrApprovalDenied
	case errors.Is(err, approval.ErrTimeout):
		return vncserver.ErrApprovalTimeout
	case errors.Is(err, approval.ErrNoSubscriber), errors.Is(err, approval.ErrPromptNotShown):
		return fmt.Errorf("%w: %w", vncserver.ErrApprovalUnavailable, err)
	default:
		return err
	}
}

func displayPeer(info vncserver.ApprovalInfo) string {
	if info.Initiator != "" {
		return info.Initiator
	}
	if info.PeerName != "" {
		return info.PeerName
	}
	if info.SourceIP != "" {
		return info.SourceIP
	}
	if info.PeerPubKey != "" {
		return info.PeerPubKey
	}
	return "unknown peer"
}

// registerVNCStates registers the VNC crash-recovery states with the state
// manager the engine persists through. A state that is not registered is
// refused by UpdateState, so its records would never reach the state file.
// The saved agent record is loaded too, so a later save does not overwrite
// what an earlier run could not clean up.
func registerVNCStates(stateManager *statemanager.Manager) {
	stateManager.RegisterState(&vncserver.ShutdownState{})
	stateManager.RegisterState(&vncserver.AgentState{})
	if err := stateManager.LoadState(&vncserver.AgentState{}); err != nil {
		log.Warnf("load VNC agent state: %v", err)
	}
}

// persistVNCProcesses records the live virtual-session processes in the state
// file. Best effort: a failure here costs crash recovery, not the session.
func (e *Engine) persistVNCProcesses(state *vncserver.ShutdownState) {
	if e.stateManager == nil {
		return
	}
	if err := e.stateManager.UpdateState(state); err != nil {
		log.Debugf("update VNC session state: %v", err)
	}
}

// vncAgentPersister returns the callback that persists a new VNC server's agent
// snapshots. The record held now names agents that server does not know about,
// so it is merged into every snapshot until a later start cleans it up.
func (e *Engine) vncAgentPersister() func(*vncserver.AgentState) {
	var earlier *vncserver.AgentState
	if e.stateManager != nil {
		earlier, _ = e.stateManager.GetState(&vncserver.AgentState{}).(*vncserver.AgentState)
	}
	return func(state *vncserver.AgentState) {
		state.Merge(earlier)
		e.persistVNCAgents(state)
	}
}

// persistVNCAgents writes the live per-session agents to the state file, and
// drops the record once none is left. Best effort: a failure here costs crash
// recovery, not the session.
func (e *Engine) persistVNCAgents(state *vncserver.AgentState) {
	if e.stateManager == nil {
		return
	}
	var err error
	if state.Empty() {
		err = e.stateManager.DeleteState(state)
	} else {
		err = e.stateManager.UpdateState(state)
	}
	if err != nil {
		log.Debugf("update VNC agent state: %v", err)
		return
	}
	// The periodic save is too late for a daemon killed right after a spawn.
	if err := e.stateManager.PersistState(context.Background()); err != nil {
		log.Warnf("persist VNC agent state: %v", err)
	}
}

// closeVNCResources releases a capturer and an injector that implement Close.
// Either may be a stub that holds nothing.
func closeVNCResources(capturer vncserver.ScreenCapturer, injector vncserver.InputInjector) {
	if c, ok := capturer.(interface{ Close() }); ok {
		c.Close()
	}
	if i, ok := injector.(interface{ Close() }); ok {
		i.Close()
	}
}
