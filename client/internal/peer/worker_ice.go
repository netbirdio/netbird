package peer

import (
	"context"
	"fmt"
	"math"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/netbirdio/ice/v4"
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/iface"
	"github.com/netbirdio/netbird/client/iface/udpmux"
	"github.com/netbirdio/netbird/client/internal/peer/conntype"
	icemaker "github.com/netbirdio/netbird/client/internal/peer/ice"
	"github.com/netbirdio/netbird/client/internal/portforward"
	"github.com/netbirdio/netbird/client/internal/stdnet"
	"github.com/netbirdio/netbird/route"
)

const (
	// latencySampleInterval is how often the round trip time of the selected
	// candidate pair is read. The ICE agent refreshes it on every consent
	// binding request, so sampling is cheap and needs no extra traffic.
	latencySampleInterval = 4 * time.Second

	// latencyEWMAAlpha is the weight of a new sample in the exponentially
	// weighted moving average. At latencySampleInterval this yields a time
	// constant of roughly 27 seconds: a sustained change is reflected within
	// tens of seconds, while the residual movement on a jittery path stays
	// below the switch margin that route selection applies, so noise alone
	// cannot move a route. Raising it widens that residual movement.
	latencyEWMAAlpha = 0.15

	// iceProbeInterval is the spacing of the checks ConfirmPathAlive sends on
	// the selected ICE pair, iceProbeSilence how long beyond its round trip time
	// the pair may stay silent before the path is given up, and iceSuspectWindow
	// how long the pair is watched in total. The window outlasts a remote that is
	// shutting down, which closes its relay connection first and keeps answering
	// ICE for a moment.
	iceProbeInterval = 300 * time.Millisecond
	iceProbeSilence  = 1200 * time.Millisecond
	iceSuspectWindow = 10 * time.Second

	// iceQuietProbeInterval replaces iceProbeInterval once checks go unanswered,
	// so that a few lost packets alone do not fill the silence limit.
	iceQuietProbeInterval = 100 * time.Millisecond

	// maxRecentCandidates caps the candidates held for replay.
	maxRecentCandidates = 32
)

// latencySmoothedNoiseFactor converts the spread of the raw samples into the
// spread of the smoothed value: for an exponentially weighted moving average
// with weight a, the variance of the output is a/(2-a) of the input variance.
var latencySmoothedNoiseFactor = math.Sqrt(latencyEWMAAlpha / (2 - latencyEWMAAlpha))

type ICEConnInfo struct {
	RemoteConn                 net.Conn
	RosenpassPubKey            []byte
	RosenpassAddr              string
	LocalIceCandidateType      string
	RemoteIceCandidateType     string
	RemoteIceCandidateEndpoint string
	LocalIceCandidateEndpoint  string
	Relayed                    bool
	RelayedOnLocal             bool
}

type remoteCandidate struct {
	candidate ice.Candidate
	received  time.Time
}

type WorkerICE struct {
	ctx               context.Context
	log               *log.Entry
	config            ConnConfig
	conn              *Conn
	signaler          *Signaler
	iFaceDiscover     stdnet.ExternalIFaceDiscover
	statusRecorder    *Status
	hasRelayOnLocally bool

	agent             *icemaker.ThreadSafeAgent
	agentDialerCancel context.CancelFunc
	agentConnecting   bool      // while it is true, drop all incoming offers
	lastSuccess       time.Time // with this avoid the too frequent ICE agent recreation
	// remoteSessionID represents the peer's session identifier from the latest remote offer.
	remoteSessionID ICESessionID
	// sessionID is used to track the current session ID of the ICE agent
	// increase by one when disconnecting the agent
	// with it the remote peer can discard the already deprecated offer/answer
	// Without it the remote peer may recreate a workable ICE connection
	sessionID            ICESessionID
	remoteSessionChanged bool
	muxAgent             sync.Mutex

	// probeAgent is the agent ConfirmPathAlive is watching, nil when it is not
	// running, and probeDeadline is when that run stops. Both are guarded by
	// probeMu so a hint arriving as a run ends either extends it or starts the
	// next one.
	probeMu       sync.Mutex
	probeAgent    *icemaker.ThreadSafeAgent
	probeDeadline time.Time

	// recentCandidates holds the latest remote candidates, guarded by muxAgent.
	recentCandidates []remoteCandidate

	localUfrag string
	localPwd   string

	// we record the last known state of the ICE agent to avoid duplicate on disconnected events
	lastKnownState ice.ConnectionState

	// portForwardAttempted tracks if we've already tried port forwarding this session
	portForwardAttempted bool

	// dialFunc, when non-nil, replaces agentDial in connect(). Only for tests.
	dialFunc func(ctx context.Context, agent *icemaker.ThreadSafeAgent, remoteOfferAnswer *OfferAnswer) (net.Conn, error)
}

func NewWorkerICE(ctx context.Context, log *log.Entry, config ConnConfig, conn *Conn, signaler *Signaler, ifaceDiscover stdnet.ExternalIFaceDiscover, statusRecorder *Status, hasRelayOnLocally bool) (*WorkerICE, error) {
	sessionID, err := NewICESessionID()
	if err != nil {
		return nil, err
	}

	w := &WorkerICE{
		ctx:               ctx,
		log:               log,
		config:            config,
		conn:              conn,
		signaler:          signaler,
		iFaceDiscover:     ifaceDiscover,
		statusRecorder:    statusRecorder,
		hasRelayOnLocally: hasRelayOnLocally,
		lastKnownState:    ice.ConnectionStateDisconnected,
		sessionID:         sessionID,
	}

	localUfrag, localPwd, err := icemaker.GenerateICECredentials()
	if err != nil {
		return nil, err
	}
	w.localUfrag = localUfrag
	w.localPwd = localPwd
	return w, nil
}

func (w *WorkerICE) OnNewOffer(remoteOfferAnswer *OfferAnswer) {
	w.log.Debugf("OnNewOffer for ICE, serial: %s", remoteOfferAnswer.SessionIDString())
	w.muxAgent.Lock()
	defer w.muxAgent.Unlock()

	if w.agent != nil || w.agentConnecting {
		// backward compatibility with old clients that do not send session ID
		if remoteOfferAnswer.SessionID == nil {
			w.log.Debugf("agent already exists, skipping the offer")
			return
		}
		if w.remoteSessionID == *remoteOfferAnswer.SessionID {
			w.log.Debugf("agent already exists and session ID matches, skipping the offer: %s", remoteOfferAnswer.SessionIDString())
			return
		}
		w.log.Debugf("agent already exists, recreate the connection")
		w.remoteSessionChanged = true
		w.agentDialerCancel()
		if w.agent != nil {
			if err := w.agent.Close(); err != nil {
				w.log.Warnf("failed to close ICE agent: %s", err)
			}
		}

		// Keep the ID already advertised to the remote. Answers do not get a
		// reply, so changing it here makes the next offer restart both sides.
		w.abandonNegotiation()
	}

	var preferredCandidateTypes []ice.CandidateType
	if w.hasRelayOnLocally && remoteOfferAnswer.RelaySrvAddress != "" {
		preferredCandidateTypes = icemaker.CandidateTypesP2P()
	} else {
		preferredCandidateTypes = icemaker.CandidateTypes()
	}

	if remoteOfferAnswer.SessionID != nil {
		w.log.Debugf("recreate ICE agent: %s / %s", w.sessionID, *remoteOfferAnswer.SessionID)
	}
	dialerCtx, dialerCancel := context.WithCancel(w.ctx)
	agent, sampleNow, err := w.reCreateAgent(dialerCancel, preferredCandidateTypes)
	if err != nil {
		w.log.Errorf("failed to recreate ICE Agent: %s", err)
		return
	}
	w.agent = agent
	w.agentDialerCancel = dialerCancel
	w.agentConnecting = true
	if remoteOfferAnswer.SessionID != nil {
		w.remoteSessionID = *remoteOfferAnswer.SessionID
	} else {
		w.remoteSessionID = ""
	}

	w.replayRemoteCandidates(agent, remoteOfferAnswer.received)

	// Capture the cancel func at spawn time: connect reads it from the argument
	// instead of the field, which a newer OnNewOffer may already have replaced.
	go w.connect(dialerCtx, dialerCancel, agent, sampleNow, remoteOfferAnswer)
}

// OnRemoteCandidate handles an ICE candidate provided by the remote peer.
//
// The remote can signal candidates before the offer or answer that creates or
// replaces our agent has been processed, so they are also held for replay.
func (w *WorkerICE) OnRemoteCandidate(candidate ice.Candidate, haRoutes route.HAMap, received time.Time) {
	w.muxAgent.Lock()
	defer w.muxAgent.Unlock()
	w.log.Debugf("OnRemoteCandidate from peer %s -> %s", w.config.Key, candidate.String())

	if w.ctx.Err() != nil {
		w.log.Debugf("connection is closed, ignoring the remote candidate")
		return
	}

	w.holdRemoteCandidate(candidate, received)
	if w.agent == nil {
		w.log.Debugf("no ICE agent yet, holding the remote candidate")
		return
	}
	w.addRemoteCandidate(w.agent, candidate)
}

// holdRemoteCandidate records a candidate for replay. muxAgent must be held.
func (w *WorkerICE) holdRemoteCandidate(candidate ice.Candidate, received time.Time) {
	if len(w.recentCandidates) >= maxRecentCandidates {
		w.recentCandidates = w.recentCandidates[1:]
	}
	w.recentCandidates = append(w.recentCandidates, remoteCandidate{candidate: candidate, received: received})
}

// dropRemoteCandidates releases the held candidates of a connection being closed.
func (w *WorkerICE) dropRemoteCandidates() {
	w.muxAgent.Lock()
	defer w.muxAgent.Unlock()
	w.recentCandidates = nil
}

// replayRemoteCandidates hands a new agent the candidates received since the offer
// or answer that creates it. muxAgent must be held.
//
// Older ones belong to a previous negotiation. The agent gives up on a candidate
// after a few unanswered checks and ignores it when it is signalled again, so adding
// one before the remote is ready would lose that path.
func (w *WorkerICE) replayRemoteCandidates(agent *icemaker.ThreadSafeAgent, since time.Time) {
	for _, held := range w.recentCandidates {
		if held.received.Before(since) {
			continue
		}
		w.log.Debugf("replaying remote candidate %s", held.candidate.String())
		w.addRemoteCandidate(agent, held.candidate)
	}
}

func (w *WorkerICE) addRemoteCandidate(agent *icemaker.ThreadSafeAgent, candidate ice.Candidate) {
	if err := agent.AddRemoteCandidate(candidate); err != nil {
		w.log.Errorf("error while handling remote candidate: %v", err)
		return
	}

	if !shouldAddExtraCandidate(candidate) {
		return
	}
	// sends an extra server reflexive candidate to the remote peer with our related port (usually the wireguard port)
	// this is useful when network has an existing port forwarding rule for the wireguard port and this peer
	extraSrflx, err := extraSrflxCandidate(candidate)
	if err != nil {
		w.log.Errorf("failed creating extra server reflexive candidate %s", err)
		return
	}

	if err := agent.AddRemoteCandidate(extraSrflx); err != nil {
		w.log.Errorf("error while handling remote candidate: %v", err)
	}
}

func (w *WorkerICE) GetLocalUserCredentials() (frag string, pwd string) {
	return w.localUfrag, w.localPwd
}

func (w *WorkerICE) InProgress() bool {
	w.muxAgent.Lock()
	defer w.muxAgent.Unlock()

	return w.agentConnecting
}

// ConfirmPathAlive watches the selected ICE pair for iceSuspectWindow, probing
// it and closing the agent once the remote has been silent for iceProbeSilence
// longer than the pair's round trip time. A closed agent takes the same path as
// an ICE disconnect, without waiting for the ICE disconnected timeout. A pair
// that keeps answering is left alone. It blocks until the window ends or the
// agent is closed. A call while the same agent is watched extends that window
// and returns at once. reason names what prompted the probe.
func (w *WorkerICE) ConfirmPathAlive(reason string) {
	agent, claimed := w.claimProbe()
	if agent == nil {
		w.log.Debugf("ICE probe after %s skipped: no ICE agent", reason)
		return
	}
	if !claimed {
		w.log.Debugf("ICE probe already running, extended its window for %s", reason)
		return
	}
	owned := true
	defer func() {
		if owned {
			w.stopProbe(agent)
		}
	}()

	start := time.Now()
	last := start
	var pinged time.Time

	ticker := time.NewTicker(iceQuietProbeInterval)
	defer ticker.Stop()

	for {
		quiet := time.Since(last) >= 2*iceProbeInterval
		if quiet || time.Since(pinged) >= iceProbeInterval {
			if !agent.PingSelectedPair() {
				w.log.Debugf("ICE probe after %s ended: no selected pair", reason)
				return
			}
			pinged = time.Now()
		}

		select {
		case <-w.ctx.Done():
			return
		case <-ticker.C:
		}

		// read before the receive time: a reply that lowers the round trip time
		// must not meet the silence measured before it arrived
		limit := silenceLimit(agent)

		received, ok := agent.SelectedPairLastReceived()
		if !ok {
			w.log.Debugf("ICE probe after %s ended: no selected pair", reason)
			return
		}
		if received.After(last) {
			last = received
		}
		if silence := time.Since(last); silence >= limit {
			w.closeSilentAgent(agent, reason, silence)
			return
		}
		if w.finishProbeIfExpired(agent) {
			owned = false
			w.log.Debugf("ICE path kept answering for %v after %s: keeping it", iceSuspectWindow, reason)
			return
		}
	}
}

// claimProbe records a hint for the current agent. It holds muxAgent across the
// claim so that a caller cannot claim an agent that was already replaced.
func (w *WorkerICE) claimProbe() (*icemaker.ThreadSafeAgent, bool) {
	w.muxAgent.Lock()
	defer w.muxAgent.Unlock()

	if w.agent == nil {
		return nil, false
	}
	return w.agent, w.startProbe(w.agent)
}

// startProbe records a hint and reports whether the caller has to run the probe
// for agent. A hint that finds agent already watched only pushes the deadline out.
func (w *WorkerICE) startProbe(agent *icemaker.ThreadSafeAgent) bool {
	w.probeMu.Lock()
	defer w.probeMu.Unlock()

	w.probeDeadline = time.Now().Add(iceSuspectWindow)
	if w.probeAgent == agent {
		return false
	}
	w.probeAgent = agent
	return true
}

// finishProbeIfExpired releases the probe of agent when its window is over, in
// the same critical section that accepts hints.
func (w *WorkerICE) finishProbeIfExpired(agent *icemaker.ThreadSafeAgent) bool {
	w.probeMu.Lock()
	defer w.probeMu.Unlock()

	if time.Now().Before(w.probeDeadline) {
		return false
	}
	if w.probeAgent == agent {
		w.probeAgent = nil
	}
	return true
}

func (w *WorkerICE) stopProbe(agent *icemaker.ThreadSafeAgent) {
	w.probeMu.Lock()
	defer w.probeMu.Unlock()

	if w.probeAgent == agent {
		w.probeAgent = nil
	}
}

// closeSilentAgent closes agent if it is still the current one. A newer
// negotiation may have replaced it while the probe ran.
func (w *WorkerICE) closeSilentAgent(agent *icemaker.ThreadSafeAgent, reason string, silence time.Duration) {
	w.muxAgent.Lock()
	defer w.muxAgent.Unlock()

	if w.agent != agent {
		w.log.Debugf("ICE probe after %s dropped: the ICE agent was replaced", reason)
		return
	}
	w.log.Infof("ICE path silent for %v after %s: closing it", silence.Round(time.Millisecond), reason)
	w.closeLocked()
}

func (w *WorkerICE) Close() {
	w.muxAgent.Lock()
	defer w.muxAgent.Unlock()

	w.closeLocked()
}

// closeLocked closes the ICE agent and abandons any negotiation. The caller
// holds muxAgent.
func (w *WorkerICE) closeLocked() {
	if w.agent != nil || w.agentConnecting {
		w.renewSessionID()
	}
	if w.agent != nil {
		w.agentDialerCancel()
		if err := w.agent.Close(); err != nil {
			w.log.Warnf("failed to close ICE agent: %s", err)
		}
	}
	// Unconditional: a dial goroutine racing this Close skips its own cleanup
	// (closeAgent finds a nil agent), so the flags must be dropped here too or
	// the reconnection guard reads the stale state as Connected forever.
	w.abandonNegotiation()
}

// reCreateAgent creates a new ICE agent with its callbacks registered. The
// returned channel wakes that agent's latency sampler when its selected
// candidate pair changes.
func (w *WorkerICE) reCreateAgent(dialerCancel context.CancelFunc, candidates []ice.CandidateType) (*icemaker.ThreadSafeAgent, chan struct{}, error) {
	w.portForwardAttempted = false

	agent, err := icemaker.NewAgent(w.ctx, w.iFaceDiscover, w.config.ICEConfig, candidates, w.localUfrag, w.localPwd)
	if err != nil {
		return nil, nil, fmt.Errorf("create agent: %w", err)
	}

	if err := agent.OnCandidate(w.onICECandidate); err != nil {
		return nil, nil, err
	}

	if err := agent.OnConnectionStateChange(w.onConnectionStateChange(agent, dialerCancel)); err != nil {
		return nil, nil, err
	}

	// one channel per agent, so the sampler of a replaced agent cannot take a
	// wakeup meant for the new one
	sampleNow := make(chan struct{}, 1)
	if err := agent.OnSelectedCandidatePairChange(w.onICESelectedCandidatePair(sampleNow)); err != nil {
		return nil, nil, err
	}

	return agent, sampleNow, nil
}

func (w *WorkerICE) SessionID() ICESessionID {
	w.muxAgent.Lock()
	defer w.muxAgent.Unlock()

	return w.sessionID
}

// will block until connection succeeded
// but it won't release if ICE Agent went into Disconnected or Failed state,
// so we have to cancel it with the provided context once agent detected a broken connection
func (w *WorkerICE) connect(ctx context.Context, dialerCancel context.CancelFunc, agent *icemaker.ThreadSafeAgent, sampleNow <-chan struct{}, remoteOfferAnswer *OfferAnswer) {
	w.log.Debugf("gather candidates")
	if err := agent.GatherCandidates(); err != nil {
		w.log.Warnf("failed to gather candidates: %s", err)
		w.closeAgent(agent, dialerCancel)
		return
	}

	w.log.Debugf("agent dial")
	dial := func(ctx context.Context, agent *icemaker.ThreadSafeAgent, remoteOfferAnswer *OfferAnswer) (net.Conn, error) {
		return w.agentDial(ctx, agent, remoteOfferAnswer)
	}
	if w.dialFunc != nil {
		dial = w.dialFunc
	}
	remoteConn, err := dial(ctx, agent, remoteOfferAnswer)
	if err != nil {
		w.log.Debugf("failed to dial the remote peer: %s", err)
		w.closeAgent(agent, dialerCancel)
		return
	}
	w.log.Debugf("agent dial succeeded")

	// A newer negotiation may have replaced our agent while agentDial was
	// blocked. Drop the dead connection before running pair retrieval, port
	// punching or candidate work against a closed agent. The commit-point
	// check below still guards a replacement arriving after this point.
	w.muxAgent.Lock()
	stale := w.agent != agent
	w.muxAgent.Unlock()
	if stale {
		if err := remoteConn.Close(); err != nil {
			w.log.Warnf("failed to close stale ICE connection: %s", err)
		}
		w.log.Warnf("discarding connection from a stale ICE negotiation")
		return
	}

	pair, err := agent.GetSelectedCandidatePair()
	if err != nil {
		w.closeAgent(agent, dialerCancel)
		return
	}
	if pair == nil {
		w.log.Warnf("selected candidate pair is nil, cannot proceed")
		w.closeAgent(agent, dialerCancel)
		return
	}

	if !isRelayCandidate(pair.Local) {
		// dynamically set remote WireGuard port if other side specified a different one from the default one
		remoteWgPort := iface.DefaultWgPort
		if remoteOfferAnswer.WgListenPort != 0 {
			remoteWgPort = remoteOfferAnswer.WgListenPort
		}

		// To support old version's with direct mode we attempt to punch an additional role with the remote WireGuard port
		go w.punchRemoteWGPort(pair, remoteWgPort)
	}

	ci := ICEConnInfo{
		RemoteConn:                 remoteConn,
		RosenpassPubKey:            remoteOfferAnswer.RosenpassPubKey,
		RosenpassAddr:              remoteOfferAnswer.RosenpassAddr,
		LocalIceCandidateType:      pair.Local.Type().String(),
		RemoteIceCandidateType:     pair.Remote.Type().String(),
		LocalIceCandidateEndpoint:  net.JoinHostPort(pair.Local.Address(), strconv.Itoa(pair.Local.Port())),
		RemoteIceCandidateEndpoint: net.JoinHostPort(pair.Remote.Address(), strconv.Itoa(pair.Remote.Port())),
		Relayed:                    isRelayed(pair),
		RelayedOnLocal:             isRelayCandidate(pair.Local),
	}
	w.log.Debugf("on ICE conn is ready to use")

	w.log.Infof("connection succeeded with offer session: %s", remoteOfferAnswer.SessionIDString())
	w.muxAgent.Lock()
	// Authoritative ownership guard: a negotiation that lost w.agent to a newer
	// one between the post-dial check and the commit must not clear agentConnecting,
	// record lastSuccess or report the connection, so the state commit has to be
	// atomic with the check.
	if w.agent != agent {
		w.muxAgent.Unlock()
		if err := remoteConn.Close(); err != nil {
			w.log.Warnf("failed to close stale ICE connection: %s", err)
		}
		w.log.Warnf("discarding connection from a stale ICE negotiation")
		return
	}
	w.agentConnecting = false
	w.lastSuccess = time.Now()
	w.muxAgent.Unlock()

	// ctx is the agent's dialer context, so sampling stops when the agent is closed
	go w.sampleLatency(ctx, agent, sampleNow)

	// todo: the potential problem is a race between the onConnectionStateChange
	// and the delivery below: after this unlock, a newer offer can replace
	// w.agent before onICEConnectionIsReady runs, delivering this (now stale)
	// connection. The newer negotiation overwrites it with its own delivery,
	// so the window only ever downgrades an endpoint transiently.
	w.conn.onICEConnectionIsReady(selectedPriority(pair), ci)
}

func (w *WorkerICE) closeAgent(agent *icemaker.ThreadSafeAgent, cancel context.CancelFunc) bool {
	cancel()
	if err := agent.Close(); err != nil {
		w.log.Warnf("failed to close ICE agent: %s", err)
	}

	w.muxAgent.Lock()
	defer w.muxAgent.Unlock()

	sessionChanged := w.remoteSessionChanged
	w.remoteSessionChanged = false

	// Only the owner of the current session may reset its state: a stale dial
	// goroutine waking after a newer attempt must not clobber it.
	if w.agent == agent {
		w.renewSessionID()
		w.abandonNegotiation()
	}
	return sessionChanged
}

// renewSessionID starts a new local session, so the remote treats our next offer
// or answer as a restart. Caller holds muxAgent.
func (w *WorkerICE) renewSessionID() {
	sessionID, err := NewICESessionID()
	if err != nil {
		w.log.Errorf("failed to create new session ID: %s", err)
		return
	}
	w.sessionID = sessionID
}

// abandonNegotiation drops all recorded ICE session state so the worker treats the
// next offer as a fresh start instead of a duplicate of a dead negotiation. The
// agent and agentConnecting flags must change together: leaving one stale wedges
// the reconnection guard into reporting Connected forever. It neither cancels an
// in-flight dial nor closes an agent — callers dispose of those themselves first,
// so a stale goroutine can never cancel another session's dial through this path.
// Caller must hold muxAgent.
func (w *WorkerICE) abandonNegotiation() {
	w.agent = nil
	w.agentConnecting = false
	w.remoteSessionID = ""
}

func (w *WorkerICE) punchRemoteWGPort(pair *ice.CandidatePair, remoteWgPort int) {
	// wait local endpoint configuration
	time.Sleep(time.Second)
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(pair.Remote.Address(), strconv.Itoa(remoteWgPort)))
	if err != nil {
		w.log.Warnf("got an error while resolving the udp address, err: %s", err)
		return
	}

	mux, ok := w.config.ICEConfig.UDPMuxSrflx.(*udpmux.UniversalUDPMuxDefault)
	if !ok {
		w.log.Warn("invalid udp mux conversion")
		return
	}
	_, err = mux.GetSharedConn().WriteTo([]byte{0x6e, 0x62}, addr)
	if err != nil {
		w.log.Warnf("got an error while sending the punch packet, err: %s", err)
	}
}

// onICECandidate is a callback attached to an ICE Agent to receive new local connection candidates
// and then signals them to the remote peer
func (w *WorkerICE) onICECandidate(candidate ice.Candidate) {
	// nil means candidate gathering has been ended
	if candidate == nil {
		return
	}

	// TODO: reported port is incorrect for CandidateTypeHost, makes understanding ICE use via logs confusing as port is ignored
	w.log.Debugf("discovered local candidate %s", candidate.String())
	go func() {
		err := w.signaler.SignalICECandidate(candidate, w.config.Key)
		if err != nil {
			w.log.Errorf("failed signaling candidate to the remote peer %s %s", w.config.Key, err)
		}
	}()

	if candidate.Type() == ice.CandidateTypeServerReflexive {
		w.injectPortForwardedCandidate(candidate)
	}
}

// injectPortForwardedCandidate signals an additional candidate using the pre-created port mapping.
func (w *WorkerICE) injectPortForwardedCandidate(srflxCandidate ice.Candidate) {
	pfManager := w.conn.portForwardManager
	if pfManager == nil {
		return
	}

	mapping := pfManager.GetMapping()
	if mapping == nil {
		return
	}

	// A forwarded candidate only makes sense for an IPv4 mapping, which
	// translates a port on the gateway's address. An IPv6 pinhole translates
	// nothing: it unblocks the address ICE already gathers as a host candidate,
	// so there is no second address to advertise. Injecting one here would also
	// paste an IPv6 address onto whichever server-reflexive candidate arrived
	// first, which is usually IPv4.
	if mapping.ExternalIP != nil && mapping.ExternalIP.To4() == nil {
		w.log.Debugf("skipping port-forwarded candidate: %s mapping is IPv6-only", mapping.NATType)
		return
	}

	w.muxAgent.Lock()
	if w.portForwardAttempted {
		w.muxAgent.Unlock()
		return
	}
	w.portForwardAttempted = true
	w.muxAgent.Unlock()

	forwardedCandidate, err := w.createForwardedCandidate(srflxCandidate, mapping)
	if err != nil {
		w.log.Warnf("create forwarded candidate: %v", err)
		return
	}

	w.log.Debugf("injecting port-forwarded candidate: %s (mapping: %d -> %d via %s, priority: %d)",
		forwardedCandidate.String(), mapping.InternalPort, mapping.ExternalPort, mapping.NATType, forwardedCandidate.Priority())

	go func() {
		if err := w.signaler.SignalICECandidate(forwardedCandidate, w.config.Key); err != nil {
			w.log.Errorf("signal port-forwarded candidate: %v", err)
		}
	}()
}

// createForwardedCandidate creates a new server reflexive candidate with the forwarded port.
// It uses the NAT gateway's external IP with the forwarded port.
func (w *WorkerICE) createForwardedCandidate(srflxCandidate ice.Candidate, mapping *portforward.Mapping) (ice.Candidate, error) {
	var externalIP string
	if mapping.ExternalIP != nil && !mapping.ExternalIP.IsUnspecified() {
		externalIP = mapping.ExternalIP.String()
	} else {
		// Fallback to STUN-discovered address if NAT didn't provide external IP
		externalIP = srflxCandidate.Address()
	}

	// Per RFC 8445, the related address for srflx is the base (host candidate address).
	// If the original srflx has unspecified related address, use its own address as base.
	relAddr := srflxCandidate.RelatedAddress().Address
	if relAddr == "" || relAddr == "0.0.0.0" || relAddr == "::" {
		relAddr = srflxCandidate.Address()
	}

	// Arbitrary +1000 boost on top of RFC 8445 priority to favor port-forwarded candidates
	// over regular srflx during ICE connectivity checks.
	priority := srflxCandidate.Priority() + 1000

	candidate, err := ice.NewCandidateServerReflexive(&ice.CandidateServerReflexiveConfig{
		Network:   srflxCandidate.NetworkType().String(),
		Address:   externalIP,
		Port:      int(mapping.ExternalPort),
		Component: srflxCandidate.Component(),
		Priority:  priority,
		RelAddr:   relAddr,
		RelPort:   int(mapping.InternalPort),
	})
	if err != nil {
		return nil, fmt.Errorf("create candidate: %w", err)
	}

	for _, e := range srflxCandidate.Extensions() {
		if e.Key == ice.ExtensionKeyCandidateID {
			e.Value = srflxCandidate.ID()
		}
		if err := candidate.AddExtension(e); err != nil {
			return nil, fmt.Errorf("add extension: %w", err)
		}
	}

	return candidate, nil
}

func (w *WorkerICE) onICESelectedCandidatePair(sampleNow chan<- struct{}) func(c1, c2 ice.Candidate) {
	return func(c1, c2 ice.Candidate) {
		w.log.Debugf("selected candidate pair [local <-> remote] -> [%s <-> %s], peer %s", c1.String(), c2.String(),
			w.config.Key)

		// refresh the recorded latency right away: it still describes the previous
		// path, and route selection may run before the next sampling tick
		select {
		case sampleNow <- struct{}{}:
		default:
		}
	}
}

// sampleLatency records the smoothed round trip time of the agent's selected
// candidate pair until the agent is closed. Route selection compares the
// recorded latencies of high availability peers, so it has to keep following
// the path instead of freezing at the value observed when the pair was chosen.
func (w *WorkerICE) sampleLatency(ctx context.Context, agent *icemaker.ThreadSafeAgent, sampleNow <-chan struct{}) {
	var sampler latencySampler

	ticker := time.NewTicker(latencySampleInterval)
	defer ticker.Stop()

	for {
		w.updateLatency(ctx, agent, &sampler)

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-sampleNow:
		}
	}
}

func (w *WorkerICE) updateLatency(ctx context.Context, agent *icemaker.ThreadSafeAgent, sampler *latencySampler) {
	pairStat, ok := agent.GetSelectedCandidatePairStats()
	if !ok {
		w.log.Debugf("failed to get selected candidate pair stats")
		return
	}

	sample := sampler.observe(pairStat)
	if sample.Latency <= 0 {
		return
	}

	// the agent may have been closed while sampling, and its connection's
	// latency cleared: a late sample must not bring the stale value back
	if ctx.Err() != nil {
		return
	}

	if err := w.statusRecorder.UpdateLatency(w.config.Key, sample); err != nil {
		w.log.Debugf("failed to update latency for peer: %s", err)
	}
}

func (w *WorkerICE) logSuccessfulPaths(agent *icemaker.ThreadSafeAgent) {
	sessionID := w.SessionID()
	stats := agent.GetCandidatePairsStats()
	localCandidates, _ := agent.GetLocalCandidates()
	remoteCandidates, _ := agent.GetRemoteCandidates()

	localMap := make(map[string]ice.Candidate)
	for _, c := range localCandidates {
		localMap[c.ID()] = c
	}
	remoteMap := make(map[string]ice.Candidate)
	for _, c := range remoteCandidates {
		remoteMap[c.ID()] = c
	}

	for _, stat := range stats {
		if stat.State == ice.CandidatePairStateSucceeded {
			local, lok := localMap[stat.LocalCandidateID]
			remote, rok := remoteMap[stat.RemoteCandidateID]
			if !lok || !rok {
				continue
			}
			w.log.Debugf("successful ICE path %s: [%s %s %s:%d] <-> [%s %s %s:%d] rtt=%.3fms",
				sessionID,
				local.NetworkType(), local.Type(), local.Address(), local.Port(),
				remote.NetworkType(), remote.Type(), remote.Address(), remote.Port(),
				stat.CurrentRoundTripTime*1000)
		}
	}
}

func (w *WorkerICE) onConnectionStateChange(agent *icemaker.ThreadSafeAgent, dialerCancel context.CancelFunc) func(ice.ConnectionState) {
	return func(state ice.ConnectionState) {
		w.log.Debugf("ICE ConnectionState has changed to %s", state.String())
		switch state {
		case ice.ConnectionStateConnected:
			w.lastKnownState = ice.ConnectionStateConnected
			w.logSuccessfulPaths(agent)
			return
		case ice.ConnectionStateFailed, ice.ConnectionStateDisconnected, ice.ConnectionStateClosed:
			// ice.ConnectionStateClosed happens when we recreate the agent. The P2P to relay switch requires
			// notifying conn.onICEStateDisconnected so it can update the currently used priority.

			sessionChanged := w.closeAgent(agent, dialerCancel)

			if w.lastKnownState == ice.ConnectionStateConnected {
				w.lastKnownState = ice.ConnectionStateDisconnected
				w.conn.onICEStateDisconnected(sessionChanged)
			}
		default:
			return
		}
	}
}

func (w *WorkerICE) agentDial(ctx context.Context, agent *icemaker.ThreadSafeAgent, remoteOfferAnswer *OfferAnswer) (*ice.Conn, error) {
	if isController(w.config) {
		return agent.Dial(ctx, remoteOfferAnswer.IceCredentials.UFrag, remoteOfferAnswer.IceCredentials.Pwd)
	} else {
		return agent.Accept(ctx, remoteOfferAnswer.IceCredentials.UFrag, remoteOfferAnswer.IceCredentials.Pwd)
	}
}

// latencySampler smooths the round trip time samples of a single ICE agent and
// tracks how much they scatter, so consumers can tell a real difference between
// two paths from the noise of a jittery one.
type latencySampler struct {
	smoothed  time.Duration
	deviation time.Duration
	localID   string
	remoteID  string
}

// observe folds a candidate pair stat into the moving average and returns the
// smoothed latency with the uncertainty of that estimate. A different candidate
// pair starts over: the path changed, so the previous samples describe a route
// that no longer carries the traffic.
func (s *latencySampler) observe(stat ice.CandidatePairStats) LatencySample {
	rtt := time.Duration(stat.CurrentRoundTripTime * float64(time.Second))
	if rtt <= 0 {
		return LatencySample{}
	}

	if s.smoothed <= 0 || s.localID != stat.LocalCandidateID || s.remoteID != stat.RemoteCandidateID {
		s.localID = stat.LocalCandidateID
		s.remoteID = stat.RemoteCandidateID
		s.smoothed = rtt
		// A fresh path is described by a single raw sample, which is exactly
		// when the estimate deserves the least trust: a lucky outlier reported
		// with no uncertainty could move a route on its own. Seed the deviation
		// at half the observed value so the reported noise stays conservative
		// until real samples accumulate, and keep a larger deviation carried
		// over from the previous path, since the link's jitter usually outlives
		// a candidate pair change.
		if seed := rtt / 2; s.deviation < seed {
			s.deviation = seed
		}
		return s.sample()
	}

	// mean absolute deviation of the samples around the average, the same
	// estimator TCP keeps next to its smoothed round trip time
	delta := absDuration(rtt - s.smoothed)
	s.deviation = time.Duration(latencyEWMAAlpha*float64(delta) + (1-latencyEWMAAlpha)*float64(s.deviation))
	s.smoothed = time.Duration(latencyEWMAAlpha*float64(rtt) + (1-latencyEWMAAlpha)*float64(s.smoothed))

	return s.sample()
}

func (s *latencySampler) sample() LatencySample {
	return LatencySample{
		Latency: s.smoothed,
		Noise:   time.Duration(latencySmoothedNoiseFactor * float64(s.deviation)),
	}
}

// silenceLimit is how long the selected pair of agent may stay silent while
// probed before it counts as dead. It never exceeds iceSuspectWindow, past
// which no probe would be left to act on it.
func silenceLimit(agent *icemaker.ThreadSafeAgent) time.Duration {
	stat, ok := agent.GetSelectedCandidatePairStats()
	if !ok {
		return iceProbeSilence
	}
	rtt := time.Duration(stat.CurrentRoundTripTime * float64(time.Second))
	return min(iceProbeSilence+rtt, iceSuspectWindow)
}

func shouldAddExtraCandidate(candidate ice.Candidate) bool {
	if candidate.Type() != ice.CandidateTypeServerReflexive {
		return false
	}

	if candidate.Port() == candidate.RelatedAddress().Port {
		return false
	}

	// in the older version when we didn't set candidate ID extension the remote peer sent the extra candidates
	// in newer version we generate locally the extra candidate
	if _, ok := candidate.GetExtension(ice.ExtensionKeyCandidateID); !ok {
		return false
	}
	return true
}

func extraSrflxCandidate(candidate ice.Candidate) (*ice.CandidateServerReflexive, error) {
	relatedAdd := candidate.RelatedAddress()
	ec, err := ice.NewCandidateServerReflexive(&ice.CandidateServerReflexiveConfig{
		Network:   candidate.NetworkType().String(),
		Address:   candidate.Address(),
		Port:      relatedAdd.Port,
		Component: candidate.Component(),
		RelAddr:   relatedAdd.Address,
		RelPort:   relatedAdd.Port,
	})
	if err != nil {
		return nil, err
	}

	for _, e := range candidate.Extensions() {
		// overwrite the original candidate ID with the new one to avoid candidate duplication
		if e.Key == ice.ExtensionKeyCandidateID {
			e.Value = candidate.ID()
		}
		if err := ec.AddExtension(e); err != nil {
			return nil, err
		}
	}

	return ec, nil
}

func isRelayCandidate(candidate ice.Candidate) bool {
	return candidate.Type() == ice.CandidateTypeRelay
}

func isRelayed(pair *ice.CandidatePair) bool {
	if pair.Local.Type() == ice.CandidateTypeRelay || pair.Remote.Type() == ice.CandidateTypeRelay {
		return true
	}
	return false
}

func selectedPriority(pair *ice.CandidatePair) conntype.ConnPriority {
	if isRelayed(pair) {
		return conntype.ICETurn
	} else {
		return conntype.ICEP2P
	}
}
