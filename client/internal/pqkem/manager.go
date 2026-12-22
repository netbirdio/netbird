package pqkem

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"
)

const (
	// DefaultRetryInterval is how often the initiator retransmits its outstanding
	// data-path offer while awaiting the answer.
	DefaultRetryInterval = 2 * time.Second
	// DefaultMaxRetries is how many times the initiator retransmits its outstanding
	// offer while awaiting the answer. Failure is declared on the tick after the last
	// retransmit, so the convergence deadline is (MaxRetries+1) * RetryInterval.
	DefaultMaxRetries = 10
	// DefaultMaxRekeyFailures is how many consecutive rekey (non-initial) failures
	// are tolerated before OnRekeyFailed. The initial exchange fails immediately.
	DefaultMaxRekeyFailures = 3

	// rotationActivityWindow gates rotation on recent real-data activity: a rekey
	// clocks a rotation only if the peer exchanged user data within this window. It
	// must stay shorter than the data path's rekey interval (WireGuard
	// REKEY_AFTER_TIME ~120s) so the rotation's own traffic — which itself renews the
	// activity signal — ages out before the next rekey, letting an idle tunnel stop
	// rotating instead of self-sustaining.
	//
	// INVARIANT: rotationActivityWindow < the gap between OnDataPathRekeyed calls. That
	// gap converges to the WireGuard rehandshake interval (REKEY_AFTER_TIME 120s). Setting
	// rotationActivityWindow to a value higher than 120s will make the rotation
	// self-sustain (preventing going back to idle). Margin here is ~30s.
	rotationActivityWindow = 90 * time.Second
)

// LocalID and RemoteID are peer identity keys (e.g. WireGuard public keys). They are
// distinct types so the local and a remote identity cannot be mixed up.
type (
	LocalID  string
	RemoteID string
)

// Transport is the data-path socket the Manager drives (the analogue of
// go-rosenpass's Conn). It is a dumb mover of bytes to/from endpoints: the Manager
// owns the remoteID<->endpoint routing and hands the transport a resolved endpoint
// to Send, and reverse-resolves the source of each inbound datagram. Its lifecycle
// belongs to the Manager (Run at Start, Close at Stop).
type Transport interface {
	// Send delivers msg to the given data-path endpoint.
	Send(endpoint netip.AddrPort, msg []byte) error
	// LocalPort is the bound local UDP port, announced to peers so they know where
	// to send data-path messages.
	LocalPort() int
	// Run starts delivering inbound datagrams as (source endpoint, msg) to onInbound
	// and returns immediately; it runs until Close.
	Run(onInbound func(src netip.AddrPort, msg []byte))
	// Close stops delivery, drains any in-flight onInbound callback, and releases the
	// socket, so no callback is still running when Close returns.
	Close() error
}

// exchangeState is the single source of truth for an exchange's role and phase.
type exchangeState uint8

const (
	stateReserved       exchangeState = iota // responder: deriving the answer
	stateAwaitingAnswer                      // initiator: offer sent, awaiting the answer
	stateFinishing                           // initiator: answer in, deriving the PSK (not yet committed)
	stateAwaitingRekey                       // initiator: PSK derived+set, awaiting OnDataPathRekeyed to chain the next offer
	stateAwaitingAck                         // responder: answer sent, awaiting the next offer that acks this exchange
)

// exchangeCtl holds all state for one in-flight exchange with a peer, under the
// Manager's single lock. state drives every decision. lastSent is the current
// data-path retransmit payload (the offer, for the initiator). initiator is the
// ephemeral handle used at Finish. viaSignal records that the offer went to the host
// for the signalling channel, so the loop does not retransmit it on the data path.
// Only the initiator runs a retransmit loop, so only it sets cancel.
type exchangeCtl struct {
	id        ExchangeID
	state     exchangeState
	gen       uint64 // local, per-peer monotonic generation; lets the host reject a stale PSK apply
	cancel    context.CancelFunc
	lastSent  []byte
	initiator *Initiator
	viaSignal bool
	acks      ExchangeID // exchange this one acknowledges; zero for a bootstrap
	previous  []byte     // initiator: PSK of the acknowledged exchange, chained into a rotation
}

// Manager is the stateful orchestrator — the analogue of go-rosenpass's Server. It
// drives the X25519 + ML-KEM-1024 exchange, owns the peer endpoint routing and the data-path
// transport, and surfaces the derived PSK and convergence to the host via
// CallbackHandler. It is event-driven: the bootstrap is triggered by the host
// (SignalOffer) and each rotation is clocked by OnDataPathRekeyed. The cryptography is
// the pure kem.go primitives; all state lives here under one lock.
type Manager struct {
	localID   LocalID
	cbHandler CallbackHandler
	logger    *slog.Logger
	secret    []byte // optional pre-shared secret bound into every derivation; immutable

	retryInterval    time.Duration
	maxRetries       int
	maxRekeyFailures int

	rootCtx    context.Context
	rootCancel context.CancelFunc

	mu          sync.Mutex
	transport   Transport
	exchanges   map[RemoteID]*exchangeCtl   // in-flight exchange per peer
	established map[RemoteID]bool           // peer has completed at least one exchange
	failures    map[RemoteID]int            // consecutive rekey failures per peer
	psks        map[RemoteID]PSK            // latest derived PSK per peer (pulled at WG peer-config time)
	prevPSKs    map[RemoteID]PSK            // PSK before the latest commit; still authenticates data-path messages sealed under it
	capable     map[RemoteID]bool           // peer runs the KEM (advertised a PQ port); false = known non-capable
	peerAddrs   map[RemoteID]netip.AddrPort // remoteID -> data-path endpoint (send routing)
	peersByAddr map[netip.AddrPort]RemoteID // reverse: source endpoint -> remoteID (inbound)
	genCounter  map[RemoteID]uint64         // per-peer monotonic exchange generation
	wait        sync.WaitGroup
}

// nextGenLocked returns the next monotonic generation for a peer's exchange. Assumes
// m.mu is held. Because exchanges for a given peer are created under the lock in order,
// a later exchange always carries a higher generation, so the host can drop a PSK apply
// that arrives out of order (generation <= the one it already applied).
func (m *Manager) nextGenLocked(remoteID RemoteID) uint64 {
	m.genCounter[remoteID]++
	return m.genCounter[remoteID]
}

// Option configures a Manager at construction.
type Option func(*Manager)

// WithPresharedSecret binds every derived PSK, bootstrap and rotation alike, to a secret
// both peers must already share. A peer with a different secret, or none, derives a
// different PSK, so the consumer's channel fails closed instead of bypassing the secret.
// An empty secret is the same as no option.
func WithPresharedSecret(secret []byte) Option {
	return func(m *Manager) {
		m.secret = append([]byte(nil), secret...)
	}
}

// NewManager builds a manager for the local peer identified by its peer identity key
// (used for the deterministic initiator role and the identity binding). A nil logger
// falls back to slog.Default(). Install the data-path transport with Start.
func NewManager(localID LocalID, h CallbackHandler, logger *slog.Logger, opts ...Option) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{
		localID:          localID,
		cbHandler:        h,
		logger:           logger,
		retryInterval:    DefaultRetryInterval,
		maxRetries:       DefaultMaxRetries,
		maxRekeyFailures: DefaultMaxRekeyFailures,
		rootCtx:          ctx,
		rootCancel:       cancel,
		exchanges:        make(map[RemoteID]*exchangeCtl),
		established:      make(map[RemoteID]bool),
		failures:         make(map[RemoteID]int),
		psks:             make(map[RemoteID]PSK),
		prevPSKs:         make(map[RemoteID]PSK),
		capable:          make(map[RemoteID]bool),
		peerAddrs:        make(map[RemoteID]netip.AddrPort),
		peersByAddr:      make(map[netip.AddrPort]RemoteID),
		genCounter:       make(map[RemoteID]uint64),
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// Start installs the data-path transport and begins its inbound delivery. The Manager
// owns it from here; Stop closes it.
func (m *Manager) Start(t Transport) {
	m.mu.Lock()
	m.transport = t
	m.mu.Unlock()
	if t != nil {
		t.Run(m.onDataPathInbound)
	}
}

// LocalPort is the data-path transport's bound UDP port (0 if no transport), to be
// announced to peers.
func (m *Manager) LocalPort() int {
	m.mu.Lock()
	t := m.transport
	m.mu.Unlock()
	if t == nil {
		return 0
	}
	return t.LocalPort()
}

// IsInitiator reports whether the local peer drives the exchange for this remote
// peer. Roles are deterministic (lexicographic identity-key compare) so exactly one
// side initiates, mirroring how Rosenpass picks its handshake initiator.
func (m *Manager) IsInitiator(remoteID RemoteID) bool {
	return string(m.localID) > string(remoteID)
}

// PSK returns the latest PSK derived for the peer, for the host to program at WG
// peer-config time (the pull path). ok is false until an exchange has derived one.
func (m *Manager) PSK(remoteID RemoteID) (PSK, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	psk, ok := m.psks[remoteID]
	return psk, ok
}

// beginCall registers an in-flight host-driven signalling call in the wait group so Stop
// drains it before clearing state, and refuses once the manager is stopping. It mirrors
// startExchangeLocked's guard: rootCancel runs under m.mu before Stop's Wait, and this
// Adds under the same lock after checking rootCtx, so no Add can race the Wait. The caller
// must defer m.wait.Done() when this returns true.
func (m *Manager) beginCall() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rootCtx.Err() != nil {
		return false
	}
	m.wait.Add(1)
	return true
}

// trace logs at LevelTrace, the verbose per-exchange lifecycle level gated by
// NB_PQ_MLKEM_LOG_LEVEL=trace.
func (m *Manager) trace(msg string, args ...any) {
	m.logger.Log(context.Background(), LevelTrace, msg, args...)
}

// debug logs at LevelDebug — visible at the default field log level. Reserved for the
// pivotal exchange events (an offer going out, a PSK converging) tagged with the four
// dimensions that tell them apart: msg (offer/answer), role (initiator/responder), via
// (signal/data-path), and kind (bootstrap for a new connection vs rotation for a rekey).
func (m *Manager) debug(msg string, args ...any) {
	m.logger.Log(context.Background(), slog.LevelDebug, msg, args...)
}

// AddPeer registers where a peer's data-path messages are sent and received: its
// overlay endpoint (IP:port). This is pure routing and says nothing about capability —
// PQ capability is decided solely from the peer's KEM payload (see processOffer /
// processAnswer / MarkNonCapable), never from an endpoint or port.
func (m *Manager) AddPeer(remoteID RemoteID, endpoint netip.AddrPort) {
	if !endpoint.IsValid() {
		return
	}
	m.mu.Lock()
	if old, ok := m.peerAddrs[remoteID]; ok {
		delete(m.peersByAddr, old)
	}
	m.peerAddrs[remoteID] = endpoint
	m.peersByAddr[endpoint] = remoteID
	m.mu.Unlock()
}

// MarkNonCapable records that a peer does not run the KEM: its signalling message
// carried no KEM where one was due. Any in-flight exchange is cancelled and further
// offers are suppressed (see SignalOffer), so a non-PQ peer never drives the
// rekey-recovery storm. Every failure path sends an error marker instead of an empty
// payload, so for a peer we hold a PSK with this is a downgrade: it restarted without the
// KEM and lost the PSK. Ours is dropped too, and downgraded reports it, so the host stops
// programming a key the peer no longer has.
func (m *Manager) MarkNonCapable(remoteID RemoteID) (downgraded bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, downgraded = m.psks[remoteID]
	if prev, ok := m.capable[remoteID]; ok && !prev && !downgraded {
		return false // already known non-capable, nothing to do
	}
	m.resetPeerLocked(remoteID)
	m.capable[remoteID] = false
	if downgraded {
		m.debug("pqkem: peer stopped running the KEM, dropping its PSK", "peer", remoteID)
		return true
	}
	m.trace("pqkem: peer advertises no PQ service — treating as non-capable, no KEM attempted", "peer", remoteID)
	return false
}

// ClearNonCapable forgets that a peer was found non-capable, so the next signalling round
// offers it the KEM again. The host calls it when the peer announces a PQ port: the peer
// runs the KEM now, though only its next payload proves it.
func (m *Manager) ClearNonCapable(remoteID RemoteID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if capable, ok := m.capable[remoteID]; ok && !capable {
		delete(m.capable, remoteID)
	}
}

// RemovePeer stops any in-flight exchange for a peer and drops its state and routing.
func (m *Manager) RemovePeer(remoteID RemoteID) {
	m.mu.Lock()
	m.resetPeerLocked(remoteID)
	if ep, ok := m.peerAddrs[remoteID]; ok {
		delete(m.peersByAddr, ep)
		delete(m.peerAddrs, remoteID)
	}
	m.mu.Unlock()
}

// resetPeerLocked cancels the peer's in-flight exchange and drops its keys and
// capability, leaving its routing in place. Generations keep counting, so the host never
// takes a later key for a stale one. Assumes m.mu is held.
func (m *Manager) resetPeerLocked(remoteID RemoteID) {
	if ex, ok := m.exchanges[remoteID]; ok {
		if ex.cancel != nil {
			ex.cancel()
		}
		delete(m.exchanges, remoteID)
	}
	delete(m.established, remoteID)
	delete(m.failures, remoteID)
	delete(m.psks, remoteID)
	delete(m.prevPSKs, remoteID)
	delete(m.capable, remoteID)
}

// dropExchangeLocked removes the peer's in-flight exchange and releases its context, which
// stays registered with the manager's root context until cancelled. Responder exchanges
// own no context. Assumes m.mu is held.
func (m *Manager) dropExchangeLocked(remoteID RemoteID, ex *exchangeCtl) {
	if ex.cancel != nil {
		ex.cancel()
	}
	delete(m.exchanges, remoteID)
}

// dropFailedExchangeLocked drops the peer's exchange id after it failed and reports
// whether it was still the current one. It returns false once a newer exchange has
// replaced it, or it was dropped already; the failure then says nothing about the exchange
// in flight and must not count against the peer or trigger recovery. Assumes m.mu is held.
func (m *Manager) dropFailedExchangeLocked(remoteID RemoteID, id ExchangeID) bool {
	ex := m.exchanges[remoteID]
	if ex == nil || ex.id != id {
		return false
	}
	m.dropExchangeLocked(remoteID, ex)
	return true
}

// Stop cancels all in-flight exchanges, closes the transport, and waits for the
// exchange goroutines to exit.
func (m *Manager) Stop() {
	// Cancel the root context under the lock, before Wait: startExchangeLocked checks
	// rootCtx.Err() under the same lock before it Adds to the wait group, so once Stop
	// has cancelled here no new Add can race Wait.
	m.mu.Lock()
	m.rootCancel()
	t := m.transport
	m.transport = nil
	m.mu.Unlock()

	// Close and drain the data-path receive loop BEFORE clearing peer state: Close waits
	// for any in-flight onInbound to return, so no inbound message can derive a PSK into a
	// cleared map, and the engine only tears the WireGuard interface down after this Stop
	// returns, so no late SetPresharedKey hits a torn-down device.
	if t != nil {
		if err := t.Close(); err != nil {
			m.logger.Warn("pqkem: closing data-path transport", "err", err)
		}
	}
	m.wait.Wait()

	m.mu.Lock()
	m.exchanges = make(map[RemoteID]*exchangeCtl)
	m.psks = make(map[RemoteID]PSK)
	m.prevPSKs = make(map[RemoteID]PSK)
	m.mu.Unlock()
}

// ---- Signalling channel (host-driven; rides the host's negotiation) ----

// SignalOffer returns the KEM offer for the host to embed in its outgoing offer to
// remoteID (bootstrap). It returns (nil, nil) when the local peer is not the
// initiator. It is idempotent for an in-flight bootstrap: a repeat call returns the
// same offer rather than starting a new exchange.
//
// On a build failure it returns a non-nil error AND a non-empty error-marker payload:
// the host must still send that payload, because an empty MlkemPayload is the "peer does
// not run the KEM" capability signal, which would wrongly mark this peer non-capable.
//
// A signal re-negotiation always re-bootstraps (fresh exchange): the remote may have
// restarted and lost its PSK, so reusing a locally frozen one would desync. The derived
// PSK still survives idle in the manager (dropped only on account-level peer removal),
// so a pure lazy wake with no re-negotiation reuses it via the conn's WG-config pull.
func (m *Manager) SignalOffer(remoteID RemoteID) ([]byte, error) {
	if !m.IsInitiator(remoteID) {
		return nil, nil
	}
	if !m.beginCall() {
		// A marker, not nil: an empty offer would read as a downgrade on the responder.
		return (&ErrorMsg{}).Encode(), fmt.Errorf("manager stopping")
	}
	defer m.wait.Done()
	m.mu.Lock()
	if capable, ok := m.capable[remoteID]; ok && !capable {
		m.mu.Unlock()
		return nil, nil // peer does not run the KEM; do not offer (avoids a failure/recovery loop)
	}
	// Idempotent ONLY while a signalling bootstrap is still in flight (awaitingAnswer):
	// a repeat call returns the SAME offer instead of starting a duplicate exchange. Once
	// the PSK is derived (awaitingRekey) a fresh signal offer must NOT reuse the frozen
	// exchange: a signal re-negotiation means the remote may have restarted and lost its
	// state, so it would Respond with fresh material and derive a different PSK, which our
	// still-awaitingRekey side would reject — a permanent desync. Starting a fresh exchange
	// re-bootstraps and both sides converge (the responder always adopts the latest). The
	// controller-double-offer case the idempotency once guarded is already covered by
	// ShouldSendBootstrapOffer (false while an exchange is in flight).
	if ex := m.exchanges[remoteID]; ex != nil && ex.viaSignal && ex.state == stateAwaitingAnswer {
		last := ex.lastSent
		m.mu.Unlock()
		return last, nil
	}
	// Hold the lock across the check above and the install so a concurrent SignalOffer
	// for the same peer can't also start an exchange. bootstrap offer acks nothing.
	raw, err := m.startExchangeLocked(remoteID, true, ExchangeID{})
	m.mu.Unlock()
	if err != nil {
		// Return an error marker, not an empty offer: an empty MlkemPayload is the "peer
		// does not run the KEM" capability signal, so the responder would wrongly mark us
		// non-capable (and answer empty, making us mark it non-capable in turn). The marker
		// is benign on the far side; the host retries the offer.
		return (&ErrorMsg{}).Encode(), err
	}
	return raw, nil
}

// ShouldSendBootstrapOffer reports whether we should emit a fresh KEM offer to kick a
// bootstrap for this peer. True if we are the initiator, the peer is not known
// non-capable, and no exchange of ours is in flight. The host uses this when it (as the
// controller) receives the responder's offer, which never carries KEM material: it replies
// with a KEM offer, and ignores further responder offers while that one is in flight,
// avoiding an offer-per-offer runaway. A converged exchange does not count as in flight: a
// responder offer then means the responder is renegotiating (a reconnect or a wake), and
// our current PSK may be the reason, e.g. split by a rotation whose answers were lost. A
// fresh bootstrap re-aligns both sides, so that reconnect cannot come back on a stale key.
func (m *Manager) ShouldSendBootstrapOffer(remoteID RemoteID) bool {
	if !m.IsInitiator(remoteID) {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if capable, ok := m.capable[remoteID]; ok && !capable {
		return false
	}
	ex := m.exchanges[remoteID]
	return ex == nil || ex.state == stateAwaitingRekey
}

// SignalOfferInFlight reports whether we are the initiator and our bootstrap offer over
// signalling still awaits its answer. A data-path rotation in flight does not count: no
// offer of ours is crossing the peer's on the signalling channel then.
func (m *Manager) SignalOfferInFlight(remoteID RemoteID) bool {
	if !m.IsInitiator(remoteID) {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ex := m.exchanges[remoteID]
	return ex != nil && ex.viaSignal && ex.state == stateAwaitingAnswer
}

// SignalOnOffer processes a KEM offer the host extracted from an incoming offer and
// returns the KEM answer for the host to embed in its outgoing answer. Every failure
// still returns an error marker: an empty answer means "this peer does not run the KEM"
// and would stop the initiator from ever offering again.
func (m *Manager) SignalOnOffer(remoteID RemoteID, offer []byte) ([]byte, error) {
	if !m.beginCall() {
		return (&ErrorMsg{}).Encode(), fmt.Errorf("manager stopping")
	}
	defer m.wait.Done()
	typ, msg, err := Decode(offer)
	if err != nil {
		// Also covers an offer from a newer protocol version this peer cannot read.
		return (&ErrorMsg{}).Encode(), fmt.Errorf("decode signal offer from %s: %w", remoteID, err)
	}
	if typ == MsgError {
		// The initiator failed to build its offer and sent a marker. Answer with our own
		// marker, not an empty answer, so it is not read as "peer does not run the KEM".
		m.trace("pqkem: peer reported an error building its offer", "peer", remoteID)
		return (&ErrorMsg{}).Encode(), nil
	}
	if typ != MsgOffer {
		return (&ErrorMsg{}).Encode(), fmt.Errorf("expected offer from %s, got type %d", remoteID, typ)
	}
	o := msg.(*OfferMsg)
	// Signalling only carries bootstraps; a rotation belongs to the data path, which
	// authenticates it under the current PSK.
	if o.AckID != (ExchangeID{}) {
		return (&ErrorMsg{ExchangeID: o.ExchangeID}).Encode(), fmt.Errorf("rotation offer from %s received over signal", remoteID)
	}
	answer, err := m.processOffer(remoteID, o, viaSignalLabel, nil)
	if err != nil {
		// Reply with an error marker rather than an empty answer: the initiator must not
		// read our transient failure as "peer does not run the KEM" and mark us
		// non-capable. The exchange times out on the initiator and re-bootstraps.
		return (&ErrorMsg{ExchangeID: o.ExchangeID}).Encode(), err
	}
	return answer, nil
}

// SignalOnAnswer processes a KEM answer the host extracted from an incoming answer.
// There is no reply: the next offer (over the data path) acknowledges this exchange.
func (m *Manager) SignalOnAnswer(remoteID RemoteID, answer []byte) error {
	if !m.beginCall() {
		return fmt.Errorf("manager stopping")
	}
	defer m.wait.Done()
	typ, msg, err := Decode(answer)
	if err != nil {
		return fmt.Errorf("decode signal answer from %s: %w", remoteID, err)
	}
	if typ == MsgError {
		// The responder runs the KEM but failed to answer this offer. It is capable, so
		// leave the exchange to time out and re-bootstrap; do not mark it non-capable.
		m.trace("pqkem: peer reported an error answering our offer", "peer", remoteID)
		return nil
	}
	if typ != MsgAnswer {
		return fmt.Errorf("expected answer from %s, got type %d", remoteID, typ)
	}
	return m.processAnswer(remoteID, msg.(*AnswerMsg), viaSignalLabel)
}

// ---- Data path ----

// onDataPathInbound is the transport's inbound handler: it reverse-resolves the
// source endpoint to a peer and dispatches. Unknown sources are dropped.
func (m *Manager) onDataPathInbound(src netip.AddrPort, msg []byte) {
	m.mu.Lock()
	remoteID, ok := m.peersByAddr[src]
	m.mu.Unlock()
	if !ok {
		return
	}
	if err := m.OnDataPathMessage(remoteID, msg); err != nil {
		m.trace("pqkem: inbound", "peer", remoteID, "err", err)
	}
}

// OnDataPathMessage handles a KEM message received over the data path from remoteID
// and pushes any reply back over the data path. The sender is only known by its source
// address, which can be spoofed, so a message that does not carry a valid MAC under a PSK
// shared with remoteID is rejected.
func (m *Manager) OnDataPathMessage(remoteID RemoteID, raw []byte) error {
	frame, key, sealedUnder, err := m.openDataPathFrom(remoteID, raw)
	if err != nil {
		return err
	}
	typ, msg, err := Decode(frame)
	if err != nil {
		return fmt.Errorf("decode data-path msg from %s: %w", remoteID, err)
	}
	switch typ {
	case MsgOffer:
		o := msg.(*OfferMsg)
		// The data path only carries rotations of an established exchange. A bootstrap
		// starts from scratch, so it must come over the authenticated signalling channel.
		if o.AckID == (ExchangeID{}) {
			m.debug("pqkem: dropping a bootstrap offer received over the data path", "peer", remoteID, "exchange", idHex(o.ExchangeID))
			return nil
		}
		// The initiator seals a rotation offer under the PSK it chains from, so the key
		// that verified it is the one to chain from here too.
		answer, err := m.processOffer(remoteID, o, viaDataPathLabel, sealedUnder[:])
		if err != nil {
			return err
		}
		if answer == nil {
			return nil
		}
		// Seal the reply under the key that verified the offer. processOffer has just
		// committed the new PSK, which the initiator only derives once it reads this answer.
		return m.sendDataPath(remoteID, sealDataPath(key, answer))
	case MsgAnswer:
		return m.processAnswer(remoteID, msg.(*AnswerMsg), viaDataPathLabel)
	case MsgError:
		m.trace("pqkem: peer reported an error over the data path", "peer", remoteID)
		return nil
	default:
		return fmt.Errorf("unhandled data-path message type %d from %s", typ, remoteID)
	}
}

// OnDataPathRekeyed clocks the next chained PSK rotation on a fresh data-path rekey
// (fired on first establishment AND every rekey). If we are the initiator that just
// derived a PSK, it chains the next exchange: a fresh offer over the data path that
// acknowledges the just-completed one (its arrival under the new key proves to the
// responder the key works). sinceActivity is how long ago the peer last exchanged real
// user data; past rotationActivityWindow the tunnel is treated as idle and rotation is
// skipped — an idle tunnel has nothing to protect, and rotating would emit data-path
// traffic that keeps the peer artificially active (see conn.onWGCheckSuccess).
func (m *Manager) OnDataPathRekeyed(remoteID RemoteID, sinceActivity time.Duration) {
	if sinceActivity >= rotationActivityWindow {
		m.trace("pqkem: peer idle, skipping data-path rotation", "peer", remoteID, "since_activity", sinceActivity)
		return
	}

	m.mu.Lock()
	ex := m.exchanges[remoteID]
	chain := ex != nil && ex.state == stateAwaitingRekey
	if !chain {
		m.mu.Unlock()
		m.trace("pqkem: data-path rekey signal", "peer", remoteID, "chaining", false)
		return
	}
	// Hold the lock across the awaitingRekey check and the install so two rekey clocks
	// can't each start a chained exchange for the same peer.
	offer, err := m.startExchangeLocked(remoteID, false, ex.id)
	var chainID ExchangeID
	if nc := m.exchanges[remoteID]; nc != nil {
		chainID = nc.id
	}
	m.mu.Unlock()

	m.trace("pqkem: data-path rekey signal", "peer", remoteID, "chaining", true)
	if err != nil {
		m.logger.Error("pqkem: chain offer failed to start", "peer", remoteID, "err", err)
		return
	}
	// A signal re-bootstrap can supersede this chain exchange in the gap between building
	// the offer and sending it. Don't put the stale offer on the wire: the responder would
	// otherwise reserve and commit an abandoned exchange, splitting the keys. A newer
	// signal round always wins. (A supersede landing after this check still leaks one
	// harmless offer; the responder's answer for it is rejected as superseded.)
	m.mu.Lock()
	stillCurrent := m.exchanges[remoteID] != nil && m.exchanges[remoteID].id == chainID
	m.mu.Unlock()
	if !stillCurrent {
		m.trace("pqkem: chain offer superseded before send, dropping", "peer", remoteID, "exchange", idHex(chainID))
		return
	}
	if err := m.pushDataPath(remoteID, offer); err != nil {
		m.logger.Warn("pqkem: send chain offer failed", "peer", remoteID, "err", err)
		return
	}
	m.trace("pqkem: chain offer sent over data path", "peer", remoteID)
}

// OnDataPathDown notifies that the peer's data path went down. Rotations resume once
// the host re-bootstraps over signalling on reconnect; in-flight data-path sends will
// simply fail until then. Reserved as an explicit hook.
func (m *Manager) OnDataPathDown(remoteID RemoteID) {}

// ---- internals ----

// commitPSKLocked records a freshly derived PSK as the peer's current one, keeping the one
// it replaces: messages sealed under it may still be in flight (see openDataPathFrom).
// Assumes m.mu is held.
func (m *Manager) commitPSKLocked(remoteID RemoteID, psk PSK) {
	if old, ok := m.psks[remoteID]; ok {
		m.prevPSKs[remoteID] = old
	}
	m.psks[remoteID] = psk
}

// pushDataPath sends a message to the peer over the data-path transport, sealed under
// the PSK the two peers currently share.
func (m *Manager) pushDataPath(remoteID RemoteID, msg []byte) error {
	m.mu.Lock()
	psk, ok := m.psks[remoteID]
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("no PSK to authenticate a data-path message to %s", remoteID)
	}
	key, err := dataPathMACKey(psk)
	if err != nil {
		return err
	}
	return m.sendDataPath(remoteID, sealDataPath(key, msg))
}

// openDataPathFrom authenticates a data-path message from a peer under its current PSK,
// or failing that the previous one: an offer retransmitted after this side committed the
// PSK it derived was still sealed under the old key. It returns the frame, the key that
// verified it and the PSK that key came from.
func (m *Manager) openDataPathFrom(remoteID RemoteID, raw []byte) ([]byte, []byte, PSK, error) {
	m.mu.Lock()
	candidates := make([]PSK, 0, 2)
	if psk, ok := m.psks[remoteID]; ok {
		candidates = append(candidates, psk)
	}
	if psk, ok := m.prevPSKs[remoteID]; ok {
		candidates = append(candidates, psk)
	}
	m.mu.Unlock()

	for _, psk := range candidates {
		key, err := dataPathMACKey(psk)
		if err != nil {
			return nil, nil, PSK{}, err
		}
		if frame, ok := openDataPath(key, raw); ok {
			return frame, key, psk, nil
		}
	}
	return nil, nil, PSK{}, fmt.Errorf("unauthenticated data-path message from %s", remoteID)
}

// sendDataPath resolves the peer's endpoint and sends over the data-path transport,
// erroring if the peer is unknown or no transport is set.
func (m *Manager) sendDataPath(remoteID RemoteID, msg []byte) error {
	m.mu.Lock()
	ep, ok := m.peerAddrs[remoteID]
	t := m.transport
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("no data-path endpoint for peer %s", remoteID)
	}
	if t == nil {
		return fmt.Errorf("no data-path transport")
	}
	return t.Send(ep, msg)
}

// binding builds the derivation binding for remoteID. previous is the PSK a rotation
// chains from, nil for a bootstrap.
func (m *Manager) binding(remoteID RemoteID, previous []byte) Binding {
	return Binding{LocalID: []byte(m.localID), RemoteID: []byte(remoteID), Secret: m.secret, Previous: previous}
}

// chainedPSKLocked returns the PSK the initiator chains a rotation acknowledging ackID
// from: its current one, which it also seals the offer under, so the responder chains
// from the key that verified the offer. A bootstrap (zero ackID) chains from nothing.
// Assumes m.mu is held.
func (m *Manager) chainedPSKLocked(remoteID RemoteID, ackID ExchangeID) ([]byte, error) {
	if ackID == (ExchangeID{}) {
		return nil, nil
	}
	psk, ok := m.psks[remoteID]
	if !ok {
		return nil, fmt.Errorf("rotation for %s without a current PSK", remoteID)
	}
	return psk[:], nil
}

func newExchangeID() (ExchangeID, error) {
	var id ExchangeID
	if _, err := rand.Read(id[:]); err != nil {
		return ExchangeID{}, fmt.Errorf("generate exchange id: %w", err)
	}
	return id, nil
}
