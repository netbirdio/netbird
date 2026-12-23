package signalsession

import (
	"errors"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	gproto "google.golang.org/protobuf/proto"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	signal "github.com/netbirdio/netbird/shared/signal/client"
	sProto "github.com/netbirdio/netbird/shared/signal/proto"
)

var (
	errNoSession = errors.New("no Signal session with the peer yet")
	errStopped   = errors.New("signal session manager stopped")
	// errPeerReplaced means SetPeers dropped the peer a send started with.
	errPeerReplaced = errors.New("signal session peer replaced")
)

// peer is the session with one remote peer and the lock its sends take.
type peer struct {
	// sendMu is held from stamping a body to handing it to Signal, so bodies to this
	// peer leave in the order of their sequence numbers. It is taken before the
	// Manager's mu, never while holding it.
	sendMu sync.Mutex

	// The fields below are guarded by the Manager's mu.
	session peerSession
	// reply is the latest HELLO a received message called for, not sent yet.
	reply *sProto.Body
	// answering is set while a goroutine sends this peer's replies.
	answering bool
}

// Manager wraps a Signal client and runs a session with every remote peer that
// speaks message version 2, when this peer speaks it too. Messages to any other peer
// pass through unchanged. A message to a session peer is stamped and sent in the
// caller's goroutine under that peer's send lock, so the sequence numbers on the wire
// only grow while different peers still send in parallel.
type Manager struct {
	signal.Client

	localKey     string
	localVersion sProto.MessageVersion
	newNonce     func() uint64
	now          func() time.Time
	// async runs the sends a received message triggers, off the Signal receive path.
	async func(func())

	mu       sync.Mutex
	sessions map[string]*peer
	stopped  bool
	// onRenewed is told the key of a peer whose session was agreed again.
	onRenewed func(remoteKey string)
}

// NewManager returns a Manager sending through client as localKey, which speaks
// localVersion.
func NewManager(client signal.Client, localKey string, localVersion sProto.MessageVersion) *Manager {
	return &Manager{
		Client:       client,
		localKey:     localKey,
		localVersion: localVersion,
		newNonce:     randomNonce,
		now:          time.Now,
		async:        func(f func()) { go f() },
		sessions:     make(map[string]*peer),
	}
}

// SetOnRenewed sets the function told about a peer whose session was agreed again
// after an earlier one, a sign the peer lost the bodies sent in the old session. It
// runs off the Signal receive path.
func (m *Manager) SetOnRenewed(f func(remoteKey string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onRenewed = f
}

// Stop drops every session and refuses session sends from then on. It does not wait
// for sends in flight, which end with the Signal client. It is safe to call more than
// once.
func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopped = true
	clear(m.sessions)
}

// SetPeers replaces the session peers with the remote peers Management reports at
// message version 2 or above. A peer that leaves the set loses its session.
func (m *Manager) SetPeers(remotePeers []*mgmProto.RemotePeerConfig) {
	peers := make(map[string]struct{}, len(remotePeers))
	for _, p := range remotePeers {
		if sProto.MessageVersion(p.GetSignalMessageVersion()) >= sProto.MessageVersion2 {
			peers[p.GetWgPubKey()] = struct{}{}
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return
	}
	for key := range m.sessions {
		if _, ok := peers[key]; !ok {
			delete(m.sessions, key)
		}
	}
	for key := range peers {
		if _, ok := m.sessions[key]; !ok {
			m.sessions[key] = &peer{}
		}
	}
}

// Send passes a message to a peer outside the session set to the Signal client, and
// sends one to a session peer stamped with the session. Without a session it proposes
// one: an OFFER waits for it and returns nil, any other body is dropped with an error.
func (m *Manager) Send(msg *sProto.Message) error {
	for {
		m.mu.Lock()
		stopped := m.stopped
		p := m.sessionLocked(msg.GetRemoteKey())
		m.mu.Unlock()
		if stopped {
			return errStopped
		}
		if p == nil {
			return m.Client.Send(msg)
		}

		p.sendMu.Lock()
		err := m.sendLocked(p, msg)
		p.sendMu.Unlock()
		if !errors.Is(err, errPeerReplaced) {
			return err
		}
	}
}

// Accept reports whether a received message may reach the engine. Messages from a
// session peer must fit the session; a HELLO never does, it only moves the session.
func (m *Manager) Accept(msg *sProto.Message) bool {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return false
	}
	p := m.sessionLocked(msg.GetKey())
	if p == nil {
		m.mu.Unlock()
		// A HELLO only moves a session, so with none it is meaningless here.
		return msg.GetBody().GetType() != sProto.Body_HELLO
	}
	s := &p.session
	before := s.mine
	v, reply := s.receive(msg.GetBody(), m.newNonce)
	switched := s.mine != before
	if !switched && reply != nil && !allow(&s.lastReply, m.now()) {
		reply = nil
	}
	if reply != nil {
		p.reply = reply
	}
	start := (reply != nil || s.waiting != nil && s.established()) && !p.answering
	if start {
		p.answering = true
	}
	var onRenewed func(string)
	if switched && before != 0 {
		onRenewed = m.onRenewed
	}
	m.mu.Unlock()

	if switched {
		log.Debugf("Signal session with peer %s agreed", msg.GetKey())
	}
	if start {
		m.async(func() { m.answer(p, msg.GetKey()) })
	}
	if onRenewed != nil {
		m.async(func() { onRenewed(msg.GetKey()) })
	}
	if v == drop && msg.GetBody().GetType() != sProto.Body_HELLO {
		log.Debugf("dropping a %s from peer %s outside its Signal session", msg.GetBody().GetType(), msg.GetKey())
	}
	return v == deliver
}

// answer sends the latest HELLO the received messages called for, then the OFFER that
// waited for the session, so the peer switches before it reads the OFFER. One answer
// runs per peer at a time; replies arriving meanwhile replace each other.
func (m *Manager) answer(p *peer, remoteKey string) {
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	for {
		m.mu.Lock()
		reply := p.reply
		p.reply = nil
		var waiting *sProto.Message
		if p.session.established() {
			waiting, p.session.waiting = p.session.waiting, nil
		}
		if m.stopped || m.sessions[remoteKey] != p || reply == nil && waiting == nil {
			p.answering = false
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()

		if reply != nil {
			msg := &sProto.Message{Key: m.localKey, RemoteKey: remoteKey, Body: reply}
			if err := m.Client.Send(msg); err != nil {
				log.Debugf("failed to send a Signal session HELLO to peer %s: %v", remoteKey, err)
			}
		}
		if waiting != nil {
			if err := m.sendLocked(p, waiting); err != nil {
				log.Debugf("failed to send the waiting Signal OFFER to peer %s: %v", remoteKey, err)
			}
		}
	}
}

// sessionLocked returns the session with remoteKey, or nil when the two peers do not
// both speak message version 2. Callers hold mu.
func (m *Manager) sessionLocked(remoteKey string) *peer {
	if m.localVersion < sProto.MessageVersion2 {
		return nil
	}
	return m.sessions[remoteKey]
}

// sendLocked stamps msg with the session to p and sends it, or proposes a session
// when there is none. Callers hold p.sendMu.
func (m *Manager) sendLocked(p *peer, msg *sProto.Message) error {
	out, err := m.stamp(p, msg)
	if out == nil {
		return err
	}
	if sendErr := m.Client.Send(out); sendErr != nil {
		return sendErr
	}
	return err
}

// stamp returns msg stamped with the session to p, or the HELLO proposing one
// together with the reason msg itself does not go out. It returns no message when a
// proposal went out less than a second ago, and errPeerReplaced when p is no longer
// the session peer for its key.
func (m *Manager) stamp(p *peer, msg *sProto.Message) (*sProto.Message, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return nil, errStopped
	}
	if m.sessions[msg.GetRemoteKey()] != p {
		return nil, errPeerReplaced
	}

	s := &p.session
	isOffer := msg.GetBody().GetType() == sProto.Body_OFFER
	out := &sProto.Message{Key: msg.GetKey(), RemoteKey: msg.GetRemoteKey(), Body: cloneBody(msg.GetBody())}
	if s.stamp(out.Body) {
		if isOffer {
			// A newer OFFER supersedes the one that waited.
			s.waiting = nil
		}
		return out, nil
	}

	err := errNoSession
	if isOffer {
		s.waiting = msg
		err = nil
	}
	if !allow(&s.lastOpen, m.now()) {
		return nil, err
	}
	return &sProto.Message{Key: m.localKey, RemoteKey: msg.GetRemoteKey(), Body: hello(s.propose(m.newNonce), s.theirs)}, err
}

// cloneBody copies body so stamping never changes the caller's message.
func cloneBody(body *sProto.Body) *sProto.Body {
	if body == nil {
		return &sProto.Body{}
	}
	return gproto.Clone(body).(*sProto.Body)
}
