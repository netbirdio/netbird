package signalsession

import (
	"context"
	"errors"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	gproto "google.golang.org/protobuf/proto"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	signal "github.com/netbirdio/netbird/shared/signal/client"
	sProto "github.com/netbirdio/netbird/shared/signal/proto"
)

// sendQueueSize bounds the messages waiting to be sent to session peers.
const sendQueueSize = 512

var errQueueFull = errors.New("signal session send queue is full")

// Manager wraps a Signal client and runs a session with every remote peer that
// speaks message version 2, when this peer speaks it too. Messages to any other peer
// pass through unchanged. Messages to session peers leave through one queue, which
// stamps them in order, so the sequence numbers on the wire only grow.
type Manager struct {
	signal.Client

	localKey     string
	localVersion sProto.MessageVersion
	newNonce     func() uint64
	now          func() time.Time

	mu       sync.Mutex
	sessions map[string]*peerSession

	queue  chan *sProto.Message
	cancel context.CancelFunc
	done   chan struct{}
}

// NewManager returns a Manager sending through client as localKey, which speaks
// localVersion. It sends nothing to session peers until Start.
func NewManager(client signal.Client, localKey string, localVersion sProto.MessageVersion) *Manager {
	return &Manager{
		Client:       client,
		localKey:     localKey,
		localVersion: localVersion,
		newNonce:     randomNonce,
		now:          time.Now,
		sessions:     make(map[string]*peerSession),
		queue:        make(chan *sProto.Message, sendQueueSize),
	}
}

// Start runs the send queue until ctx ends or Stop is called. A second Start is a
// no-op.
func (m *Manager) Start(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cancel != nil {
		return
	}
	ctx, m.cancel = context.WithCancel(ctx)
	m.done = make(chan struct{})
	go m.run(ctx, m.done)
}

// Stop ends the send queue and waits for it. It is safe to call more than once and
// before Start.
func (m *Manager) Stop() {
	m.mu.Lock()
	cancel, done := m.cancel, m.done
	m.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	<-done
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
	for key := range m.sessions {
		if _, ok := peers[key]; !ok {
			delete(m.sessions, key)
		}
	}
	for key := range peers {
		if _, ok := m.sessions[key]; !ok {
			m.sessions[key] = &peerSession{}
		}
	}
}

// Send passes a message to a peer outside the session set to the Signal client, and
// queues one to a session peer, which is stamped with the session when it leaves.
func (m *Manager) Send(msg *sProto.Message) error {
	if !m.inSession(msg.GetRemoteKey()) {
		return m.Client.Send(msg)
	}
	return m.enqueue(msg)
}

// Accept reports whether a received message may reach the engine. Messages from a
// session peer must fit the session; a HELLO never does, it only moves the session.
func (m *Manager) Accept(msg *sProto.Message) bool {
	m.mu.Lock()
	s := m.sessionLocked(msg.GetKey())
	if s == nil {
		m.mu.Unlock()
		// A HELLO only moves a session, so with none it is meaningless here.
		return msg.GetBody().GetType() != sProto.Body_HELLO
	}
	before := s.mine
	v, reply := s.receive(msg.GetBody(), m.newNonce)
	var waiting *sProto.Message
	switched := s.mine != before
	if switched {
		waiting, s.waiting = s.waiting, nil
	} else if reply != nil && !allow(&s.lastReply, m.now()) {
		reply = nil
	}
	m.mu.Unlock()

	if switched {
		log.Debugf("Signal session with peer %s agreed", msg.GetKey())
	}
	if reply != nil {
		m.queueHello(msg.GetKey(), reply)
	}
	if waiting != nil {
		// Behind the confirmation, so the peer switches before it reads the OFFER.
		if err := m.enqueue(waiting); err != nil {
			log.Debugf("failed to queue the waiting Signal OFFER to peer %s: %v", msg.GetKey(), err)
		}
	}
	if v == drop && msg.GetBody().GetType() != sProto.Body_HELLO {
		log.Debugf("dropping a %s from peer %s outside its Signal session", msg.GetBody().GetType(), msg.GetKey())
	}
	return v == deliver
}

// inSession reports whether messages to or from remoteKey run in a session.
func (m *Manager) inSession(remoteKey string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sessionLocked(remoteKey) != nil
}

// sessionLocked returns the session with remoteKey, or nil when the two peers do not
// both speak message version 2. Callers hold mu.
func (m *Manager) sessionLocked(remoteKey string) *peerSession {
	if m.localVersion < sProto.MessageVersion2 {
		return nil
	}
	return m.sessions[remoteKey]
}

// queueHello queues body as a HELLO to remoteKey.
func (m *Manager) queueHello(remoteKey string, body *sProto.Body) {
	msg := &sProto.Message{Key: m.localKey, RemoteKey: remoteKey, Body: body}
	if err := m.enqueue(msg); err != nil {
		log.Debugf("failed to queue a Signal session HELLO to peer %s: %v", remoteKey, err)
	}
}

func (m *Manager) enqueue(msg *sProto.Message) error {
	select {
	case m.queue <- msg:
		return nil
	default:
		return errQueueFull
	}
}

func (m *Manager) run(ctx context.Context, done chan struct{}) {
	defer close(done)
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-m.queue:
			m.sendQueued(msg)
		}
	}
}

// sendQueued stamps msg with the session to its peer and sends it. A message for a
// peer without a session starts one with a HELLO; an OFFER waits for it, anything
// else is dropped.
func (m *Manager) sendQueued(msg *sProto.Message) {
	out, ok := m.stampQueued(msg)
	if !ok {
		return
	}
	if err := m.Client.Send(out); err != nil {
		log.Debugf("failed to send a Signal %s to peer %s: %v", out.GetBody().GetType(), out.GetRemoteKey(), err)
	}
}

// stampQueued returns msg ready to send: a HELLO as queued, any other body stamped
// with the session, or a HELLO starting one when there is none.
func (m *Manager) stampQueued(msg *sProto.Message) (*sProto.Message, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	s := m.sessionLocked(msg.GetRemoteKey())
	if s == nil {
		// The peer left the session set while the message waited.
		return msg, true
	}
	if msg.GetBody().GetType() == sProto.Body_HELLO {
		return msg, true
	}

	out := &sProto.Message{Key: msg.GetKey(), RemoteKey: msg.GetRemoteKey(), Body: cloneBody(msg.GetBody())}
	if s.stamp(out.Body) {
		return out, true
	}
	if msg.GetBody().GetType() == sProto.Body_OFFER {
		s.waiting = msg
	} else {
		log.Debugf("no Signal session with peer %s yet, dropping a %s", msg.GetRemoteKey(), msg.GetBody().GetType())
	}
	if !allow(&s.lastOpen, m.now()) {
		return nil, false
	}
	return &sProto.Message{Key: m.localKey, RemoteKey: msg.GetRemoteKey(), Body: hello(s.propose(m.newNonce), s.theirs)}, true
}

// cloneBody copies body so stamping never changes the caller's message.
func cloneBody(body *sProto.Body) *sProto.Body {
	if body == nil {
		return &sProto.Body{}
	}
	return gproto.Clone(body).(*sProto.Body)
}
