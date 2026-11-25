package peer

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/relay/metrics"
	"github.com/netbirdio/netbird/relay/server/listener"
	"github.com/netbirdio/netbird/shared/relay/healthcheck"
	"github.com/netbirdio/netbird/shared/relay/messages"
)

const (
	bufferSize    = messages.MaxMessageSize
	SendQueueSize = 128

	errCloseConn = "failed to close connection to peer: %s"
)

var msgBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, bufferSize)
		return &buf
	},
}

// Peer represents a peer connection
type Peer struct {
	metrics *metrics.Metrics
	Log     *log.Entry
	id      messages.PeerID
	version messages.ProtocolVersion
	enc     messages.Encoder
	// authenticated is set at creation and never changes after.
	authenticated bool
	conn          listener.Conn
	connMu        sync.RWMutex
	router        *Router
	store         *Store
	notifier      *Notifier
	rawConn       listener.RawConn
	sessionIDs    *sessionPeerIDs

	ctx       context.Context
	ctxCancel context.CancelFunc

	sendQueue chan *[]byte

	peersListener *Listener

	// between the online peer collection step and the notification sending should not be sent offline notifications from another thread
	notificationMutex sync.Mutex
}

// New creates a new Peer instance and prepare custom logging
func New(metrics *metrics.Metrics, id messages.PeerID, version messages.ProtocolVersion, authenticated bool, conn listener.Conn, router *Router, store *Store, notifier *Notifier) *Peer {
	ctx, cancel := context.WithCancel(context.Background())
	p := &Peer{
		metrics:       metrics,
		Log:           log.WithField("peer_id", id.String()),
		id:            id,
		version:       version,
		enc:           messages.NewEncoder(version, conn.MaxMessageSize()),
		authenticated: authenticated,
		conn:          conn,
		router:        router,
		store:         store,
		notifier:      notifier,
		ctx:           ctx,
		ctxCancel:     cancel,
		sendQueue:     make(chan *[]byte, SendQueueSize),
	}
	p.initSessionIDs()

	return p
}

// Work reads data from the connection
// It manages the protocol (healthcheck, transport, close). Read the message and determine the message type and handle
// the message accordingly.
func (p *Peer) Work() {
	p.peersListener = p.notifier.NewListener(p.sendPeersOnline, p.sendPeersWentOffline)
	defer func() {
		p.ctxCancel()
		p.notifier.RemoveListener(p.peersListener)

		if err := p.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			p.Log.Errorf(errCloseConn, err)
		}
	}()

	ctx := p.ctx

	hc := healthcheck.NewSender(p.Log)
	go hc.StartHealthCheck(ctx)
	go p.handleHealthcheckEvents(ctx, hc)
	go p.sendLoop(ctx)

	bufPtr := msgBufPool.Get().(*[]byte)
	defer func() {
		msgBufPool.Put(bufPtr)
	}()

	for {
		buf := (*bufPtr)[:bufferSize]
		n, err := p.conn.Read(ctx, buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				p.Log.Errorf("failed to read message: %s", err)
			}
			return
		}

		if n == 0 {
			p.Log.Errorf("received empty message")
			return
		}

		msg := buf[:n]

		if err := messages.ValidateConnectionVersion(msg, p.version); err != nil {
			p.Log.Tracef("drop message: %s", err)
			continue
		}

		msgType, err := messages.DetermineClientMessageType(msg)
		if err != nil {
			p.Log.Tracef("drop message: %s", err)
			continue
		}

		if p.handleMsgType(ctx, msgType, hc, msg, bufPtr) {
			bufPtr = msgBufPool.Get().(*[]byte)
		}
	}
}

func (p *Peer) ID() messages.PeerID {
	return p.id
}

// Authenticated reports whether the peer presented a valid token bound to its keys with a proof.
func (p *Peer) Authenticated() bool {
	return p.authenticated
}

// Version returns the protocol version selected for this connection
func (p *Peer) Version() messages.ProtocolVersion {
	return p.version
}

func (p *Peer) handleMsgType(ctx context.Context, msgType messages.MsgType, hc *healthcheck.Sender, msg []byte, bufPtr *[]byte) bool {
	switch msgType {
	case messages.MsgTypeHealthCheck:
		hc.OnHCResponse()
	case messages.MsgTypeTransport:
		p.metrics.TransferBytesRecv.Add(ctx, int64(len(msg)))
		p.metrics.PeerActivity(p.String())
		return p.handleTransportMsg(msg, bufPtr)
	case messages.MsgTypeClose:
		p.Log.Infof("peer exited gracefully")
		if err := p.conn.Close(); err != nil {
			log.Errorf(errCloseConn, err)
		}
	case messages.MsgTypeSubscribePeerState:
		p.handleSubscribePeerState(msg)
	case messages.MsgTypeUnsubscribePeerState:
		p.handleUnsubscribePeerState(msg)
	case messages.MsgTypeRawTransport:
		p.metrics.TransferBytesRecv.Add(ctx, int64(len(msg)))
		p.metrics.PeerActivity(p.String())
		return p.router.ForwardRaw(p, msg, bufPtr)
	default:
		p.Log.Tracef("drop %s message: not allowed after authentication", msgType)
	}
	return false
}

// Write writes data to the connection
func (p *Peer) Write(ctx context.Context, b []byte) (int, error) {
	p.connMu.RLock()
	defer p.connMu.RUnlock()
	return p.conn.Write(ctx, b)
}

// CloseGracefully closes the connection with the peer gracefully. Send a close message to the client and close the
// connection.
func (p *Peer) CloseGracefully(ctx context.Context) {
	p.connMu.Lock()
	defer p.connMu.Unlock()
	err := p.writeWithTimeout(ctx, p.enc.CloseMsg())
	if err != nil {
		p.Log.Errorf("failed to send close message to peer: %s", p.String())
	}

	p.ctxCancel()
	if err := p.conn.Close(); err != nil {
		p.Log.Errorf(errCloseConn, err)
	}
}

func (p *Peer) Close() {
	p.ctxCancel()
	if err := p.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		p.Log.Errorf(errCloseConn, err)
	}
}

// String returns the peer ID
func (p *Peer) String() string {
	return p.id.String()
}

func (p *Peer) RawDestination(sessionID messages.SessionPeerID) (messages.PeerID, bool) {
	if p.sessionIDs == nil {
		return messages.PeerID{}, false
	}
	return p.sessionIDs.PeerID(sessionID)
}

func (p *Peer) RawRoute(src messages.PeerID) (messages.SessionPeerID, bool) {
	if p.sessionIDs == nil || !p.rawConn.RawReady() {
		return messages.SessionPeerID{}, false
	}
	return p.sessionIDs.SessionID(src)
}

func (p *Peer) WriteRaw(ctx context.Context, msg []byte) {
	n, err := p.rawConn.WriteRaw(msg)
	if err != nil {
		p.Log.Tracef("failed to write raw transport message: %s", err)
		return
	}
	p.metrics.TransferBytesSent.Add(ctx, int64(n))
}

func (p *Peer) writeWithTimeout(ctx context.Context, buf []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	_, err := p.conn.Write(ctx, buf)
	return err
}

func (p *Peer) handleHealthcheckEvents(ctx context.Context, hc *healthcheck.Sender) {
	healthCheck := hc.HealthCheck
	for {
		select {
		case _, ok := <-healthCheck:
			if !ok {
				healthCheck = nil
				continue
			}
			if _, err := p.Write(ctx, p.enc.Healthcheck()); err != nil {
				p.Log.Errorf("failed to send healthcheck message: %s", err)
				p.Close()
				return
			}
		case _, ok := <-hc.Timeout:
			if !ok {
				return
			}
			p.Log.Errorf("peer healthcheck timeout")
			err := p.conn.Close()
			if err != nil {
				p.Log.Errorf("failed to close connection to peer: %s", err)
			}
			p.Log.Info("peer connection closed due healthcheck timeout")
			return
		case <-ctx.Done():
			return
		}
	}
}

func (p *Peer) handleTransportMsg(msg []byte, bufPtr *[]byte) bool {
	peerID, err := messages.UnmarshalTransportID(msg)
	if err != nil {
		p.Log.Errorf("failed to unmarshal transport message: %s", err)
		return false
	}

	return p.router.Forward(p, *peerID, msg, bufPtr)
}

func (p *Peer) handleSubscribePeerState(msg []byte) {
	peerIDs, err := messages.UnmarshalSubPeerStateMsg(msg)
	if err != nil {
		p.Log.Errorf("failed to unmarshal open connection message: %s", err)
		return
	}

	p.Log.Debugf("received subscription message for %d peers", len(peerIDs))

	if p.sessionIDs != nil {
		p.sessionIDs.Add(peerIDs)
	}

	// collect online peers to response back to the caller
	p.notificationMutex.Lock()
	defer p.notificationMutex.Unlock()

	onlinePeers := p.store.GetOnlinePeersAndRegisterInterest(peerIDs, p.peersListener)
	if len(onlinePeers) == 0 {
		return
	}

	p.Log.Debugf("response with %d online peers", len(onlinePeers))
	p.sendPeersOnline(onlinePeers)
}

func (p *Peer) handleUnsubscribePeerState(msg []byte) {
	peerIDs, err := messages.UnmarshalUnsubPeerStateMsg(msg)
	if err != nil {
		p.Log.Errorf("failed to unmarshal open connection message: %s", err)
		return
	}

	p.peersListener.RemoveInterestedPeer(peerIDs)
}

func (p *Peer) sendPeersOnline(peers []messages.PeerID) {
	msgs, err := p.enc.PeersOnline(peers)
	if err != nil {
		p.Log.Errorf("failed to marshal peers online message: %s", err)
		return
	}

	for n, msg := range msgs {
		if _, err := p.Write(p.ctx, msg); err != nil {
			p.Log.Errorf("failed to write %d. peers online message: %s", n, err)
		}
	}
}

func (p *Peer) sendPeersWentOffline(peers []messages.PeerID) {
	p.notificationMutex.Lock()
	defer p.notificationMutex.Unlock()

	msgs, err := p.enc.PeersWentOffline(peers)
	if err != nil {
		p.Log.Errorf("failed to marshal peers went offline message: %s", err)
		return
	}

	for n, msg := range msgs {
		if _, err := p.Write(p.ctx, msg); err != nil {
			p.Log.Errorf("failed to write %d. peers went offline message: %s", n, err)
		}
	}
}

func (p *Peer) Enqueue(bufPtr *[]byte) {
	for {
		select {
		case p.sendQueue <- bufPtr:
			return
		default:
		}
		p.dropOldestQueued()
	}
}

func (p *Peer) dropOldestQueued() {
	select {
	case oldest := <-p.sendQueue:
		msgBufPool.Put(oldest)
		p.Log.Tracef("drop the oldest queued transport message: send queue is full")
	default:
	}
}

func (p *Peer) sendLoop(ctx context.Context) {
	defer p.drainSendQueue()

	for {
		select {
		case bufPtr := <-p.sendQueue:
			n, err := p.Write(ctx, *bufPtr)
			msgBufPool.Put(bufPtr)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				p.Log.Error("failed to write transport message")
				p.Log.Debugf("transport message write error: %s", err)
				continue
			}
			p.metrics.TransferBytesSent.Add(ctx, int64(n))
		case <-ctx.Done():
			return
		}
	}
}

func (p *Peer) drainSendQueue() {
	for {
		select {
		case bufPtr := <-p.sendQueue:
			msgBufPool.Put(bufPtr)
		default:
			return
		}
	}
}

func (p *Peer) initSessionIDs() {
	rawConn, ok := p.conn.(listener.RawConn)
	if !ok {
		return
	}
	key, enabled := rawConn.RawKey()
	if !enabled {
		return
	}

	p.rawConn = rawConn
	p.sessionIDs = newSessionPeerIDs(key)
}
