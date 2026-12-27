package server

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/relay/metrics"
	"github.com/netbirdio/netbird/relay/server/listener"
	"github.com/netbirdio/netbird/relay/server/store"
	"github.com/netbirdio/netbird/shared/alignedhb"
	nbRelay "github.com/netbirdio/netbird/shared/relay"
	"github.com/netbirdio/netbird/shared/relay/healthcheck"
	"github.com/netbirdio/netbird/shared/relay/messages"
)

const (
	bufferSize    = messages.MaxMessageSize
	sendQueueSize = 128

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
	metrics  *metrics.Metrics
	activity *metrics.PeerActivity
	log      *log.Entry
	id       messages.PeerID
	version  messages.ProtocolVersion
	enc      messages.Encoder
	// authenticated is set before the peer is stored and never changes after.
	authenticated bool
	conn          listener.Conn
	connMu        sync.RWMutex
	store         *store.Store
	notifier      *store.PeerNotifier

	ctx       context.Context
	ctxCancel context.CancelFunc

	sendQueue chan *[]byte

	peersListener *store.Listener

	// alignedPeriod is the aligned heartbeat period accepted at the handshake, zero for a
	// stock connection. It is set before the peer is stored and never changes after.
	alignedPeriod time.Duration

	// between the online peer collection step and the notification sending should not be sent offline notifications from another thread
	notificationMutex sync.Mutex
}

// NewPeer creates a new Peer instance and prepare custom logging
func NewPeer(metrics *metrics.Metrics, activity *metrics.PeerActivity, id messages.PeerID, version messages.ProtocolVersion, conn listener.Conn, store *store.Store, notifier *store.PeerNotifier) *Peer {
	ctx, cancel := context.WithCancel(context.Background())
	p := &Peer{
		metrics:   metrics,
		activity:  activity,
		log:       log.WithField("peer_id", id.String()),
		id:        id,
		version:   version,
		enc:       messages.NewEncoder(version, conn.MaxMessageSize()),
		conn:      conn,
		store:     store,
		notifier:  notifier,
		ctx:       ctx,
		ctxCancel: cancel,
		sendQueue: make(chan *[]byte, sendQueueSize),
	}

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
			p.log.Errorf(errCloseConn, err)
		}
	}()

	ctx := p.ctx

	if p.alignedPeriod > 0 {
		p.metrics.AlignedPeerConnected()
		defer p.metrics.AlignedPeerDisconnected()
	}
	hc := p.newHealthcheckSender()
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
				p.log.Errorf("failed to read message: %s", err)
			}
			return
		}

		if n == 0 {
			p.log.Errorf("received empty message")
			return
		}

		msg := buf[:n]

		if err := messages.ValidateConnectionVersion(msg, p.version); err != nil {
			p.log.Tracef("drop message: %s", err)
			continue
		}

		msgType, err := messages.DetermineClientMessageType(msg)
		if err != nil {
			p.log.Tracef("drop message: %s", err)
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
		hc.MarkAlive()
	case messages.MsgTypeTransport:
		// On QUIC the health check answer is a datagram and can be lost while the peer
		// keeps sending, so a transport message proves the peer alive too.
		hc.MarkAlive()
		p.metrics.TransferBytesRecv.Add(ctx, int64(len(msg)))
		p.activity.Mark()
		return p.handleTransportMsg(msg, bufPtr)
	case messages.MsgTypeClose:
		p.log.Infof("peer exited gracefully")
		if err := p.conn.Close(); err != nil {
			log.Errorf(errCloseConn, err)
		}
	case messages.MsgTypeSubscribePeerState:
		p.handleSubscribePeerState(msg)
	case messages.MsgTypeUnsubscribePeerState:
		p.handleUnsubscribePeerState(msg)
	default:
		p.log.Tracef("drop %s message: not allowed after authentication", msgType)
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
		p.log.Errorf("failed to send close message to peer: %s", p.String())
	}

	waitCtx, cancel := context.WithTimeout(ctx, nbRelay.GracefulCloseTimeout)
	defer cancel()

	// The context is cancelled last: cancelling it stops Work, which closes the
	// connection at once.
	if err := p.conn.CloseGracefully(waitCtx); err != nil {
		p.log.Errorf(errCloseConn, err)
	}
	p.ctxCancel()
}

func (p *Peer) Close() {
	p.ctxCancel()
	if err := p.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		p.log.Errorf(errCloseConn, err)
	}
}

// String returns the peer ID
func (p *Peer) String() string {
	return p.id.String()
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
				p.log.Errorf("failed to send healthcheck message: %s", err)
				p.Close()
				return
			}
		case _, ok := <-hc.Timeout:
			if !ok {
				return
			}
			p.log.Errorf("peer healthcheck timeout")
			err := p.conn.Close()
			if err != nil {
				p.log.Errorf("failed to close connection to peer: %s", err)
			}
			p.log.Info("peer connection closed due healthcheck timeout")
			return
		case <-ctx.Done():
			return
		}
	}
}

func (p *Peer) handleTransportMsg(msg []byte, bufPtr *[]byte) bool {
	peerID, err := messages.UnmarshalTransportID(msg)
	if err != nil {
		p.log.Errorf("failed to unmarshal transport message: %s", err)
		return false
	}

	item, ok := p.store.Peer(*peerID)
	if !ok {
		p.log.Debugf("peer not found: %s", peerID)
		return false
	}
	dp := item.(*Peer)

	err = messages.UpdateTransportMsg(msg, dp.version, p.id)
	if err != nil {
		p.log.Errorf("failed to update transport message: %s", err)
		return false
	}

	*bufPtr = msg
	dp.enqueueTransport(bufPtr)
	return true
}

func (p *Peer) handleSubscribePeerState(msg []byte) {
	peerIDs, err := messages.UnmarshalSubPeerStateMsg(msg)
	if err != nil {
		p.log.Errorf("failed to unmarshal open connection message: %s", err)
		return
	}

	p.log.Debugf("received subscription message for %d peers", len(peerIDs))

	// collect online peers to response back to the caller
	p.notificationMutex.Lock()
	defer p.notificationMutex.Unlock()

	onlinePeers := p.store.GetOnlinePeersAndRegisterInterest(peerIDs, p.peersListener)
	if len(onlinePeers) == 0 {
		return
	}

	p.log.Debugf("response with %d online peers", len(onlinePeers))
	p.sendPeersOnline(onlinePeers)
}

func (p *Peer) handleUnsubscribePeerState(msg []byte) {
	peerIDs, err := messages.UnmarshalUnsubPeerStateMsg(msg)
	if err != nil {
		p.log.Errorf("failed to unmarshal open connection message: %s", err)
		return
	}

	p.peersListener.RemoveInterestedPeer(peerIDs)
}

func (p *Peer) sendPeersOnline(peers []messages.PeerID) {
	msgs, err := p.enc.PeersOnline(peers)
	if err != nil {
		p.log.Errorf("failed to marshal peers online message: %s", err)
		return
	}

	for n, msg := range msgs {
		if _, err := p.Write(p.ctx, msg); err != nil {
			p.log.Errorf("failed to write %d. peers online message: %s", n, err)
		}
	}
}

func (p *Peer) sendPeersWentOffline(peers []messages.PeerID) {
	p.notificationMutex.Lock()
	defer p.notificationMutex.Unlock()

	msgs, err := p.enc.PeersWentOffline(peers)
	if err != nil {
		p.log.Errorf("failed to marshal peers went offline message: %s", err)
		return
	}

	for n, msg := range msgs {
		if _, err := p.Write(p.ctx, msg); err != nil {
			p.log.Errorf("failed to write %d. peers went offline message: %s", n, err)
		}
	}
}

// newHealthcheckSender returns the stock sender, or for an aligned connection one that
// sends on the peer's phase from the start.
func (p *Peer) newHealthcheckSender() *healthcheck.Sender {
	if p.alignedPeriod == 0 {
		return healthcheck.NewSender(p.log)
	}
	return healthcheck.NewAlignedSender(p.log, healthcheck.AlignedSchedule{
		Period: p.alignedPeriod,
		Phase:  alignedhb.Phase(p.id, p.alignedPeriod),
	})
}

func (p *Peer) enqueueTransport(bufPtr *[]byte) {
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
		p.log.Tracef("drop the oldest queued transport message: send queue is full")
	default:
	}
}

func (p *Peer) sendLoop(ctx context.Context) {
	defer p.drainSendQueue()

	batchSize := max(p.conn.BatchSize(), 1)
	queued := make([]*[]byte, 0, batchSize)
	bufs := make([][]byte, 0, batchSize)
	for {
		select {
		case bufPtr := <-p.sendQueue:
			queued = p.takeQueued(append(queued[:0], bufPtr), batchSize)
			n, err := p.writeBatch(ctx, queued, bufs)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				p.log.Error("failed to write transport message")
				p.log.Debugf("transport message write error: %s", err)
				continue
			}
			p.metrics.TransferBytesSent.Add(ctx, int64(n))
		case <-ctx.Done():
			return
		}
	}
}

func (p *Peer) takeQueued(queued []*[]byte, limit int) []*[]byte {
	for len(queued) < limit {
		select {
		case bufPtr := <-p.sendQueue:
			queued = append(queued, bufPtr)
		default:
			return queued
		}
	}
	return queued
}

func (p *Peer) writeBatch(ctx context.Context, queued []*[]byte, bufs [][]byte) (int, error) {
	bufs = bufs[:0]
	for _, bufPtr := range queued {
		bufs = append(bufs, *bufPtr)
	}

	p.connMu.RLock()
	n, err := p.conn.WriteBatch(ctx, bufs)
	p.connMu.RUnlock()

	for _, bufPtr := range queued {
		msgBufPool.Put(bufPtr)
	}
	clear(queued)
	clear(bufs)
	return n, err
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
