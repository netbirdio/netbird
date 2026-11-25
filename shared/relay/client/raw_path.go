package client

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/shared/relay/messages"
	"github.com/netbirdio/netbird/shared/relay/rawpath"
)

const (
	EnvRelayRawPath = "NB_RELAY_RAW_PATH"

	rawDefaultMTU     = 1280
	wireGuardOverhead = 32
	rawProbeRetryMin  = 500 * time.Millisecond
	rawProbeRetryMax  = 30 * time.Second
	rawProbeAfterAck  = 250 * time.Millisecond
)

type rawConn interface {
	ExportRawKey() (rawpath.Key, error)
	WriteRaw(b []byte) (int, error)
	ReadRaw(ctx context.Context, b []byte) (int, error)
}

type rawPath struct {
	log     *log.Entry
	session *session
	conn    rawConn
	version messages.ProtocolVersion
	key     rawpath.Key
	probeID messages.RawProbeID

	probeSize  int
	maxPayload int

	up        atomic.Bool
	lastBound atomic.Int64
	txPackets atomic.Uint64
	rxPackets atomic.Uint64
	kick      chan struct{}

	mu       sync.RWMutex
	echo     messages.RawNonce
	toRelay  map[messages.PeerID]messages.SessionPeerID
	toClient map[messages.SessionPeerID]messages.PeerID
}

func newRawPath(s *session, conn rawConn, mtu uint16) (*rawPath, error) {
	key, err := conn.ExportRawKey()
	if err != nil {
		return nil, err
	}

	if mtu == 0 {
		mtu = rawDefaultMTU
	}
	maxPayload := int(mtu) + wireGuardOverhead

	r := &rawPath{
		log:        s.log,
		session:    s,
		conn:       conn,
		version:    s.encoder.Version(),
		key:        key,
		probeID:    key.ProbeID(),
		probeSize:  messages.RawTransportHeaderSize + maxPayload,
		maxPayload: maxPayload,
		kick:       make(chan struct{}, 1),
		toRelay:    make(map[messages.PeerID]messages.SessionPeerID),
		toClient:   make(map[messages.SessionPeerID]messages.PeerID),
	}
	if _, err := rand.Read(r.echo[:]); err != nil {
		return nil, fmt.Errorf("generate probe nonce: %w", err)
	}
	return r, nil
}

func (r *rawPath) AddPeer(id messages.PeerID) {
	toRelay := r.key.ToRelay(id)
	toClient := r.key.ToClient(id)

	r.mu.Lock()
	defer r.mu.Unlock()

	r.toRelay[id] = toRelay
	r.toClient[toClient] = id
}

func (r *rawPath) Write(dst messages.PeerID, payload []byte) bool {
	if !r.up.Load() || len(payload) > r.maxPayload {
		return false
	}

	r.mu.RLock()
	sessionID, ok := r.toRelay[dst]
	r.mu.RUnlock()
	if !ok {
		return false
	}

	msg := messages.MarshalRawTransport(r.version, sessionID, payload)
	if _, err := r.conn.WriteRaw(msg); err != nil {
		r.log.Tracef("raw path write failed: %s", err)
		return false
	}
	r.txPackets.Add(1)
	return true
}

func (r *rawPath) ReadLoop(ctx context.Context) {
	pool := r.session.client.bufPool
	for {
		bufPtr := pool.Get().(*[]byte)
		buf := *bufPtr
		n, err := r.conn.ReadRaw(ctx, buf)
		if err != nil {
			pool.Put(bufPtr)
			r.log.Debugf("raw path read loop stopped: %s", err)
			return
		}

		if !r.handlePacket(buf[:n], bufPtr) {
			return
		}
	}
}

func (r *rawPath) ProbeLoop(ctx context.Context) {
	retry := rawProbeRetryMin
	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-r.kick:
			timer.Reset(rawProbeAfterAck)
			continue
		case <-timer.C:
		}

		if r.up.Load() && time.Since(time.Unix(0, r.lastBound.Load())) > rawpath.PathTimeout {
			r.setUp(false)
		}

		r.sendProbe()

		if r.up.Load() {
			retry = rawProbeRetryMin
			timer.Reset(rawpath.ProbeInterval)
			continue
		}
		timer.Reset(retry)
		retry = min(retry*2, rawProbeRetryMax)
	}
}

func (r *rawPath) handlePacket(msg []byte, bufPtr *[]byte) bool {
	pool := r.session.client.bufPool

	if err := messages.ValidateConnectionVersion(msg, r.version); err != nil {
		pool.Put(bufPtr)
		return true
	}

	msgType, err := messages.DetermineRawMessageType(msg)
	if err != nil {
		pool.Put(bufPtr)
		return true
	}

	switch msgType {
	case messages.MsgTypeRawProbeReply:
		r.handleProbeReply(msg)
	case messages.MsgTypeRawTransport:
		return r.handleTransport(msg, bufPtr)
	}

	pool.Put(bufPtr)
	return true
}

func (r *rawPath) handleTransport(msg []byte, bufPtr *[]byte) bool {
	sessionID, payload, err := messages.UnmarshalRawTransport(msg)
	if err != nil {
		r.session.client.bufPool.Put(bufPtr)
		return true
	}

	r.mu.RLock()
	peerID, ok := r.toClient[sessionID]
	r.mu.RUnlock()
	if !ok {
		r.session.client.bufPool.Put(bufPtr)
		return true
	}
	r.rxPackets.Add(1)
	return r.session.DeliverTransport(peerID, payload, bufPtr)
}

func (r *rawPath) handleProbeReply(msg []byte) {
	reply, err := messages.UnmarshalRawProbeReply(msg)
	if err != nil {
		r.log.Debugf("failed to parse raw probe reply: %s", err)
		return
	}

	r.mu.RLock()
	expected := r.echo
	r.mu.RUnlock()
	if reply.Echo != expected {
		return
	}

	if reply.Bound {
		r.lastBound.Store(time.Now().UnixNano())
		r.setUp(true)
		return
	}

	r.setUp(false)
	ack := messages.MarshalRawProbeAck(r.version, reply.Nonce)
	if _, err := r.session.conn.Write(ack); err != nil {
		r.log.Debugf("failed to send raw probe ack: %s", err)
		return
	}

	select {
	case r.kick <- struct{}{}:
	default:
	}
}

func (r *rawPath) sendProbe() {
	probe := messages.RawProbe{ID: r.probeID, Up: r.up.Load()}
	if _, err := rand.Read(probe.Echo[:]); err != nil {
		r.log.Debugf("failed to generate raw probe nonce: %s", err)
		return
	}

	r.mu.Lock()
	r.echo = probe.Echo
	r.mu.Unlock()

	size := messages.RawProbeMinSize
	if !probe.Up {
		size = r.probeSize
	}

	if _, err := r.conn.WriteRaw(messages.MarshalRawProbe(r.version, probe, size)); err != nil {
		r.log.Debugf("failed to send raw probe: %s", err)
	}
}

func (r *rawPath) setUp(up bool) {
	if r.up.Swap(up) == up {
		return
	}
	if up {
		r.log.Infof("raw path to the relay is up")
		return
	}
	r.log.Infof("raw path to the relay is down, using the relay connection")
}

func rawPathEnabled() bool {
	val := os.Getenv(EnvRelayRawPath)
	if val == "" {
		return true
	}
	enabled, err := strconv.ParseBool(val)
	if err != nil {
		log.Warnf("failed to parse %s: %v", EnvRelayRawPath, err)
		return true
	}
	return enabled
}

func rawCapable(conn net.Conn) rawConn {
	if !rawPathEnabled() {
		return nil
	}
	rc, ok := conn.(rawConn)
	if !ok {
		return nil
	}
	return rc
}
