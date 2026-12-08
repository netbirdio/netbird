package client

import (
	"encoding/base64"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	nbgrpc "github.com/netbirdio/netbird/client/grpc"
	"github.com/netbirdio/netbird/flow/proto"
	"github.com/netbirdio/netbird/shared/alignedhb"
	"github.com/netbirdio/netbird/shared/relay/messages"
)

// alignedHeartbeat is the aligned heartbeat side of a flow client: the request
// sent on the initiator of each stream, and the period the receiver confirmed
// on the current one. A stream runs stock until the receiver confirms.
type alignedHeartbeat struct {
	publicKey []byte
	request   func() (time.Duration, bool)
	keepAlive *nbgrpc.TCPKeepAlive
	period    atomic.Int64
	beats     chan struct{}
}

func newAlignedHeartbeat(publicKey []byte) *alignedHeartbeat {
	return &alignedHeartbeat{
		publicKey: publicKey,
		request:   alignedhb.ClientPeriod,
		keepAlive: &nbgrpc.TCPKeepAlive{},
		beats:     make(chan struct{}, 1),
	}
}

// askedPeriod returns the period this client asks for, ok false for none. The
// receiver derives the phase from the public key, so there is no request
// without one.
func (a *alignedHeartbeat) askedPeriod() (time.Duration, bool) {
	if a.request == nil || len(a.publicKey) == 0 {
		return 0, false
	}
	return a.request()
}

// initiator returns the first message of a stream, with the request and the
// public key when this client asks.
func (a *alignedHeartbeat) initiator() *proto.FlowEvent {
	event := &proto.FlowEvent{IsInitiator: true}
	period, ok := a.askedPeriod()
	if !ok {
		return event
	}
	event.PublicKey = a.publicKey
	event.AlignedHeartbeat = &proto.AlignedHeartbeatRequest{PeriodSeconds: alignedhb.PeriodSeconds(period)}
	return event
}

// streamEnded drops the period of a stream that ended: each stream is
// confirmed on its own.
func (a *alignedHeartbeat) streamEnded() {
	a.period.Store(0)
}

// applyAnswer reads the answer from the initiator ack. No answer, on a stream
// that asked, leaves the stream stock.
func (a *alignedHeartbeat) applyAnswer(ack *proto.FlowEventAck) {
	if _, asked := a.askedPeriod(); !asked {
		return
	}
	config := ack.GetAlignedHeartbeat()
	if config.GetPeriodSeconds() == 0 {
		log.Infof("flow receiver answered stock, the stream runs stock")
		return
	}
	period := alignedhb.ClampPeriod(time.Duration(config.GetPeriodSeconds()) * time.Second)
	a.period.Store(int64(period))
	a.keepAlive.SetAligned(period)
	peerID := messages.HashID(base64.StdEncoding.EncodeToString(a.publicKey))
	log.Infof("aligned heartbeat on the flow stream, period %s, phase %d ms", period, alignedhb.Phase(peerID, period).Milliseconds())
}

// confirmedPeriod returns the period the receiver confirmed on the current
// stream, zero while it runs stock or no stream is open.
func (a *alignedHeartbeat) confirmedPeriod() time.Duration {
	return time.Duration(a.period.Load())
}

// signalHeartbeat passes a receiver heartbeat to the reader of beats. A signal
// that is not read yet covers this one.
func (a *alignedHeartbeat) signalHeartbeat() {
	select {
	case a.beats <- struct{}{}:
	default:
	}
}
