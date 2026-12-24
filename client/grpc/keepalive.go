package grpc

import (
	"errors"
	"net"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/shared/alignedhb"
	"github.com/netbirdio/netbird/shared/alignedhb/keepalive"
)

const (
	// stockKeepaliveTime is the gRPC keepalive ping time of clients without
	// the aligned heartbeat.
	stockKeepaliveTime = 30 * time.Second
	// keepaliveTimeout is how long a gRPC keepalive ping waits for its ack.
	keepaliveTimeout = 10 * time.Second
)

// clientPeriod returns the aligned heartbeat period this client asks for.
// A var so tests can turn the request on outside mobile builds.
var clientPeriod = alignedhb.ClientPeriod

// TCPKeepAlive follows the TCP keepalive of the connection a gRPC client
// dialed to the aligned heartbeat answer of its stream. A new connection
// starts stock and an aligned answer switches it. It is never restored: a
// later stock answer on the same connection, as behind a proxy in front of
// mixed server versions, still has the gRPC ping to check the link. The zero
// value is ready to use, and a nil *TCPKeepAlive does nothing.
type TCPKeepAlive struct {
	mu     sync.Mutex
	conn   net.Conn
	period time.Duration
}

// SetClientPeriodForTest replaces the source of the aligned heartbeat period
// that dials ask for, so tests can dial through CreateConnection as a build
// that asks. Tests only: it writes without a lock and must not run while dials
// run. The returned func restores the previous source.
func SetClientPeriodForTest(f func() (time.Duration, bool)) (restore func()) {
	prev := clientPeriod
	clientPeriod = f
	return func() { clientPeriod = prev }
}

// Track makes conn the connection to tune. It was dialed stock, and the
// stream that confirms the heartbeat on it has yet to open.
func (k *TCPKeepAlive) Track(conn net.Conn) {
	if k == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.conn = conn
	k.period = 0
}

// SetAligned switches the current connection to the keepalive for heartbeats
// every period.
func (k *TCPKeepAlive) SetAligned(period time.Duration) {
	if k == nil || period <= 0 {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.conn == nil || k.period == period {
		return
	}
	err := keepalive.SetAligned(k.conn, period)
	switch {
	case errors.Is(err, keepalive.ErrNotTCP):
		return
	case err != nil:
		log.Debugf("failed to set TCP keepalive for heartbeat period %s: %v", period, err)
		return
	}
	k.period = period
}

// Applied returns the heartbeat period the keepalive of the current connection
// is set for, zero while it is stock.
func (k *TCPKeepAlive) Applied() time.Duration {
	if k == nil {
		return 0
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.period
}

// KeepaliveTime returns the gRPC keepalive ping time of a new connection. A
// client that asks for the aligned heartbeat pings only after the receive
// timeout of its period, so a ping never lands between two heartbeats. It
// keeps that time on a server that answers stock: a redial would compute the
// network map and register on Signal twice. The Management and Signal clients
// fill the silence there with their own checks. Other clients keep the stock
// time.
func KeepaliveTime() time.Duration {
	period, ok := clientPeriod()
	if !ok {
		return stockKeepaliveTime
	}
	return alignedhb.ReceiveTimeout(period)
}
