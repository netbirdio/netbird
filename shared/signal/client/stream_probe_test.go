package client

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/metadata"

	sigProto "github.com/netbirdio/netbird/shared/signal/proto"
	"github.com/netbirdio/netbird/signal/server"
)

// probeTestSignal is a real Signal that counts streams, can hide the stream echo
// request from Signal (as a Signal released before it would ignore it), and can
// drop every unary Send (as a Send path broken by NATS or Envoy would).
type probeTestSignal struct {
	*server.Server
	hideStreamEcho bool
	dropSend       bool
	streams        atomic.Int32
}

func (s *probeTestSignal) Send(ctx context.Context, msg *sigProto.EncryptedMessage) (*sigProto.EncryptedMessage, error) {
	if s.dropSend {
		return &sigProto.EncryptedMessage{}, nil
	}
	return s.Server.Send(ctx, msg)
}

func (s *probeTestSignal) ConnectStream(stream sigProto.SignalExchange_ConnectStreamServer) error {
	s.streams.Add(1)
	if !s.hideStreamEcho {
		return s.Server.ConnectStream(stream)
	}
	md, _ := metadata.FromIncomingContext(stream.Context())
	md = md.Copy()
	md.Delete(sigProto.HeaderStreamEcho)
	ctx := metadata.NewIncomingContext(stream.Context(), md)
	return s.Server.ConnectStream(&legacyStream{SignalExchange_ConnectStreamServer: stream, ctx: ctx})
}

// runWatchdogProbes connects a client with short watchdog timings to srv, waits
// until several watchdog probes came back, and returns how many streams it opened.
func runWatchdogProbes(t *testing.T, srv *probeTestSignal) int32 {
	t.Helper()
	addr := serveTestSignalExchange(t, srv)

	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	client, err := NewClient(ctx, addr, key, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	client.watchdog = watchdogTimings{
		idleThreshold: 300 * time.Millisecond,
		probeTimeout:  time.Second,
		interval:      100 * time.Millisecond,
	}

	var echoes atomic.Int32
	self := key.PublicKey().String()
	// Stop Receive before Close runs (cleanups are LIFO), so the two never overlap.
	receiveDone := make(chan struct{})
	go func() {
		defer close(receiveDone)
		_ = client.Receive(ctx, func(msg *sigProto.Message) error {
			if msg.GetBody().GetType() == sigProto.Body_HEARTBEAT && msg.GetKey() == self {
				echoes.Add(1)
			}
			return nil
		})
	}()
	t.Cleanup(func() {
		cancel()
		<-receiveDone
	})

	// The registration probe comes back first, then one probe per idle threshold.
	// Five echoes span several probe timeouts, so a probe that never came back
	// would have torn the stream down by then.
	require.Eventually(t, func() bool { return echoes.Load() >= 5 }, 15*time.Second, 50*time.Millisecond,
		"watchdog probes must keep coming back")
	return srv.streams.Load()
}

// TestWatchdogProbesTheStreamWhenSignalEchoes reproduces the false positive the
// stream probe removes: with the Send path dropping messages but the stream
// healthy, a probe through Send never returns and the watchdog tears down a
// stream that works. Probing the stream itself keeps it.
func TestWatchdogProbesTheStreamWhenSignalEchoes(t *testing.T) {
	realServer, err := server.NewServer(context.Background(), otel.Meter(""))
	require.NoError(t, err)

	streams := runWatchdogProbes(t, &probeTestSignal{Server: realServer, dropSend: true})
	assert.Equal(t, int32(1), streams, "a healthy stream must not be torn down when only Send is broken")
}

// TestWatchdogProbesThroughSendWithoutStreamEcho keeps a new client working with
// a Signal that does not confirm stream echoes: it must probe through Send, which
// that Signal routes back onto the stream, instead of writing probes that are
// never answered.
func TestWatchdogProbesThroughSendWithoutStreamEcho(t *testing.T) {
	realServer, err := server.NewServer(context.Background(), otel.Meter(""))
	require.NoError(t, err)

	streams := runWatchdogProbes(t, &probeTestSignal{Server: realServer, hideStreamEcho: true})
	assert.Equal(t, int32(1), streams, "the stream must not be torn down when Signal only answers through Send")
}
