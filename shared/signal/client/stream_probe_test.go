package client

import (
	"context"
	"runtime"
	"sync"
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
// drop every unary Send (as a Send path broken past Signal or by a proxy would).
type probeTestSignal struct {
	*server.Server
	hideStreamEcho bool
	dropSend       bool
	streams        atomic.Int32
	sends          atomic.Int32
}

func (s *probeTestSignal) Send(ctx context.Context, msg *sigProto.EncryptedMessage) (*sigProto.EncryptedMessage, error) {
	s.sends.Add(1)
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
	md.Delete(sigProto.HeaderStreamVersion)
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

// overlapDetectingStream fails the probe writes it sees overlap: gRPC allows one
// SendMsg at a time per stream, so a second write while one is in flight would
// corrupt the stream. Each write yields a few times to widen the window in which
// an unserialized writer would enter.
type overlapDetectingStream struct {
	sigProto.SignalExchange_ConnectStreamClient
	inFlight atomic.Int32
	overlaps atomic.Int32
	writes   atomic.Int32
}

func (s *overlapDetectingStream) Send(*sigProto.EncryptedMessage) error {
	if s.inFlight.Add(1) > 1 {
		s.overlaps.Add(1)
	}
	for range 10 {
		runtime.Gosched()
	}
	s.inFlight.Add(-1)
	s.writes.Add(1)
	return nil
}

func TestRegisteredStreamSerializesProbeWrites(t *testing.T) {
	// The watchdog writes each probe from its own goroutine and the registration
	// probe may still be in flight, so writers race on one stream.
	raw := &overlapDetectingStream{}
	stream := &registeredStream{SignalExchange_ConnectStreamClient: raw}

	const writers, perWriter = 16, 50
	var wg sync.WaitGroup
	for range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range perWriter {
				assert.NoError(t, stream.write(&sigProto.EncryptedMessage{}))
			}
		}()
	}
	wg.Wait()

	require.Equal(t, int32(writers*perWriter), raw.writes.Load(), "every probe must reach the stream")
	assert.Zero(t, raw.overlaps.Load(), "probe writes must never overlap on one stream")
}

// heldStream holds every write until released, as a stream whose flow-control
// window is full would.
type heldStream struct {
	sigProto.SignalExchange_ConnectStreamClient
	release chan struct{}
}

func (s *heldStream) Send(*sigProto.EncryptedMessage) error {
	<-s.release
	return nil
}

// newProbeTestClient returns a client of a test Signal, for probes driven by hand.
func newProbeTestClient(t *testing.T) *GrpcClient {
	t.Helper()
	realServer, err := server.NewServer(context.Background(), otel.Meter(""))
	require.NoError(t, err)
	addr := serveTestSignalExchange(t, &probeTestSignal{Server: realServer})
	key, err := wgtypes.GenerateKey()
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	client, err := NewClient(ctx, addr, key, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// TestStreamReceiveProbeDoesNotWaitForAHeldWrite keeps the watchdog running when the
// stream stops taking writes: the probe must return at once, so the watchdog can
// count it as lost and reconnect, instead of blocking inside the write.
func TestStreamReceiveProbeDoesNotWaitForAHeldWrite(t *testing.T) {
	client := newProbeTestClient(t)
	held := &heldStream{release: make(chan struct{})}
	t.Cleanup(func() {
		close(held.release)
		client.watchdogWg.Wait()
	})
	probe := client.streamReceiveProbe(&registeredStream{SignalExchange_ConnectStreamClient: held, version: sigProto.StreamVersion})

	done := make(chan error, 1)
	go func() { done <- probe(context.Background()) }()
	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the probe must not wait for a write the stream holds")
	}
}

// TestRegistrationProbeWriteIsSerialized pins that the registration probe and
// SendToStream take the same write lock as the watchdog probes they can overlap with.
func TestRegistrationProbeWriteIsSerialized(t *testing.T) {
	client := newProbeTestClient(t)
	raw := &overlapDetectingStream{}
	stream := &registeredStream{SignalExchange_ConnectStreamClient: raw}
	client.setStream(stream)
	require.Eventually(t, client.Ready, 5*time.Second, 10*time.Millisecond, "SendToStream needs a ready connection")

	const writers, perWriter = 18, 50
	var wg sync.WaitGroup
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range perWriter {
				switch i % 3 {
				case 0:
					client.sendRegistrationProbe(context.Background(), stream, nil)
				case 1:
					assert.NoError(t, stream.write(&sigProto.EncryptedMessage{}))
				default:
					assert.NoError(t, client.SendToStream(&sigProto.EncryptedMessage{}))
				}
			}
		}()
	}
	wg.Wait()

	require.Equal(t, int32(writers*perWriter), raw.writes.Load(), "every probe must reach the stream")
	assert.Zero(t, raw.overlaps.Load(), "no write on the stream may overlap another")
}
