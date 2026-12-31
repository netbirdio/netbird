package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cenkalti/backoff/v4"
	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	gproto "google.golang.org/protobuf/proto"

	nbgrpc "github.com/netbirdio/netbird/client/grpc"
	"github.com/netbirdio/netbird/client/hbwatch"
	"github.com/netbirdio/netbird/client/netevents"
	"github.com/netbirdio/netbird/encryption"
	"github.com/netbirdio/netbird/shared/alignedhb"
	"github.com/netbirdio/netbird/shared/management/client"
	"github.com/netbirdio/netbird/shared/peerauth"
	"github.com/netbirdio/netbird/shared/relay/messages"
	"github.com/netbirdio/netbird/shared/signal/proto"
	"github.com/netbirdio/netbird/util/wsproxy"
)

const (
	// receiveInactivityThreshold is how long the receive stream may be silent
	// before the watchdog actively probes it. The gRPC transport can stay
	// healthy (keepalive satisfied) while the server stops delivering messages,
	// which the transport layer cannot detect.
	receiveInactivityThreshold = 30 * time.Second
	// receiveProbeTimeout is how long the watchdog waits for its self-addressed
	// probe to round-trip back on the stream before declaring the receive
	// direction dead.
	receiveProbeTimeout = 10 * time.Second
	// receiveWatchdogInterval is how often the watchdog evaluates the stream.
	receiveWatchdogInterval = 10 * time.Second
	// defaultRegistrationTimeout bounds the wait for a new stream's registration header.
	// It is generous on purpose: a Signal under load registers slowly, and giving up
	// early only adds another registration to its queue. After a network change the
	// engine restarts the client if Signal is not back 30s after the redial, so base
	// plus jitter leaves at least 5s of that window for dialing Signal.
	defaultRegistrationTimeout = 15 * time.Second
	// registrationTimeoutJitter widens the bound per client, so a fleet that
	// connected together does not give up together.
	registrationTimeoutJitter = 10 * time.Second
	// defaultStreamWriteTimeout bounds a message write on the stream before the
	// message fails.
	defaultStreamWriteTimeout = 5 * time.Second
)

// jitteredRegistrationTimeout draws this client's registration timeout.
func jitteredRegistrationTimeout() time.Duration {
	return defaultRegistrationTimeout + rand.N(registrationTimeoutJitter)
}

// errReceiveStreamStalled is reported when the receive stream is transport-alive
// but no longer delivering messages, so the stream is torn down to reconnect.
var errReceiveStreamStalled = errors.New("signal receive stream stalled")

var errStreamWriteTimeout = errors.New("signal stream write timed out")

// errNoMessageStream fails a message while a Signal that speaks the stream has none
// registered: it waits for the next stream instead of taking unary Send.
var errNoMessageStream = errors.New("no signal stream to write on")

// watchdogTimings holds the receive watchdog's thresholds. A zero field takes
// its package default.
type watchdogTimings struct {
	idleThreshold time.Duration
	probeTimeout  time.Duration
	interval      time.Duration
}

func (t watchdogTimings) withDefaults() watchdogTimings {
	if t.idleThreshold == 0 {
		t.idleThreshold = receiveInactivityThreshold
	}
	if t.probeTimeout == 0 {
		t.probeTimeout = receiveProbeTimeout
	}
	if t.interval == 0 {
		t.interval = receiveWatchdogInterval
	}
	return t
}

// receiveProbe sends one watchdog probe that should come back on the receive stream.
type receiveProbe func(ctx context.Context) error

// ConnStateNotifier is a wrapper interface of the status recorder
type ConnStateNotifier interface {
	MarkSignalDisconnected(error)
	MarkSignalConnected()
}

// GrpcClient Wraps the Signal Exchange Service gRpc client
type GrpcClient struct {
	key        wgtypes.Key
	publicKey  wgtypes.Key
	sharedKeys *encryption.SharedKeyCache
	realClient proto.SignalExchangeClient
	signalConn *grpc.ClientConn
	ctx        context.Context
	// serverURL is the address the client dialed, named to hbwatch.
	serverURL string
	// stream is the registered stream SendToStream writes on, guarded by mux.
	stream *registeredStream
	// connectedCh used to notify goroutines waiting for the connection to the Signal stream
	connectedCh chan struct{}
	mux         sync.Mutex
	// StreamConnected indicates whether this client is StreamConnected to the Signal stream
	status Status

	connStateCallback     ConnStateNotifier
	connStateCallbackLock sync.RWMutex

	// netMgr gates the Receive retry loop on OS-reported network
	// availability and sweeps the transport on network change.
	netMgr *netevents.Manager

	onReconnectedListenerFn func()

	decryptionWorker       *Worker
	decryptionWorkerCancel context.CancelFunc
	decryptionWg           sync.WaitGroup

	// lastReceived holds the Unix-nano timestamp of the last message read from
	// the receive stream, used by the receive watchdog.
	lastReceived atomic.Int64
	// receiveStalled is set by the receive watchdog when the stream is
	// transport-alive but no longer delivering messages. It is the source of
	// truth IsHealthy reads, and is cleared once any frame is received again.
	receiveStalled atomic.Bool
	// receiveHandoffBlocked is set while the receive loop is parked handing a
	// message to a busy decryption worker. The loop stops calling Recv (and
	// markReceived) in that window, so the stream looks silent though it is
	// healthy. The watchdog reads this to avoid misreading self-inflicted
	// receive backpressure as a dead stream: reconnecting cannot help, since the
	// new stream feeds the same worker, and only triggers a reconnect storm.
	receiveHandoffBlocked atomic.Bool
	watchdogWg            sync.WaitGroup
	watchdog              watchdogTimings

	registrationTimeout time.Duration

	// alignedPeriod is the heartbeat period Signal confirmed on the current
	// stream in nanoseconds, zero without an aligned answer.
	alignedPeriod atomic.Int64
	// tcpKeepAlive follows the TCP keepalive of the connection to the answer.
	tcpKeepAlive nbgrpc.TCPKeepAlive
	// alignedRequest returns the aligned heartbeat period this client asks
	// for, ok false for none. Nil asks for none.
	alignedRequest func() (period time.Duration, ok bool)

	auth authCredentials
	// cancelStream closes the current stream, guarded by mux.
	cancelStream context.CancelFunc
	// messageStream is the stream messages are written on, nil when there is none
	// or Signal did not confirm stream version 1. Guarded by mux.
	messageStream *registeredStream
	// signalStreamVersion is the stream version Signal confirmed at the last
	// registration, kept across stream ends; valid once signalVersionKnown is set.
	// Guarded by mux.
	signalStreamVersion int
	signalVersionKnown  bool
	// streamWriteTimeout bounds a message write on the stream before the message
	// fails.
	streamWriteTimeout time.Duration
}

// Option configures optional GrpcClient behavior.
type Option func(*GrpcClient)

// WithNetEvents injects the OS network event handling.
func WithNetEvents(events *netevents.Manager) Option {
	return func(c *GrpcClient) { c.netMgr = events }
}

// WithAuthKey sets the key that signs the proof presented with the auth token.
func WithAuthKey(key *peerauth.PrivateKey) Option {
	return func(c *GrpcClient) { c.auth.key = key }
}

// NewClient creates a new Signal client
func NewClient(ctx context.Context, addr string, key wgtypes.Key, tlsEnabled bool, opts ...Option) (*GrpcClient, error) {
	// Options apply before dialing: the sweeper must wrap the first connection too.
	c := &GrpcClient{
		ctx:                   ctx,
		key:                   key,
		publicKey:             key.PublicKey(),
		sharedKeys:            encryption.NewSharedKeyCache(key),
		mux:                   sync.Mutex{},
		status:                StreamDisconnected,
		connStateCallbackLock: sync.RWMutex{},
		registrationTimeout:   jitteredRegistrationTimeout(),
		streamWriteTimeout:    defaultStreamWriteTimeout,
		auth:                  authCredentials{hostname: signalHostname(addr)},
	}
	for _, opt := range opts {
		opt(c)
	}

	c.serverURL = addr
	var extraOpts []grpc.DialOption
	var sweeper nbgrpc.Sweeper
	if c.netMgr != nil {
		sweeper = c.netMgr
	}
	extraOpts = append(extraOpts, nbgrpc.WithDialHooks(sweeper, &c.tcpKeepAlive))

	c.alignedRequest = alignedhb.ClientPeriod

	var conn *grpc.ClientConn
	operation := func() error {
		var err error
		conn, err = nbgrpc.CreateConnection(ctx, addr, tlsEnabled, wsproxy.SignalComponent, extraOpts...)
		if err != nil {
			return fmt.Errorf("create connection: %w", err)
		}
		return nil
	}

	err := nbgrpc.Retry(ctx, operation, nbgrpc.Backoff(ctx), nil)
	if err != nil {
		log.Errorf("failed to connect to the signalling server: %v", err)
		return nil, err
	}

	log.Debugf("connected to Signal Service: %v", conn.Target())

	c.signalConn = conn
	c.realClient = proto.NewSignalExchangeClient(conn)
	return c, nil
}

func (c *GrpcClient) StreamConnected() bool {
	return c.GetStatus() == StreamConnected
}

func (c *GrpcClient) GetStatus() Status {
	c.mux.Lock()
	defer c.mux.Unlock()
	return c.status
}

// Close Closes underlying connections to the Signal Exchange
func (c *GrpcClient) Close() error {
	if c.decryptionWorkerCancel != nil {
		c.decryptionWorkerCancel()
	}
	c.decryptionWg.Wait()
	c.decryptionWorker = nil
	c.sharedKeys.Close()

	return c.signalConn.Close()
}

// UpdateAuthToken sets the auth token presented on every Signal call from now on. An empty token
// stops presenting one, as Management does when it issues no auth token. When a token appears or
// is withdrawn the stream reconnects, since Signal records at registration whether the peer
// authenticated: a legacy registration leaves the peer ID open to legacy callers, and an
// authenticated one refuses the peer's own legacy calls. A rotated token renews the open stream.
func (c *GrpcClient) UpdateAuthToken(token []byte) {
	switch c.auth.update(token) {
	case tokenUnchanged:
		return
	case tokenRotated:
		c.renewStreamToken()
		return
	case tokenAppearedOrWithdrawn:
	}
	c.mux.Lock()
	cancel := c.cancelStream
	c.mux.Unlock()
	if cancel != nil {
		log.Infof("auth token issued or withdrawn, reconnecting the Signal stream")
		cancel()
	}
}

// renewStreamToken writes a probe with the current credentials on the message stream,
// so Signal extends the stream past the token it registered with. Without one, Signal
// does not close the stream at the token expiry. A lost renewal closes the stream at
// that expiry, and the client reconnects with the current token.
func (c *GrpcClient) renewStreamToken() {
	stream := c.currentMessageStream()
	if stream == nil {
		return
	}
	creds, err := c.auth.probeCredentials(time.Now())
	if err != nil || creds == nil {
		log.Debugf("no signal credentials to renew the stream with: %v", err)
		return
	}
	msg, err := c.selfProbe(creds)
	if err != nil {
		log.Debugf("failed to build the signal token renewal probe: %v", err)
		return
	}
	go func() {
		if err := writeWithin(c.ctx, stream, msg, c.streamWriteTimeout); err != nil {
			log.Debugf("failed to renew the signal stream token: %v", err)
		}
	}()
}

func (c *GrpcClient) setMessageStream(stream *registeredStream) {
	c.mux.Lock()
	defer c.mux.Unlock()
	c.messageStream = stream
}

// retireMessageStream stops writing messages on stream, unless another stream has
// already replaced it.
func (c *GrpcClient) retireMessageStream(stream *registeredStream) {
	c.mux.Lock()
	defer c.mux.Unlock()
	if c.messageStream == stream {
		c.messageStream = nil
	}
}

func (c *GrpcClient) currentMessageStream() *registeredStream {
	c.mux.Lock()
	defer c.mux.Unlock()
	return c.messageStream
}

// setSignalStreamVersion records the stream version Signal confirmed at registration.
func (c *GrpcClient) setSignalStreamVersion(version int) {
	c.mux.Lock()
	defer c.mux.Unlock()
	c.signalStreamVersion = version
	c.signalVersionKnown = true
}

// messageRoute returns the stream to write a message on, or whether the message goes
// through unary Send, which only a Signal that confirmed no stream version gets.
func (c *GrpcClient) messageRoute() (stream *registeredStream, unary bool) {
	c.mux.Lock()
	defer c.mux.Unlock()
	if c.messageStream != nil {
		return c.messageStream, false
	}
	return nil, c.signalVersionKnown && c.signalStreamVersion == 0
}

func (c *GrpcClient) setCancelStream(cancel context.CancelFunc) {
	c.mux.Lock()
	defer c.mux.Unlock()
	c.cancelStream = cancel
}

// SetConnStateListener set the ConnStateNotifier
func (c *GrpcClient) SetConnStateListener(notifier ConnStateNotifier) {
	c.connStateCallbackLock.Lock()
	defer c.connStateCallbackLock.Unlock()
	c.connStateCallback = notifier
}

// defaultBackoff is a basic backoff mechanism for general issues
func defaultBackoff(ctx context.Context) backoff.BackOff {
	return backoff.WithContext(&backoff.ExponentialBackOff{
		InitialInterval:     800 * time.Millisecond,
		RandomizationFactor: 1,
		Multiplier:          1.7,
		MaxInterval:         10 * time.Second,
		MaxElapsedTime:      3 * 30 * 24 * time.Hour, // 3 months
		Stop:                backoff.Stop,
		Clock:               backoff.SystemClock,
	}, ctx)
}

// Receive Connects to the Signal Exchange message stream and starts receiving messages.
// The messages will be handled by msgHandler function provided.
// This function is blocking and reconnects to the Signal Exchange if errors occur (e.g. Exchange restart)
// The connection retry logic will try to reconnect for 30 min and if wasn't successful will propagate the error to the function caller.
func (c *GrpcClient) Receive(ctx context.Context, msgHandler func(msg *proto.Message) error) error {

	backOff := c.netMgr.QuickRetryBackoff(ctx, defaultBackoff(ctx))

	operation := func() error {
		// suspend reconnect attempts while the OS reports no usable network.
		// Wait only errors on a cancelled context, which means shutdown, so
		// stop the loop without reporting a failure.
		if waited, err := c.netMgr.Wait(ctx); err != nil {
			log.Debugf("signal connection context has been canceled while offline, this usually indicates shutdown")
			return nil
		} else if waited {
			backOff.Reset()
			// dials attempted while offline grew the channel's internal backoff;
			// reset it too, or the reconnect waits out that timer first
			c.signalConn.ResetConnectBackoff()
		}

		c.notifyStreamDisconnected()

		connState := c.signalConn.GetState()
		log.Debugf("signal connection state %v", connState)
		if connState == connectivity.Shutdown {
			return backoff.Permanent(fmt.Errorf("connection to signal has been shut down"))
		}
		if !(connState == connectivity.Ready || connState == connectivity.Idle) {
			// A dial may already be in flight (e.g. triggered by another RPC
			// after a network change); wait for it to settle and proceed if
			// the channel became usable, instead of burning a backoff round on
			// a successful dial. A failed dial errors out as before.
			c.signalConn.WaitForStateChange(ctx, connState)
			connState = c.signalConn.GetState()
			if !(connState == connectivity.Ready || connState == connectivity.Idle) {
				return fmt.Errorf("connection to signal is not ready and in %s state", connState)
			}
		}

		// connect to Signal stream identifying ourselves with a public WireGuard key
		// todo once the key rotation logic has been implemented, consider changing to some other identifier (received from management)
		streamCtx, cancelStream := context.WithCancel(ctx)
		defer cancelStream()
		c.setCancelStream(cancelStream)
		defer c.setCancelStream(nil)
		stream, err := c.connect(streamCtx, cancelStream, c.key.PublicKey().String())
		if err != nil {
			log.Warnf("disconnected from the Signal Exchange due to an error: %v", err)
			return err
		}

		c.setSignalStreamVersion(stream.version)
		if stream.version >= 1 {
			c.setMessageStream(stream)
			defer c.setMessageStream(nil)
			// A rotation during the registration found no stream to renew.
			if c.auth.rotatedSince(stream.creds) {
				c.renewStreamToken()
			}
		}
		c.notifyStreamConnected()

		log.Infof("connected to the Signal Service stream")
		c.notifyConnected()

		// Start worker pool if not already started
		c.startEncryptionWorker(msgHandler)

		// Guard the receive direction: the transport can stay healthy while the
		// server stops delivering messages. The watchdog reconnects via cancelStream.
		// It probes on the stream itself when Signal echoes there, otherwise through
		// Send, which an older Signal routes back onto the stream.
		probe := c.sendReceiveProbe
		if stream.version >= 1 {
			probe = c.streamReceiveProbe(stream)
		}
		c.markReceived()
		c.watchdogWg.Add(1)
		go func() {
			defer c.watchdogWg.Done()
			c.watchReceiveStream(streamCtx, cancelStream, probe)
		}()

		// A stale stream is cancelled and the retry loop reconnects.
		unregisterStale := hbwatch.Register(hbwatch.Signal, hbwatch.Registration{
			Kind:          hbwatch.ActionReconnect,
			Stale:         c.staleReconnect(cancelStream),
			Addr:          c.serverURL,
			AlignedPeriod: c.getAlignedPeriod(),
		})
		defer unregisterStale()

		// start receiving messages from the Signal stream (from other peers through signal)
		err = c.receive(stream)

		cancelStream()
		c.watchdogWg.Wait()

		if err != nil {
			// Check the parent context, not streamCtx: a watchdog-triggered
			// cancelStream must reconnect, only a parent cancel is shutdown.
			if ctx.Err() != nil {
				log.Debugf("signal connection context has been canceled, this usually indicates shutdown")
				return nil
			}
			// we need this reset because after a successful connection and a consequent error, backoff lib doesn't
			// reset times and next try will start with a long delay
			backOff.Reset()
			c.notifyDisconnected(err)
			log.Warnf("disconnected from the Signal service but will retry silently. Reason: %v", err)
			return err
		}

		return nil
	}

	err := nbgrpc.Retry(ctx, operation, backOff, c.netMgr)
	if err != nil {
		log.Errorf("exiting the Signal service connection retry loop due to the unrecoverable error: %v", err)
		return err
	}

	return nil
}

func (c *GrpcClient) notifyStreamDisconnected() {
	c.mux.Lock()
	defer c.mux.Unlock()
	c.status = StreamDisconnected
}

func (c *GrpcClient) notifyStreamConnected() {
	c.mux.Lock()

	c.status = StreamConnected
	if c.connectedCh != nil {
		// there are goroutines waiting on this channel -> release them
		close(c.connectedCh)
		c.connectedCh = nil
	}

	listener := c.onReconnectedListenerFn
	c.mux.Unlock()

	// Listeners can hold their own locks while unregistering from this client.
	if listener != nil {
		listener()
	}
}

// registeredStream is a stream Signal registered, with what Signal confirmed for it.
type registeredStream struct {
	proto.SignalExchange_ConnectStreamClient
	// writeMu serializes the writes on the stream: gRPC allows one SendMsg at a
	// time per stream.
	writeMu sync.Mutex
	// version is the stream version Signal confirmed, 0 when it confirmed none.
	version int
	// cancel ends the stream, which aborts a write held by flow control.
	cancel context.CancelFunc
	// creds are the credentials the stream registered with.
	creds map[string][]byte
}

func (c *GrpcClient) setStream(stream *registeredStream) {
	c.mux.Lock()
	defer c.mux.Unlock()
	c.stream = stream
}

func (c *GrpcClient) currentStream() *registeredStream {
	c.mux.Lock()
	defer c.mux.Unlock()
	return c.stream
}

// write writes msg on the stream, after any write still in progress.
func (s *registeredStream) write(msg *proto.EncryptedMessage) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.Send(msg)
}

func (s *registeredStream) abort() {
	if s.cancel != nil {
		s.cancel()
	}
}

func (c *GrpcClient) connect(ctx context.Context, cancel context.CancelFunc, key string) (*registeredStream, error) {
	c.setStream(nil)
	c.setAlignedPeriod(0)

	// add key fingerprint to the request header to be identified on the server side
	md := metadata.New(map[string]string{proto.HeaderId: key, proto.HeaderStreamVersion: strconv.Itoa(proto.StreamVersion)})
	if period, ok := c.askedPeriod(); ok {
		md.Set(alignedhb.MetadataKey, alignedhb.MetadataValue(period))
	}
	// The credentials travel in the registration probe, not in the metadata: Signal
	// reads them from there, and gRPC metadata is sent only once per stream.
	creds, err := c.auth.probeCredentials(time.Now())
	if err != nil {
		return nil, fmt.Errorf("auth credentials: %w", err)
	}
	metaCtx := metadata.NewOutgoingContext(ctx, md)
	raw, err := c.realClient.ConnectStream(metaCtx, grpc.WaitForReady(true))
	if err != nil {
		return nil, err
	}
	stream := &registeredStream{SignalExchange_ConnectStreamClient: raw, cancel: cancel, creds: creds}
	c.setStream(stream)
	// Proxies such as AWS ALB withhold gRPC response headers until the first
	// message. A probe written on the stream waits there until Signal has
	// registered the peer and echoes it, which releases the header. The write
	// runs apart because flow control can hold it until the stream is cancelled.
	go c.sendRegistrationProbe(ctx, stream, creds)
	header, err := awaitRegistration(stream, c.registrationTimeout, cancel)
	if err != nil {
		return nil, err
	}
	stream.version = signalStreamVersion(header)
	c.applyAlignedAnswer(header, key)

	return stream, nil
}

// signalStreamVersion returns the stream version Signal confirmed in its
// registration header, 0 when it confirmed none.
func signalStreamVersion(header metadata.MD) int {
	values := header.Get(proto.HeaderStreamVersion)
	if len(values) == 0 {
		return 0
	}
	version, err := strconv.Atoi(values[0])
	if err != nil || version < 0 {
		return 0
	}
	return version
}

// selfProbe builds the self-addressed heartbeat Signal echoes back on the stream,
// carrying the peer auth credentials creds when set.
func (c *GrpcClient) selfProbe(creds map[string][]byte) (*proto.EncryptedMessage, error) {
	self := c.key.PublicKey().String()
	msg, err := c.encryptMessage(&proto.Message{Key: self, RemoteKey: self, Body: &proto.Body{Type: proto.Body_HEARTBEAT}})
	if err != nil {
		return nil, err
	}
	msg.PeerAuth = creds
	return msg, nil
}

// sendRegistrationProbe writes a self-addressed heartbeat carrying creds on stream.
func (c *GrpcClient) sendRegistrationProbe(ctx context.Context, stream *registeredStream, creds map[string][]byte) {
	msg, err := c.selfProbe(creds)
	if err == nil {
		err = stream.write(msg)
	}
	if err != nil && ctx.Err() == nil {
		log.Debugf("failed to send signal registration probe: %v", err)
	}
}

// askedPeriod returns the aligned heartbeat period this client asks for, ok
// false for none.
func (c *GrpcClient) askedPeriod() (time.Duration, bool) {
	if c.alignedRequest == nil {
		return 0, false
	}
	return c.alignedRequest()
}

// setAlignedPeriod records the period Signal confirmed on the current stream.
func (c *GrpcClient) setAlignedPeriod(period time.Duration) {
	c.alignedPeriod.Store(int64(period))
}

func (c *GrpcClient) getAlignedPeriod() time.Duration {
	return time.Duration(c.alignedPeriod.Load())
}

// applyAlignedAnswer reads the aligned heartbeat answer from the registration
// header. An aligned answer switches the TCP keepalive; no or an unreadable
// answer, on a stream that asked, is a stock answer and the stream runs stock
// on the connection it has.
func (c *GrpcClient) applyAlignedAnswer(header metadata.MD, key string) {
	if _, asked := c.askedPeriod(); !asked {
		return
	}
	if period, ok := alignedAnswerPeriod(header); ok {
		c.setAlignedPeriod(period)
		c.tcpKeepAlive.SetAligned(period)
		phase := alignedhb.Phase(messages.HashID(key), period)
		log.Infof("aligned heartbeat on the Signal stream, period %s, phase %d ms", period, phase.Milliseconds())
		return
	}
	log.Infof("Signal answered stock, the stream runs stock")
}

// alignedAnswerPeriod returns the clamped period of the aligned heartbeat
// answer in a registration header, ok false when there is no readable one.
func alignedAnswerPeriod(header metadata.MD) (time.Duration, bool) {
	values := header.Get(alignedhb.MetadataKey)
	if len(values) == 0 {
		return 0, false
	}
	requested, err := alignedhb.ParseMetadataValue(values[0])
	if err != nil {
		log.Debugf("ignoring aligned heartbeat answer from Signal: %v", err)
		return 0, false
	}
	return alignedhb.ClampPeriod(requested), true
}

func awaitRegistration(stream proto.SignalExchange_ConnectStreamClient, timeout time.Duration, cancel context.CancelFunc) (metadata.MD, error) {
	// A timer rather than a context deadline: the stream context must outlive registration.
	timer := time.AfterFunc(timeout, cancel)
	header, err := stream.Header()
	if !timer.Stop() {
		return nil, fmt.Errorf("no registration header from the Signal server within %s", timeout)
	}
	if err != nil {
		return nil, err
	}
	registered := header.Get(proto.HeaderRegistered)
	if len(registered) == 0 {
		return nil, fmt.Errorf("didn't receive a registration header from the Signal server whille connecting to the streams")
	}
	return header, nil
}

// Ready indicates whether the client is okay and Ready to be used
// for now it just checks whether gRPC connection to the service is in state Ready
func (c *GrpcClient) Ready() bool {
	return c.signalConn.GetState() == connectivity.Ready || c.signalConn.GetState() == connectivity.Idle
}

// IsHealthy reports whether the Signal connection is usable, based on the
// transport state plus the receive watchdog's verdict, and updates the status
// recorder accordingly. It does not actively probe: the watchdog
// (watchReceiveStream) owns probing the receive path and reconnecting.
func (c *GrpcClient) IsHealthy() bool {
	c.mux.Lock()
	registered := c.status == StreamConnected
	c.mux.Unlock()
	if !registered {
		return false
	}

	switch c.signalConn.GetState() {
	case connectivity.TransientFailure:
		return false
	case connectivity.Connecting:
		return true
	case connectivity.Shutdown:
		return true
	case connectivity.Idle:
	case connectivity.Ready:
	}

	if c.receiveStalled.Load() {
		c.notifyDisconnected(errReceiveStreamStalled)
		return false
	}
	c.notifyConnected()
	return true
}

// WaitStreamConnected waits until the client is connected to the Signal stream
func (c *GrpcClient) WaitStreamConnected(ctx context.Context) {
	// Check the status and obtain the wait channel atomically: otherwise
	// notifyStreamConnected could flip the status and close/clear the channel
	// between the check and the channel creation, leaving us waiting forever on
	// a stale channel.
	c.mux.Lock()
	if c.status == StreamConnected {
		c.mux.Unlock()
		return
	}
	if c.connectedCh == nil {
		c.connectedCh = make(chan struct{})
	}
	ch := c.connectedCh
	c.mux.Unlock()

	select {
	case <-ctx.Done():
	case <-c.ctx.Done():
	case <-ch:
	}
}

// SetOnReconnectedListener replaces the listener without waiting for an in-flight callback.
func (c *GrpcClient) SetOnReconnectedListener(fn func()) {
	c.mux.Lock()
	defer c.mux.Unlock()

	c.onReconnectedListenerFn = fn
}

// SendToStream sends a message to the remote Peer through the Signal Exchange using established stream connection to the Signal Server
// The GrpcClient.Receive method must be called before sending messages to establish initial connection to the Signal Exchange
// GrpcClient.connWg can be used to wait
func (c *GrpcClient) SendToStream(msg *proto.EncryptedMessage) error {
	if !c.Ready() {
		return fmt.Errorf("no connection to signal")
	}
	stream := c.currentStream()
	if stream == nil {
		return fmt.Errorf("connection to the Signal Exchange has not been established yet. Please call GrpcClient.Receive before sending messages")
	}

	// Through the stream's write lock: a watchdog probe may be writing at the same time.
	err := stream.write(msg)
	if err != nil {
		log.Errorf("error while sending message to peer [%s] [error: %v]", msg.RemoteKey, err)
		return err
	}

	return nil
}

// decryptMessage decrypts the body of the msg using Wireguard private key and Remote peer's public key
func (c *GrpcClient) decryptMessage(msg *proto.EncryptedMessage) (*proto.Message, error) {
	remoteKey, err := wgtypes.ParseKey(msg.GetKey())
	if err != nil {
		return nil, err
	}

	body := &proto.Body{}
	err = c.sharedKeys.DecryptMessage(remoteKey, msg.GetBody(), body)
	if err != nil {
		return nil, err
	}
	if sender := body.GetSenderKey(); sender != nil && !bytes.Equal(sender, remoteKey[:]) {
		return nil, fmt.Errorf("message from %s was sent by another peer, dropping it", remoteKey.String())
	}

	return &proto.Message{
		Key:       msg.Key,
		RemoteKey: msg.RemoteKey,
		Body:      body,
	}, nil
}

// encryptMessage encrypts the body of the msg using Wireguard private key and Remote peer's public key
func (c *GrpcClient) encryptMessage(msg *proto.Message) (*proto.EncryptedMessage, error) {

	remoteKey, err := wgtypes.ParseKey(msg.RemoteKey)
	if err != nil {
		return nil, err
	}

	// Cloned so the caller's body is not mutated.
	body := &proto.Body{}
	if msg.GetBody() != nil {
		body = gproto.Clone(msg.GetBody()).(*proto.Body)
	}
	body.SenderKey = c.publicKey[:]

	encryptedBody, err := c.sharedKeys.EncryptMessage(remoteKey, body)
	if err != nil {
		return nil, err
	}

	return &proto.EncryptedMessage{
		Key:       msg.GetKey(),
		RemoteKey: msg.GetRemoteKey(),
		Body:      encryptedBody,
	}, nil
}

// Send sends a message to the remote Peer through the Signal Exchange.
func (c *GrpcClient) Send(msg *proto.Message) error {
	return c.send(c.ctx, msg)
}

// send delivers a message deriving per-attempt timeouts from parentCtx, so a
// caller can abort an in-flight send by cancelling that context.
func (c *GrpcClient) send(parentCtx context.Context, msg *proto.Message) error {
	if !c.Ready() {
		return fmt.Errorf("no connection to signal")
	}

	encryptedMessage, err := c.encryptMessage(msg)
	if err != nil {
		return err
	}

	stream, unary := c.messageRoute()
	if unary {
		return c.sendEncrypted(parentCtx, encryptedMessage)
	}
	// A Signal that speaks the stream never gets Send: it could deliver a message out
	// of order with the next stream. The guard resends once that stream registers.
	if stream == nil {
		return errNoMessageStream
	}
	err = writeWithin(parentCtx, stream, encryptedMessage, c.streamWriteTimeout)
	if errors.Is(err, errStreamWriteTimeout) {
		// The stream is cancelled; later messages wait for the next one.
		c.retireMessageStream(stream)
	}
	return err
}

// sendUnary delivers a message through Send even when the stream could carry it.
func (c *GrpcClient) sendUnary(parentCtx context.Context, msg *proto.Message) error {
	if !c.Ready() {
		return fmt.Errorf("no connection to signal")
	}

	encryptedMessage, err := c.encryptMessage(msg)
	if err != nil {
		return err
	}
	return c.sendEncrypted(parentCtx, encryptedMessage)
}

// sendEncrypted delivers an encrypted message through Send, deriving per-attempt
// timeouts from parentCtx.
func (c *GrpcClient) sendEncrypted(parentCtx context.Context, encryptedMessage *proto.EncryptedMessage) error {
	authPairs, err := c.auth.metadataPairs(time.Now())
	if err != nil {
		return fmt.Errorf("auth credentials: %w", err)
	}
	if len(authPairs) > 0 {
		parentCtx = metadata.AppendToOutgoingContext(parentCtx, authPairs...)
	}

	attemptTimeout := client.ConnectTimeout

	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 1 {
			attemptTimeout = time.Duration(attempt) * 5 * time.Second
		}
		ctx, cancel := context.WithTimeout(parentCtx, attemptTimeout)

		_, err = c.realClient.Send(ctx, encryptedMessage)

		cancel()

		if s, ok := status.FromError(err); ok && s.Code() == codes.Canceled {
			return err
		}

		if err == nil {
			return nil
		}
	}

	return err
}

// writeWithin writes msg on stream, giving up after timeout or when ctx ends. On
// timeout it cancels the stream, which is the only way to abort a write held by
// flow control.
func writeWithin(ctx context.Context, stream *registeredStream, msg *proto.EncryptedMessage, timeout time.Duration) error {
	done := make(chan error, 1)
	go func() {
		done <- stream.write(msg)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		// A write released after the caller saw it fail would deliver the message
		// late, behind later ones: end the stream and wait for the write to give up.
		stream.abort()
		select {
		case err := <-done:
			if err == nil {
				// The write landed before the cancel: it was delivered.
				return nil
			}
		case <-ctx.Done():
		}
		return errStreamWriteTimeout
	case <-ctx.Done():
		return status.FromContextError(ctx.Err()).Err()
	}
}

// markReceived records that a frame was just read from the receive stream and
// clears the stalled flag.
func (c *GrpcClient) markReceived() {
	c.lastReceived.Store(time.Now().UnixNano())
	c.receiveStalled.Store(false)
}

// idleSinceReceive returns how long the receive stream has been silent.
func (c *GrpcClient) idleSinceReceive() time.Duration {
	return time.Since(time.Unix(0, c.lastReceived.Load()))
}

// receiveAlive reports whether the receive stream shows liveness: it delivered a
// frame within the inactivity threshold, or the receive loop is currently parked
// handing a message to a busy decryption worker. In the latter case the loop has
// stopped calling Recv, so the stream looks silent while being healthy, and
// reconnecting would not help, so the watchdog must treat it as alive.
func (c *GrpcClient) receiveAlive() bool {
	return c.idleSinceReceive() < c.inactivityThreshold() ||
		c.receiveHandoffBlocked.Load()
}

// staleReconnect returns the hbwatch stale action of a stream: cancel it,
// unless the receive loop is parked on a busy decryption worker, which
// stops it reading heartbeats while the stream is healthy (as in
// receiveAlive).
func (c *GrpcClient) staleReconnect(cancelStream context.CancelFunc) func() {
	return func() {
		if c.receiveHandoffBlocked.Load() {
			log.Debugf("signal stream stale while the receive handoff is blocked, keeping it")
			return
		}
		cancelStream()
	}
}

// inactivityThreshold returns how long the receive stream may be silent
// before the watchdog probes it: the receive timeout of the aligned period
// on an aligned stream, so a heartbeat every period keeps it alive, and the
// stock threshold otherwise.
func (c *GrpcClient) inactivityThreshold() time.Duration {
	if period := c.getAlignedPeriod(); period > 0 {
		return alignedhb.ReceiveTimeout(period)
	}
	return c.watchdog.withDefaults().idleThreshold
}

// watchReceiveStream guards against a receive stream that is transport-alive but
// no longer delivering messages. While the stream is idle past the idle threshold
// it sends a probe that should come back on the stream. If the probe does not
// round-trip within the probe timeout the receive direction is considered dead
// and cancelStream is called so the retry loop reconnects.
func (c *GrpcClient) watchReceiveStream(ctx context.Context, cancelStream context.CancelFunc, probe receiveProbe) {
	timings := c.watchdog.withDefaults()
	ticker := time.NewTicker(timings.interval)
	defer ticker.Stop()

	var probeSentAt time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if c.receiveAlive() {
				probeSentAt = time.Time{}
				continue
			}

			if !probeSentAt.IsZero() && time.Since(probeSentAt) >= timings.probeTimeout {
				log.Warnf("signal receive stream stalled: no messages for %s and probe did not return, reconnecting", c.idleSinceReceive().Round(time.Second))
				c.receiveStalled.Store(true)
				c.notifyDisconnected(errReceiveStreamStalled)
				cancelStream()
				return
			}

			if probeSentAt.IsZero() {
				if err := probe(ctx); err != nil {
					log.Debugf("failed to send signal receive probe: %v", err)
				}
				probeSentAt = time.Now()
			}
		}
	}
}

// sendReceiveProbe sends a self-addressed heartbeat bound to ctx, so cancelStream
// aborts an in-flight probe instead of leaving the watchdog blocked on send timeouts.
// The Signal server routes it back to this client, exercising the exact receive
// path the watchdog guards.
func (c *GrpcClient) sendReceiveProbe(ctx context.Context) error {
	self := c.key.PublicKey().String()
	return c.sendUnary(ctx, &proto.Message{
		Key:       self,
		RemoteKey: self,
		Body:      &proto.Body{Type: proto.Body_HEARTBEAT},
	})
}

// streamReceiveProbe returns a probe that writes a self-addressed heartbeat on
// stream, which Signal echoes back on it. The write runs apart: flow control can
// hold it until the stream is cancelled, which every teardown does before it
// waits on watchdogWg.
func (c *GrpcClient) streamReceiveProbe(stream *registeredStream) receiveProbe {
	return func(ctx context.Context) error {
		msg, err := c.selfProbe(nil)
		if err != nil {
			return err
		}
		c.watchdogWg.Add(1)
		go func() {
			defer c.watchdogWg.Done()
			if err := stream.write(msg); err != nil && ctx.Err() == nil {
				log.Debugf("failed to write signal receive probe on the stream: %v", err)
			}
		}()
		return nil
	}
}

// receive receives messages from other peers coming through the Signal Exchange
// and distributes them to worker threads for processing
func (c *GrpcClient) receive(stream proto.SignalExchange_ConnectStreamClient) error {
	for {
		msg, err := stream.Recv()
		// Handle errors immediately
		switch s, ok := status.FromError(err); {
		case ok && s.Code() == codes.Canceled:
			log.Debugf("stream canceled (usually indicates shutdown)")
			return err
		case s.Code() == codes.Unavailable:
			log.Debugf("Signal Service is unavailable")
			return err
		case err == io.EOF:
			log.Debugf("Signal Service stream closed by server")
			return err
		case err != nil:
			log.Errorf("Stream receive error: %v", err)
			return err
		}

		// Any frame from the server proves the receive direction is alive.
		c.markReceived()

		if msg == nil {
			continue
		}

		// A server heartbeat only proves the stream is alive. It is
		// accepted only on this aligned stream, with an empty sender key
		// and an empty body; any other message with the field is dropped
		// before the decryption worker, so a forged one never counts.
		if msg.GetServerHeartbeat() != nil {
			if msg.GetKey() == "" && len(msg.GetBody()) == 0 {
				if period := c.getAlignedPeriod(); period > 0 {
					hbwatch.Seen(hbwatch.Signal, period)
				}
			} else {
				log.Debugf("dropping signal server heartbeat with a sender key or body from [%s]", msg.GetKey())
			}
			continue
		}

		// The handoff blocks while the worker is busy, which parks this loop and
		// stops Recv. Flag it so the watchdog does not read the resulting silence
		// as a dead stream.
		c.receiveHandoffBlocked.Store(true)
		if err := c.decryptionWorker.AddMsg(c.ctx, msg); err != nil {
			log.Errorf("failed to add message to decryption worker: %v", err)
		}
		// Refresh liveness before clearing the flag so the window between here and
		// the next Recv does not read a stale timestamp as a dead stream.
		c.markReceived()
		c.receiveHandoffBlocked.Store(false)
	}
}

func (c *GrpcClient) startEncryptionWorker(handler func(msg *proto.Message) error) {
	if c.decryptionWorker != nil {
		return
	}

	c.decryptionWorker = NewWorker(c.decryptMessage, handler)
	workerCtx, workerCancel := context.WithCancel(context.Background())
	c.decryptionWorkerCancel = workerCancel

	c.decryptionWg.Add(1)
	go func() {
		defer workerCancel()
		c.decryptionWorker.Work(workerCtx)
		c.decryptionWg.Done()
	}()
}

func (c *GrpcClient) notifyDisconnected(err error) {
	c.connStateCallbackLock.RLock()
	defer c.connStateCallbackLock.RUnlock()

	if c.connStateCallback == nil {
		return
	}
	c.connStateCallback.MarkSignalDisconnected(err)
}

func (c *GrpcClient) notifyConnected() {
	c.connStateCallbackLock.RLock()
	defer c.connStateCallbackLock.RUnlock()

	if c.connStateCallback == nil {
		return
	}
	c.connStateCallback.MarkSignalConnected()
}
