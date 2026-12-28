package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v4"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"

	nbgrpc "github.com/netbirdio/netbird/client/grpc"
	"github.com/netbirdio/netbird/client/net/connectproxy"
	"github.com/netbirdio/netbird/flow/proto"
	"github.com/netbirdio/netbird/util/embeddedroots"
	"github.com/netbirdio/netbird/util/wsproxy"
)

var ErrClientClosed = errors.New("client is closed")

// errStreamEnded reports a send on a stream that is no longer the current one.
var errStreamEnded = errors.New("flow stream ended")

// minHealthyDuration is the minimum time a stream must survive before a failure
// resets the backoff timer. Streams that fail faster are considered unhealthy and
// should not reset backoff, so that MaxElapsedTime can eventually stop retries.
const minHealthyDuration = 5 * time.Second

// Option configures a GRPCClient.
type Option func(*GRPCClient)

type GRPCClient struct {
	aligned    *alignedHeartbeat
	realClient proto.FlowServiceClient
	clientConn *grpc.ClientConn
	stream     proto.FlowService_EventsClient
	target     string
	opts       []grpc.DialOption
	closed     bool       // prevent creating conn in the middle of the Close
	receiving  bool       // prevent concurrent Receive calls
	mu         sync.Mutex // protects clientConn, realClient, stream, closed, and receiving
}

// WithAlignedHeartbeat makes a mobile client ask the receiver for heartbeats
// aligned to the phase of publicKey, the WireGuard public key of the peer.
func WithAlignedHeartbeat(publicKey []byte) Option {
	return func(c *GRPCClient) {
		c.aligned = newAlignedHeartbeat(publicKey)
	}
}

func NewClient(addr, payload, signature string, interval time.Duration, options ...Option) (*GRPCClient, error) {
	c := &GRPCClient{aligned: newAlignedHeartbeat(nil)}
	for _, option := range options {
		option(c)
	}

	parsedURL, err := url.Parse(addr)
	if err != nil {
		return nil, fmt.Errorf("parsing url: %w", err)
	}
	var opts []grpc.DialOption
	tlsEnabled := parsedURL.Scheme == "https"
	if tlsEnabled {
		certPool, err := x509.SystemCertPool()
		if err != nil || certPool == nil {
			log.Debugf("System cert pool not available; falling back to embedded cert, error: %v", err)
			certPool = embeddedroots.Get()
		}

		opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			RootCAs: certPool,
		})))
	} else {
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}

	opts = append(opts,
		nbgrpc.WithCustomDialer(tlsEnabled, wsproxy.FlowComponent),
		nbgrpc.WithDialHooks(nil, c.aligned.keepAlive),
		grpc.WithIdleTimeout(interval*2),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:    nbgrpc.KeepaliveTime(),
			Timeout: 10 * time.Second,
		}),
		withAuthToken(payload, signature),
		grpc.WithDefaultServiceConfig(`{"healthCheckConfig": {"serviceName": ""}}`),
	)

	target := withDefaultPort(parsedURL.Host)
	conn, err := grpc.NewClient(dialTarget(target), opts...)
	if err != nil {
		return nil, fmt.Errorf("creating new grpc client: %w", err)
	}

	c.realClient = proto.NewFlowServiceClient(conn)
	c.clientConn = conn
	c.target = target
	c.opts = opts
	return c, nil
}

// Heartbeats returns a channel that receives a value for each receiver
// heartbeat on an aligned stream, after the client has answered it. A value
// that is not read yet covers later heartbeats.
func (c *GRPCClient) Heartbeats() <-chan struct{} {
	return c.aligned.beats
}

// AlignedPeriod returns the heartbeat period the receiver confirmed on the
// current stream, zero while the stream runs stock or no stream is open.
func (c *GRPCClient) AlignedPeriod() time.Duration {
	return c.aligned.confirmedPeriod()
}

func (c *GRPCClient) Close() error {
	c.mu.Lock()
	c.closed = true
	c.stream = nil
	conn := c.clientConn
	c.clientConn = nil
	c.mu.Unlock()

	if conn == nil {
		return nil
	}

	if err := conn.Close(); err != nil && !errors.Is(err, context.Canceled) {
		return fmt.Errorf("close client connection: %w", err)
	}

	return nil
}

func (c *GRPCClient) Send(event *proto.FlowEvent) error {
	c.mu.Lock()
	stream := c.stream
	defer c.mu.Unlock() // stream.Send() is not safe to call concurrently from multiple goroutines

	if stream == nil {
		return errors.New("stream not initialized")
	}

	if err := stream.Send(event); err != nil {
		return fmt.Errorf("send flow event: %w", err)
	}

	return nil
}

func (c *GRPCClient) Receive(ctx context.Context, interval time.Duration, msgHandler func(msg *proto.FlowEventAck) error) error {
	c.mu.Lock()
	if c.receiving {
		c.mu.Unlock()
		return errors.New("concurrent Receive calls are not supported")
	}
	c.receiving = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.receiving = false
		c.mu.Unlock()
	}()

	backOff := defaultBackoff(ctx, interval)
	operation := func() error {
		stream, err := c.establishStream(ctx)
		if err != nil {
			log.Errorf("failed to establish flow stream, retrying: %v", err)
			return c.handleRetryableError(err, time.Time{}, backOff)
		}

		streamStart := time.Now()

		// receive always returns a non-nil error once the stream breaks;
		// handleRetryableError decides between reconnecting and exiting
		// permanently on local context cancellation
		err = c.receive(stream, msgHandler)
		if !isContextDone(err) {
			log.Errorf("receive failed: %v", err)
		}
		return c.handleRetryableError(err, streamStart, backOff)
	}

	if err := backoff.Retry(operation, backOff); err != nil {
		return fmt.Errorf("receive failed permanently: %w", err)
	}

	return nil
}

// handleRetryableError resets the backoff timer if the stream was healthy long
// enough and recreates the underlying ClientConn so that gRPC's internal
// subchannel backoff does not accumulate and compete with our own retry timer.
// A zero streamStart means the stream was never established.
func (c *GRPCClient) handleRetryableError(err error, streamStart time.Time, backOff backoff.BackOff) error {
	if isContextDone(err) {
		return backoff.Permanent(err)
	}

	var permErr *backoff.PermanentError
	if errors.As(err, &permErr) {
		return err
	}

	// Reset the backoff so the next retry starts with a short delay instead of
	// continuing the already-elapsed timer. Only do this if the stream was healthy
	// long enough; short-lived connect/drop cycles must not defeat MaxElapsedTime.
	if !streamStart.IsZero() && time.Since(streamStart) >= minHealthyDuration {
		backOff.Reset()
	}

	if recreateErr := c.recreateConnection(); recreateErr != nil {
		log.Errorf("recreate connection: %v", recreateErr)
		return recreateErr
	}

	log.Infof("connection recreated, retrying stream")
	return fmt.Errorf("retrying after error: %w", err)
}

func (c *GRPCClient) recreateConnection() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return backoff.Permanent(ErrClientClosed)
	}

	conn, err := grpc.NewClient(dialTarget(c.target), c.opts...)
	if err != nil {
		c.mu.Unlock()
		return fmt.Errorf("create new connection: %w", err)
	}

	old := c.clientConn
	c.clientConn = conn
	c.realClient = proto.NewFlowServiceClient(conn)
	c.stream = nil
	c.mu.Unlock()

	_ = old.Close()

	return nil
}

func (c *GRPCClient) establishStream(ctx context.Context) (proto.FlowService_EventsClient, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, backoff.Permanent(ErrClientClosed)
	}
	cl := c.realClient
	c.mu.Unlock()

	// open stream outside the lock — blocking operation
	stream, err := cl.Events(ctx)
	if err != nil {
		return nil, fmt.Errorf("create event stream: %w", err)
	}
	streamReady := false
	defer func() {
		if !streamReady {
			_ = stream.CloseSend()
		}
	}()

	if err = stream.Send(c.aligned.initiator()); err != nil {
		return nil, fmt.Errorf("send initiator: %w", err)
	}

	if err = checkHeader(stream); err != nil {
		return nil, fmt.Errorf("check header: %w", err)
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, backoff.Permanent(ErrClientClosed)
	}
	c.stream = stream
	c.mu.Unlock()
	streamReady = true

	return stream, nil
}

func (c *GRPCClient) receive(stream proto.FlowService_EventsClient, msgHandler func(msg *proto.FlowEventAck) error) error {
	defer c.aligned.streamEnded()

	var answers chan<- struct{}
	defer func() {
		if answers != nil {
			close(answers)
		}
	}()

	for {
		msg, err := stream.Recv()
		if err != nil {
			return err
		}

		switch {
		case msg.GetHeartbeat() != nil:
			if c.aligned.confirmedPeriod() == 0 {
				log.Tracef("ignoring a flow receiver heartbeat on a stock stream")
				continue
			}
			if answers == nil {
				answers = c.startHeartbeatAnswers(stream)
			}
			// A signal not taken yet covers this heartbeat.
			select {
			case answers <- struct{}{}:
			default:
			}
		case msg.GetIsInitiator():
			log.Tracef("received initiator message from flow receiver")
			c.aligned.applyAnswer(msg)
		default:
			if err := msgHandler(msg); err != nil {
				return fmt.Errorf("handle message: %w", err)
			}
		}
	}
}

// startHeartbeatAnswers answers the heartbeats of stream that are signalled on
// the returned channel, one at a time, until it is closed. The answers leave
// from a goroutine of their own: a send blocked on a full stream holds the
// send lock, and only the receive loop reads the acks that free the stream.
func (c *GRPCClient) startHeartbeatAnswers(stream proto.FlowService_EventsClient) chan<- struct{} {
	pending := make(chan struct{}, 1)
	go func() {
		for range pending {
			c.answerHeartbeat(stream)
		}
	}()
	return pending
}

// answerHeartbeat answers a receiver heartbeat on stream at once, in the wake
// it caused, so the receiver sees the client alive through any proxy. Then it
// passes the heartbeat on to the event sender.
func (c *GRPCClient) answerHeartbeat(stream proto.FlowService_EventsClient) {
	if err := c.sendOn(stream, &proto.FlowEvent{Heartbeat: &proto.Heartbeat{}}); err != nil {
		log.Debugf("failed to answer the flow receiver heartbeat: %v", err)
	}
	c.aligned.signalHeartbeat()
}

// sendOn sends event on stream only while it is the current stream. An answer
// to a heartbeat of an ended stream never reaches the next one, which may run
// stock against a receiver that would take it for an event.
func (c *GRPCClient) sendOn(stream proto.FlowService_EventsClient, event *proto.FlowEvent) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.stream != stream {
		return errStreamEnded
	}
	if err := stream.Send(event); err != nil {
		return fmt.Errorf("send flow event: %w", err)
	}
	return nil
}

func checkHeader(stream proto.FlowService_EventsClient) error {
	header, err := stream.Header()
	if err != nil {
		log.Errorf("waiting for flow receiver header: %s", err)
		return fmt.Errorf("wait for header: %w", err)
	}

	if len(header) == 0 {
		log.Error("flow receiver sent no headers")
		return fmt.Errorf("should have headers")
	}
	return nil
}

func defaultBackoff(ctx context.Context, interval time.Duration) backoff.BackOff {
	return backoff.WithContext(&backoff.ExponentialBackOff{
		InitialInterval:     800 * time.Millisecond,
		RandomizationFactor: 0.5,
		Multiplier:          1.7,
		MaxInterval:         interval / 2,
		MaxElapsedTime:      3 * 30 * 24 * time.Hour, // 3 months
		Stop:                backoff.Stop,
		Clock:               backoff.SystemClock,
	}, ctx)
}

// isContextDone reports whether the local context has been canceled or has
// exceeded its deadline. It deliberately does not inspect gRPC status codes:
// a server- or proxy-sent codes.Canceled / codes.DeadlineExceeded must not
// short-circuit our retry loop, since retrying is the correct response when
// the local context is still alive.
func isContextDone(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// dialTarget keeps the hostname intact up to the dialer when a proxy is
// configured. The default dns resolver would hand the dialer a resolved
// address, which needs working local DNS and which NO_PROXY hostnames cannot
// match, so an excluded host would still be sent through the proxy.
func dialTarget(target string) string {
	if connectproxy.Configured() {
		return "passthrough:///" + target
	}
	return target
}

// withDefaultPort adds the port the gRPC dns resolver assumes, so the target
// reads the same to every resolver and to a proxy CONNECT request. An empty
// port counts as missing.
func withDefaultPort(hostport string) string {
	host, port, err := net.SplitHostPort(hostport)
	if err == nil && port != "" {
		return hostport
	}
	if err != nil {
		host = hostport
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), "443")
}
