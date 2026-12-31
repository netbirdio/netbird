package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	log "github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	gproto "google.golang.org/protobuf/proto"

	"github.com/netbirdio/signal-dispatcher/dispatcher"

	"github.com/netbirdio/netbird/shared/alignedhb"
	"github.com/netbirdio/netbird/shared/alignedhb/keepalive"
	"github.com/netbirdio/netbird/shared/lifecycle"
	"github.com/netbirdio/netbird/shared/profiling"
	"github.com/netbirdio/netbird/shared/relay/messages"
	"github.com/netbirdio/netbird/shared/signal/proto"
	"github.com/netbirdio/netbird/signal/metrics"
	"github.com/netbirdio/netbird/signal/peer"
)

const (
	labelType              = "type"
	labelTypeError         = "error"
	labelTypeNotConnected  = "not_connected"
	labelTypeNotRegistered = "not_registered"
	labelTypeStream        = "stream"
	labelTypeTimeout       = "timeout"
	labelTypeDisconnected  = "disconnected"
	labelTypeDispatch      = "dispatch"

	labelResult          = "result"
	labelResultDelivered = "delivered"

	labelError                   = "error"
	labelErrorMissingId          = "missing_id"
	labelErrorInvalidId          = "invalid_id"
	labelErrorMissingMeta        = "missing_meta"
	labelErrorFailedHeader       = "failed_header"
	labelErrorFailedRegistration = "failed_registration"
	labelErrorPeerAuth           = "peer_auth"
	labelErrorAlreadyRegistered  = "already_registered"

	labelRegistrationStatus   = "status"
	labelRegistrationFound    = "found"
	labelRegistrationNotFound = "not_found"

	labelReason            = "reason"
	labelDropForeignSender = "foreign_sender"
	labelDropInvalidKey    = "invalid_key"
	labelDropReplaced      = "replaced"
	labelDropQueueFull     = "queue_full"
	labelDropStreamBudget  = "stream_budget"
	labelDropExpired       = "token_expired"

	labelRoute       = "route"
	labelRouteLocal  = "local"
	labelRouteRemote = "remote"
	labelRouteStream = "stream"

	sendTimeout = 10 * time.Second

	applicationName = "signal"
)

var errStreamTokenExpired = status.Error(codes.Unauthenticated, "peer auth token expired")

var (
	ErrPeerRegisteredAgain = errors.New("peer registered again")
)

// messageDispatcher carries messages between peers connected to different
// Signal nodes.
type messageDispatcher interface {
	SendMessage(ctx context.Context, msg *proto.EncryptedMessage) (*proto.EncryptedMessage, error)
	ListenForMessages(ctx context.Context, id string, messageHandler func(context.Context, *proto.EncryptedMessage)) error
}

// Server an instance of a Signal server
type Server struct {
	lifecycle.StopHandlers
	registry *peer.Registry
	proto.UnimplementedSignalExchangeServer
	dispatcher messageDispatcher
	metrics    *metrics.AppMetrics

	successHeader metadata.MD

	sendTimeout time.Duration
	// streamMaxQueued bounds the messages each stream has pending.
	streamMaxQueued int

	peerAuth *peerAuth
}

// alignedAnswer is the answer to an aligned heartbeat request: the clamped
// period and the phase the server sends heartbeats on.
type alignedAnswer struct {
	period time.Duration
	phase  time.Duration
}

// NewServer creates a new Signal server
func NewServer(ctx context.Context, meter metric.Meter, metricsPrefix ...string) (*Server, error) {
	return NewServerWithPeerAuth(ctx, meter, PeerAuthConfig{}, metricsPrefix...)
}

// NewServerWithPeerAuth creates a new Signal server that checks the token bound to the peer keys.
func NewServerWithPeerAuth(ctx context.Context, meter metric.Meter, peerAuthCfg PeerAuthConfig, metricsPrefix ...string) (*Server, error) {
	pa, err := newPeerAuth(peerAuthCfg)
	if err != nil {
		return nil, fmt.Errorf("peer auth: %w", err)
	}

	appMetrics, err := metrics.NewAppMetrics(meter, metricsPrefix...)
	if err != nil {
		return nil, fmt.Errorf("creating app metrics: %v", err)
	}

	d, err := dispatcher.NewDispatcher(ctx, meter)
	if err != nil {
		return nil, fmt.Errorf("creating dispatcher: %v", err)
	}

	sTimeout := sendTimeout
	to := os.Getenv("NB_SIGNAL_SEND_TIMEOUT")
	if parsed, err := time.ParseDuration(to); err == nil && parsed > 0 {
		log.Trace("using custom send timeout ", parsed)
		sTimeout = parsed
	}

	s := &Server{
		dispatcher:      d,
		registry:        peer.NewRegistry(appMetrics),
		metrics:         appMetrics,
		successHeader:   metadata.Pairs(proto.HeaderRegistered, "1"),
		sendTimeout:     sTimeout,
		streamMaxQueued: streamMaxQueuedFromEnv(),
		peerAuth:        pa,
	}
	s.OnStop(pa.start())

	stopProfiling := profiling.Start(applicationName)
	s.OnStop(stopProfiling)

	return s, nil
}

// Stop runs the handlers registered with OnStop.
func (s *Server) Stop() {
	s.RunStopHandlers()
}

// Send forwards a message to the signal peer
func (s *Server) Send(ctx context.Context, msg *proto.EncryptedMessage) (*proto.EncryptedMessage, error) {
	if msg.GetRemoteKey() == legacyHealthCheckKey {
		s.recordReceived(ctx, msg, labelRouteRemote)
		s.recordSendResult(ctx, labelRouteRemote, labelResultDelivered)
		return &proto.EncryptedMessage{}, nil
	}
	if err := validatePeerKey(msg.GetRemoteKey()); err != nil {
		return nil, err
	}

	log.Tracef("received a new message to send from peer [%s] to peer [%s]", msg.Key, msg.RemoteKey)

	s.metrics.SendInflight.Add(ctx, 1)
	defer s.metrics.SendInflight.Add(ctx, -1)

	md, _ := metadata.FromIncomingContext(ctx)
	authenticated, _, err := s.peerAuth.authenticate(md, msg.Key)
	if err != nil {
		return nil, err
	}
	if !authenticated {
		if p, found := s.registry.Get(msg.Key); found && p.Authenticated {
			return nil, legacyTakeoverError(msg.Key)
		}
	}

	return s.deliver(ctx, msg)
}

// deliver routes an authorized msg to its destination: the local stream when the
// peer is registered here, the dispatcher otherwise.
func (s *Server) deliver(ctx context.Context, msg *proto.EncryptedMessage) (*proto.EncryptedMessage, error) {
	if _, found := s.registry.Get(msg.RemoteKey); found {
		s.recordReceived(ctx, msg, labelRouteLocal)
		s.recordSendResult(ctx, labelRouteLocal, s.forwardMessageToPeer(ctx, msg))
		return &proto.EncryptedMessage{}, nil
	}

	s.recordReceived(ctx, msg, labelRouteRemote)
	resp, err := s.dispatcher.SendMessage(ctx, stripServerFields(msg))
	if err != nil {
		s.recordSendResult(ctx, labelRouteRemote, labelTypeDispatch)
		return resp, err
	}
	s.recordSendResult(ctx, labelRouteRemote, labelResultDelivered)
	return resp, nil
}

// recordReceived counts msg as received through Send or the stream and records its size. A
// self-addressed message is also counted as a probe: the body is encrypted, so
// the addressing is the only thing that identifies a client heartbeat.
func (s *Server) recordReceived(ctx context.Context, msg *proto.EncryptedMessage, route string) {
	attrs := metric.WithAttributes(attribute.String(labelRoute, route))
	s.metrics.MessagesReceived.Add(ctx, 1, attrs)
	s.metrics.MessageSize.Record(ctx, int64(gproto.Size(msg)), attrs)
	if msg.Key == msg.RemoteKey {
		s.metrics.ProbeMessages.Add(ctx, 1, attrs)
	}
}

// recordSendResult counts the outcome of a message received through Send.
func (s *Server) recordSendResult(ctx context.Context, route, result string) {
	if result == labelResultDelivered {
		s.metrics.SendSuccess.Add(ctx, 1, metric.WithAttributes(attribute.String(labelRoute, route)))
		return
	}
	s.metrics.SendFailures.Add(ctx, 1, metric.WithAttributes(attribute.String(labelRoute, route), attribute.String(labelType, result)))
}

// ConnectStream connects to the exchange stream
func (s *Server) ConnectStream(stream proto.SignalExchange_ConnectStreamServer) error {
	ctx, cancel := context.WithCancel(context.Background())
	p, err := s.RegisterPeer(stream, cancel)
	if err != nil {
		return err
	}

	defer s.DeregisterPeer(p)

	version := streamVersion(stream.Context())
	answer := s.alignedHeartbeatAnswer(stream.Context(), p.Id)
	header := s.registrationHeader(answer)
	if version > 0 {
		header = metadata.Join(header, metadata.Pairs(proto.HeaderStreamVersion, strconv.Itoa(version)))
	}
	// needed to confirm that the peer has been registered so that the client can proceed
	err = stream.SendHeader(header)
	if err != nil {
		s.metrics.RegistrationFailures.Add(stream.Context(), 1, metric.WithAttributes(attribute.String(labelError, labelErrorFailedHeader)))
		return err
	}

	log.Debugf("peer connected [%s] [streamID %d] [authenticated: %t]", p.Id, p.StreamID, p.Authenticated)

	stopHeartbeat := s.startAlignedHeartbeat(stream.Context(), p, answer)
	defer stopHeartbeat()

	// The reader runs apart: Recv does not return on a re-registration takeover,
	// which only cancels ctx. It ends with the stream once this handler returns.
	if version > 0 {
		go s.readStream(p)
	}
	tokenExpired, stopExpiry := streamExpiry(p, version)
	defer stopExpiry()

	select {
	case <-stream.Context().Done():
		log.Debugf("peer stream closing [%s] [streamID %d] ", p.Id, p.StreamID)
		return nil
	case <-ctx.Done():
		return ErrPeerRegisteredAgain
	case <-tokenExpired:
		log.Debugf("peer auth token of [%s] expired, closing its stream [streamID %d]", p.Id, p.StreamID)
		return errStreamTokenExpired
	}
}

// streamExpiry fires when the token a message-carrying stream was authenticated with
// expires: Send checks the token on every call, the stream only at registration. A
// stream that carries no messages, or a legacy one, never fires.
func streamExpiry(p *peer.Peer, version int) (<-chan time.Time, func()) {
	if version < 1 || p.TokenExpiry.IsZero() {
		return nil, func() {}
	}
	timer := time.NewTimer(time.Until(p.TokenExpiry))
	return timer.C, func() { timer.Stop() }
}

// streamVersion returns the stream version both the client and this Signal speak,
// 0 when the client announced none.
func streamVersion(ctx context.Context) int {
	return min(clientStreamVersion(ctx), proto.StreamVersion)
}

// clientStreamVersion returns the stream version the client announced, or 0 when
// it announced none or an unparseable one.
func clientStreamVersion(ctx context.Context) int {
	values := metadata.ValueFromIncomingContext(ctx, proto.HeaderStreamVersion)
	if len(values) == 0 {
		return 0
	}
	version, err := strconv.Atoi(values[0])
	if err != nil || version < 0 {
		return 0
	}
	return version
}

// readStream handles what the client writes on its stream. Its own probes are
// echoed at once, so the receive watchdog tests the stream both ways up to this
// Signal instance and never waits behind a delivery. Every other message is queued
// for delivery, in order per destination. It returns when the stream ends, on any
// read error including EOF, once the queued messages were delivered.
func (s *Server) readStream(p *peer.Peer) {
	deliveries := newStreamDeliveries(p.Stream.Context(), p.Id, s.streamMaxQueued, s.sendTimeout, func(ctx context.Context, msg *proto.EncryptedMessage) {
		if _, err := s.deliver(ctx, msg); err != nil {
			log.Tracef("failed to deliver a stream message from peer [%s] to peer [%s]: %v", p.Id, msg.RemoteKey, err)
		}
	})
	defer deliveries.wait()
	for {
		msg, err := p.Stream.Recv()
		if err != nil {
			return
		}
		if isProbeFrom(p, msg) {
			if err := s.echoProbe(p, msg); err != nil {
				return
			}
			continue
		}
		if reason := s.streamDropReason(p, msg); reason != "" {
			s.recordStreamDrop(p, msg, reason)
			continue
		}
		if reason := deliveries.enqueue(msg); reason != "" {
			s.recordStreamDrop(p, msg, reason)
		}
	}
}

// isProbeFrom reports whether msg is a self-addressed probe from p.
func isProbeFrom(p *peer.Peer, msg *proto.EncryptedMessage) bool {
	return msg.GetKey() == p.Id && msg.GetRemoteKey() == p.Id
}

// streamDropReason returns why a message written on p's stream must not be
// delivered, or "" when it may be. The stream was authenticated at registration, so
// the message must come from p and p must still own its registration; Send
// authenticates every call instead.
func (s *Server) streamDropReason(p *peer.Peer, msg *proto.EncryptedMessage) string {
	if msg.GetKey() != p.Id {
		return labelDropForeignSender
	}
	if err := validatePeerKey(msg.GetRemoteKey()); err != nil {
		return labelDropInvalidKey
	}
	if current, found := s.registry.Get(p.Id); !found || current != p {
		return labelDropReplaced
	}
	if !p.TokenExpiry.IsZero() && !time.Now().Before(p.TokenExpiry) {
		return labelDropExpired
	}
	return ""
}

func (s *Server) recordStreamDrop(p *peer.Peer, msg *proto.EncryptedMessage, reason string) {
	log.Tracef("dropping a stream message from peer [%s] to peer [%s]: %s", p.Id, msg.GetRemoteKey(), reason)
	s.metrics.StreamMessagesDropped.Add(p.Stream.Context(), 1, metric.WithAttributes(attribute.String(labelReason, reason)))
}

// echoProbe writes a probe back to the peer that wrote it on its stream. It returns
// an error only when the echo could not be written.
func (s *Server) echoProbe(p *peer.Peer, msg *proto.EncryptedMessage) error {
	s.recordReceived(p.Stream.Context(), msg, labelRouteStream)
	if err := p.Send(msg); err != nil {
		log.Tracef("failed to echo a probe to peer [%s]: %v", p.Id, err)
		return err
	}
	return nil
}

func (s *Server) RegisterPeer(stream proto.SignalExchange_ConnectStreamServer, cancel context.CancelFunc) (*peer.Peer, error) {
	log.Debugf("registering new peer")
	start := time.Now()
	id := metadata.ValueFromIncomingContext(stream.Context(), proto.HeaderId)
	if id == nil {
		s.metrics.RegistrationFailures.Add(stream.Context(), 1, metric.WithAttributes(attribute.String(labelError, labelErrorMissingId)))
		return nil, status.Errorf(codes.FailedPrecondition, "missing connection header: %s", proto.HeaderId)
	}
	if err := validatePeerKey(id[0]); err != nil {
		s.metrics.RegistrationFailures.Add(stream.Context(), 1, metric.WithAttributes(attribute.String(labelError, labelErrorInvalidId)))
		return nil, err
	}

	md, _ := metadata.FromIncomingContext(stream.Context())
	authenticated, tokenExpiry, err := s.peerAuth.authenticate(md, id[0])
	if err != nil {
		s.metrics.RegistrationFailures.Add(stream.Context(), 1, metric.WithAttributes(attribute.String(labelError, labelErrorPeerAuth)))
		return nil, err
	}

	p := peer.NewPeer(id[0], stream, cancel)
	p.Authenticated = authenticated
	p.TokenExpiry = tokenExpiry
	if err := s.registry.Register(p); err != nil {
		if errors.Is(err, peer.ErrAuthenticatedPeerExists) {
			s.metrics.RegistrationFailures.Add(stream.Context(), 1, metric.WithAttributes(attribute.String(labelError, labelErrorPeerAuth)))
			return nil, legacyTakeoverError(p.Id)
		}
		s.metrics.RegistrationFailures.Add(stream.Context(), 1, metric.WithAttributes(attribute.String(labelError, labelErrorAlreadyRegistered)))
		return nil, err
	}
	err = s.dispatcher.ListenForMessages(stream.Context(), p.Id, func(ctx context.Context, msg *proto.EncryptedMessage) {
		s.forwardMessageToPeer(ctx, msg)
	})
	if err != nil {
		s.registry.Deregister(p)
		s.metrics.RegistrationFailures.Add(stream.Context(), 1, metric.WithAttributes(attribute.String(labelError, labelErrorFailedRegistration)))
		log.Errorf("error while registering message listener for peer [%s] %v", p.Id, err)
		return nil, status.Errorf(codes.Internal, "error while registering message listener")
	}
	s.metrics.RegistrationDelay.Record(stream.Context(), float64(time.Since(start).Nanoseconds())/1e6)
	return p, nil
}

func (s *Server) DeregisterPeer(p *peer.Peer) {
	log.Debugf("peer disconnected [%s] [streamID %d] ", p.Id, p.StreamID)
	s.metrics.PeerConnectionDuration.Record(p.Stream.Context(), int64(time.Since(p.RegisteredAt).Seconds()))
	s.registry.Deregister(p)
}

// forwardMessageToPeer writes msg to its destination stream on this node and
// returns labelResultDelivered or the failure type.
func (s *Server) forwardMessageToPeer(ctx context.Context, msg *proto.EncryptedMessage) string {
	log.Tracef("forwarding a new message from peer [%s] to peer [%s]", msg.Key, msg.RemoteKey)
	msg = stripServerFields(msg)
	getRegistrationStart := time.Now()

	// lookup the target peer where the message is going to
	dstPeer, found := s.registry.Get(msg.RemoteKey)

	if !found {
		s.metrics.GetRegistrationDelay.Record(ctx, float64(time.Since(getRegistrationStart).Nanoseconds())/1e6, metric.WithAttributes(attribute.String(labelType, labelTypeStream), attribute.String(labelRegistrationStatus, labelRegistrationNotFound)))
		s.metrics.MessageForwardFailures.Add(ctx, 1, metric.WithAttributes(attribute.String(labelType, labelTypeNotConnected)))
		log.Tracef("message from peer [%s] can't be forwarded to peer [%s] because destination peer is not connected", msg.Key, msg.RemoteKey)
		// todo respond to the sender?
		return labelTypeNotConnected
	}

	s.metrics.GetRegistrationDelay.Record(ctx, float64(time.Since(getRegistrationStart).Nanoseconds())/1e6, metric.WithAttributes(attribute.String(labelType, labelTypeStream), attribute.String(labelRegistrationStatus, labelRegistrationFound)))
	start := time.Now()

	sendResultChan := make(chan error, 1)
	go func() {
		select {
		case sendResultChan <- dstPeer.Send(msg):
			return
		case <-dstPeer.Stream.Context().Done():
			return
		}
	}()

	var result string
	select {
	case err := <-sendResultChan:
		result = labelResultDelivered
		if err != nil {
			log.Tracef("error while forwarding message from peer [%s] to peer [%s]: %v", msg.Key, msg.RemoteKey, err)
			result = labelTypeError
		}

	case <-dstPeer.Stream.Context().Done():
		log.Tracef("failed to forward message from peer [%s] to peer [%s]: destination peer disconnected", msg.Key, msg.RemoteKey)
		result = labelTypeDisconnected

	case <-time.After(s.sendTimeout):
		dstPeer.Cancel() // cancel the peer context to trigger deregistration
		log.Tracef("failed to forward message from peer [%s] to peer [%s]: send timeout", msg.Key, msg.RemoteKey)
		result = labelTypeTimeout
	}

	s.metrics.MessageForwardLatency.Record(ctx, float64(time.Since(start).Nanoseconds())/1e6, metric.WithAttributes(attribute.String(labelType, labelTypeStream), attribute.String(labelResult, result)))
	if result == labelResultDelivered {
		s.metrics.MessagesForwarded.Add(ctx, 1)
	} else {
		s.metrics.MessageForwardFailures.Add(ctx, 1, metric.WithAttributes(attribute.String(labelType, result)))
	}
	return result
}

// alignedHeartbeatAnswer reads the aligned heartbeat request from the stream
// metadata and returns the answer for the peer. It is nil, and the stream
// stays stock, when the client did not ask or sent a value this server
// cannot read.
func (s *Server) alignedHeartbeatAnswer(ctx context.Context, peerID string) *alignedAnswer {
	v := metadata.ValueFromIncomingContext(ctx, alignedhb.MetadataKey)
	if len(v) == 0 {
		return nil
	}
	requested, err := alignedhb.ParseMetadataValue(v[0])
	if err != nil {
		log.Debugf("ignoring aligned heartbeat request from [%s]: %v", peerID, err)
		return nil
	}
	period := alignedhb.ClampPeriod(requested)
	if period != requested {
		log.Debugf("aligned heartbeat period %s from [%s] clamped to %s", requested, peerID, period)
	}
	return &alignedAnswer{
		period: period,
		phase:  alignedhb.Phase(messages.HashID(peerID), period),
	}
}

// registrationHeader returns the header that confirms the registration, with
// the aligned heartbeat answer added when there is one.
func (s *Server) registrationHeader(answer *alignedAnswer) metadata.MD {
	if answer == nil {
		return s.successHeader
	}
	return metadata.Join(s.successHeader, metadata.Pairs(alignedhb.MetadataKey, alignedhb.MetadataValue(answer.period)))
}

// startAlignedHeartbeat sends server heartbeats to the peer on the phase of
// answer until the stream ends. It also sets the keepalive of the stream
// connection and counts the stream on the gauge. A stream without an answer
// never gets a heartbeat. Sends go through Peer.Send, so they never race
// forwarded messages.
func (s *Server) startAlignedHeartbeat(ctx context.Context, p *peer.Peer, answer *alignedAnswer) func() {
	if answer == nil {
		return func() {}
	}
	if err := keepalive.SetAlignedStream(ctx, answer.period); err != nil {
		log.Debugf("aligned heartbeat keepalive for [%s]: %v", p.Id, err)
	}
	s.metrics.AlignedStreams.Add(ctx, 1)
	hbCtx, cancel := context.WithCancel(ctx)
	go func() {
		ticks := alignedhb.Ticker(hbCtx, answer.period, answer.phase, time.Now)
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-ticks:
				if err := p.Send(heartbeatMessage(p.Id)); err != nil {
					log.Debugf("signal heartbeat to [%s] failed: %v", p.Id, err)
					return
				}
				log.Tracef("sent signal heartbeat to [%s]", p.Id)
			}
		}
	}()
	return func() {
		cancel()
		s.metrics.AlignedStreams.Add(ctx, -1)
	}
}

// heartbeatMessage returns the server heartbeat for a peer. It has no sender
// key and no body, so it never looks like a message from another peer.
func heartbeatMessage(peerID string) *proto.EncryptedMessage {
	return &proto.EncryptedMessage{
		RemoteKey:       peerID,
		ServerHeartbeat: &proto.ServerHeartbeat{},
	}
}

// stripServerFields returns msg without the server heartbeat field. Only the
// server writes a heartbeat, so it may never reach a peer: a forged
// heartbeat would count as a Signal heartbeat on the victim. msg itself is
// not changed.
func stripServerFields(msg *proto.EncryptedMessage) *proto.EncryptedMessage {
	if msg.GetServerHeartbeat() == nil {
		return msg
	}
	log.Debugf("dropping server heartbeat field from peer [%s] to peer [%s]", msg.GetKey(), msg.GetRemoteKey())
	out := gproto.Clone(msg).(*proto.EncryptedMessage)
	out.ServerHeartbeat = nil
	return out
}
