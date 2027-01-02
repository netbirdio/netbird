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
	"github.com/netbirdio/netbird/shared/peerauth"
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
	labelErrorMissingProbe       = "missing_probe"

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

	labelEvent                = "event"
	labelTokenRenewed         = "renewed"
	labelTokenRenewalRejected = "renewal_rejected"
	labelTokenExpired         = "expired"

	labelRoute       = "route"
	labelRouteLocal  = "local"
	labelRouteRemote = "remote"
	labelRouteStream = "stream"

	sendTimeout = 10 * time.Second
	// registrationProbeTimeout stays below the client's registration timeout, so a
	// stream without its probe ends here first.
	registrationProbeTimeout = 10 * time.Second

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
// peer is registered here, the dispatcher otherwise. Peer auth credentials are meant
// for this Signal only and never travel on.
func (s *Server) deliver(ctx context.Context, msg *proto.EncryptedMessage) (*proto.EncryptedMessage, error) {
	msg.PeerAuth = nil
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
	version := streamVersion(stream.Context())
	md, _ := metadata.FromIncomingContext(stream.Context())
	var registrationProbe *proto.EncryptedMessage
	if version > 0 {
		if _, err := s.streamPeerID(stream); err != nil {
			return err
		}
		probe, err := s.awaitRegistrationProbe(stream, md)
		if err != nil {
			return err
		}
		registrationProbe = probe
		md = withProbeCredentials(md, probe)
	}

	ctx, cancel := context.WithCancel(context.Background())
	p, err := s.registerPeer(stream, cancel, md)
	if err != nil {
		return err
	}

	defer s.DeregisterPeer(p)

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

	renewed := make(chan time.Time, 1)
	if registrationProbe != nil {
		// The reader runs apart: Recv does not return on a re-registration takeover,
		// which only cancels ctx, and an echo blocked by flow control must not keep
		// this handler from the token expiry. It ends with the stream.
		go s.readStream(p, registrationProbe, renewed)
	}
	tokenExpired, stopExpiry := streamExpiry(p, version)
	err = holdStream(p, stream.Context(), ctx, renewed, tokenExpired, stopExpiry)
	if errors.Is(err, errStreamTokenExpired) {
		s.recordTokenEvent(labelTokenExpired)
	}
	return err
}

// holdStream keeps the stream of p open until it ends, the peer registers again, or
// its token expires without a renewal.
func holdStream(p *peer.Peer, streamCtx, ctx context.Context, renewed <-chan time.Time, tokenExpired <-chan time.Time, stopExpiry func()) error {
	defer func() { stopExpiry() }()

	for {
		select {
		case <-streamCtx.Done():
			log.Debugf("peer stream closing [%s] [streamID %d] ", p.Id, p.StreamID)
			return nil
		case <-ctx.Done():
			return ErrPeerRegisteredAgain
		case expiry := <-renewed:
			tokenExpired, stopExpiry = rearmStreamExpiry(stopExpiry, expiry)
		case <-tokenExpired:
			// A renewal the reader published as the timer fired still counts.
			if expiry, ok := pendingRenewal(renewed); ok {
				tokenExpired, stopExpiry = rearmStreamExpiry(stopExpiry, expiry)
				continue
			}
			log.Debugf("peer auth token of [%s] expired, closing its stream [streamID %d]", p.Id, p.StreamID)
			return errStreamTokenExpired
		}
	}
}

// pendingRenewal returns a renewal waiting on renewed, if any.
func pendingRenewal(renewed <-chan time.Time) (time.Time, bool) {
	select {
	case expiry := <-renewed:
		return expiry, true
	default:
		return time.Time{}, false
	}
}

// awaitRegistrationProbe reads the first message of a stream of version 1 or later,
// which must be the client's registration probe: it carries the peer auth credentials,
// and the client writes it right after opening the stream.
func (s *Server) awaitRegistrationProbe(stream proto.SignalExchange_ConnectStreamServer, md metadata.MD) (*proto.EncryptedMessage, error) {
	type result struct {
		msg *proto.EncryptedMessage
		err error
	}
	// Recv runs apart because it does not return on a deadline; returning from the
	// handler ends the stream, which unblocks it.
	read := make(chan result, 1)
	go func() {
		msg, err := stream.Recv()
		read <- result{msg, err}
	}()

	timer := time.NewTimer(registrationProbeTimeout)
	defer timer.Stop()
	select {
	case r := <-read:
		if r.err != nil {
			return nil, r.err
		}
		if !isRegistrationProbe(md, r.msg) {
			s.recordRegistrationFailure(stream.Context(), labelErrorMissingProbe)
			return nil, status.Error(codes.InvalidArgument, "the first stream message must be the registration probe")
		}
		return r.msg, nil
	case <-timer.C:
		s.recordRegistrationFailure(stream.Context(), labelErrorMissingProbe)
		return nil, status.Errorf(codes.DeadlineExceeded, "no registration probe within %s", registrationProbeTimeout)
	case <-stream.Context().Done():
		return nil, stream.Context().Err()
	}
}

func (s *Server) recordRegistrationFailure(ctx context.Context, label string) {
	s.metrics.RegistrationFailures.Add(ctx, 1, metric.WithAttributes(attribute.String(labelError, label)))
}

// isRegistrationProbe reports whether msg is a probe addressed to and from the peer
// the stream metadata names.
func isRegistrationProbe(md metadata.MD, msg *proto.EncryptedMessage) bool {
	id := md.Get(proto.HeaderId)
	return len(id) > 0 && msg.GetKey() == id[0] && msg.GetRemoteKey() == id[0]
}

// withProbeCredentials returns md with the peer auth credentials of probe in place of
// any the metadata carries, which are dropped even when the probe has none. Only the
// peer auth keys are taken, so a probe cannot rewrite the peer ID or the stream version.
func withProbeCredentials(md metadata.MD, probe *proto.EncryptedMessage) metadata.MD {
	creds := probe.GetPeerAuth()
	out := md.Copy()
	for _, key := range peerauth.MetadataKeys() {
		out.Delete(key)
		if value, ok := creds[key]; ok {
			out.Set(key, string(value))
		}
	}
	return out
}

// probeCredentials returns the peer auth credentials of probe as metadata, nil when it
// carries none.
func probeCredentials(probe *proto.EncryptedMessage) metadata.MD {
	if len(probe.GetPeerAuth()) == 0 {
		return nil
	}
	return withProbeCredentials(metadata.MD{}, probe)
}

// streamExpiry fires when the token a message-carrying stream was authenticated with
// expires: Send checks the token on every call, the stream at registration and on each
// renewal probe. A stream that carries no messages, or a legacy one, never fires.
func streamExpiry(p *peer.Peer, version int) (<-chan time.Time, func()) {
	if version < 1 || p.TokenExpiry.IsZero() {
		return nil, func() {}
	}
	return newExpiryTimer(p.TokenExpiry)
}

// rearmStreamExpiry stops the current expiry timer and starts one for expiry.
func rearmStreamExpiry(stop func(), expiry time.Time) (<-chan time.Time, func()) {
	stop()
	return newExpiryTimer(expiry)
}

func newExpiryTimer(expiry time.Time) (<-chan time.Time, func()) {
	timer := time.NewTimer(time.Until(expiry))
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
// for delivery, in order per destination. It echoes registrationProbe first, when set.
// It returns when the stream ends, on any read error including EOF, once the queued
// messages were delivered.
func (s *Server) readStream(p *peer.Peer, registrationProbe *proto.EncryptedMessage, renewed chan time.Time) {
	if registrationProbe != nil {
		if err := s.echoProbe(p, registrationProbe); err != nil {
			return
		}
	}
	tokenExpiry := p.TokenExpiry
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
			if expiry, ok := s.renewStreamToken(p, msg, tokenExpiry); ok {
				tokenExpiry = expiry
				publishRenewal(renewed, expiry)
			}
			if err := s.echoProbe(p, msg); err != nil {
				return
			}
			continue
		}
		if reason := s.streamDropReason(p, msg, tokenExpiry); reason != "" {
			s.recordStreamDrop(p, msg, reason)
			continue
		}
		if reason := deliveries.enqueue(msg); reason != "" {
			s.recordStreamDrop(p, msg, reason)
		}
	}
}

// renewStreamToken authenticates the credentials a probe on p's stream carries and
// returns the new token expiry. Only an authenticated stream renews, and only to a later
// expiry: a failed renewal leaves the stream to close at the current one.
func (s *Server) renewStreamToken(p *peer.Peer, probe *proto.EncryptedMessage, current time.Time) (time.Time, bool) {
	md := probeCredentials(probe)
	if md == nil || !p.Authenticated {
		return time.Time{}, false
	}
	authenticated, expiry, err := s.peerAuth.authenticate(md, p.Id)
	if err != nil || !authenticated {
		s.recordTokenEvent(labelTokenRenewalRejected)
		return time.Time{}, false
	}
	if !expiry.After(current) {
		return time.Time{}, false
	}
	s.recordTokenEvent(labelTokenRenewed)
	return expiry, true
}

// recordTokenEvent counts a token renewal, a rejected renewal or an expiry on a stream.
func (s *Server) recordTokenEvent(event string) {
	s.metrics.StreamTokenEvents.Add(context.Background(), 1, metric.WithAttributes(attribute.String(labelEvent, event)))
}

// publishRenewal hands expiry to the stream handler, replacing a renewal it has not
// taken yet. Only the reader sends on renewed.
func publishRenewal(renewed chan time.Time, expiry time.Time) {
	for {
		select {
		case renewed <- expiry:
			return
		default:
		}
		select {
		case <-renewed:
		default:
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
func (s *Server) streamDropReason(p *peer.Peer, msg *proto.EncryptedMessage, tokenExpiry time.Time) string {
	if msg.GetKey() != p.Id {
		return labelDropForeignSender
	}
	if err := validatePeerKey(msg.GetRemoteKey()); err != nil {
		return labelDropInvalidKey
	}
	if current, found := s.registry.Get(p.Id); !found || current != p {
		return labelDropReplaced
	}
	if !tokenExpiry.IsZero() && !time.Now().Before(tokenExpiry) {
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
	echo := &proto.EncryptedMessage{Key: msg.GetKey(), RemoteKey: msg.GetRemoteKey(), Body: msg.GetBody()}
	if err := p.Send(echo); err != nil {
		log.Tracef("failed to echo a probe to peer [%s]: %v", p.Id, err)
		return err
	}
	return nil
}

// RegisterPeer registers the peer that opened stream, authenticated by the credentials in
// the stream metadata.
func (s *Server) RegisterPeer(stream proto.SignalExchange_ConnectStreamServer, cancel context.CancelFunc) (*peer.Peer, error) {
	md, _ := metadata.FromIncomingContext(stream.Context())
	return s.registerPeer(stream, cancel, md)
}

// streamPeerID returns the peer ID the stream metadata names, refusing a missing or
// malformed one.
func (s *Server) streamPeerID(stream proto.SignalExchange_ConnectStreamServer) (string, error) {
	id := metadata.ValueFromIncomingContext(stream.Context(), proto.HeaderId)
	if id == nil {
		s.metrics.RegistrationFailures.Add(stream.Context(), 1, metric.WithAttributes(attribute.String(labelError, labelErrorMissingId)))
		return "", status.Errorf(codes.FailedPrecondition, "missing connection header: %s", proto.HeaderId)
	}
	if err := validatePeerKey(id[0]); err != nil {
		s.metrics.RegistrationFailures.Add(stream.Context(), 1, metric.WithAttributes(attribute.String(labelError, labelErrorInvalidId)))
		return "", err
	}
	return id[0], nil
}

// registerPeer registers the peer that opened stream, authenticated by the credentials in md.
func (s *Server) registerPeer(stream proto.SignalExchange_ConnectStreamServer, cancel context.CancelFunc, md metadata.MD) (*peer.Peer, error) {
	log.Debugf("registering new peer")
	start := time.Now()
	id, err := s.streamPeerID(stream)
	if err != nil {
		return nil, err
	}

	authenticated, tokenExpiry, err := s.peerAuth.authenticate(md, id)
	if err != nil {
		s.metrics.RegistrationFailures.Add(stream.Context(), 1, metric.WithAttributes(attribute.String(labelError, labelErrorPeerAuth)))
		return nil, err
	}

	p := peer.NewPeer(id, stream, cancel)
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
	// A message from another Signal instance did not pass through deliver.
	msg.PeerAuth = nil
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
