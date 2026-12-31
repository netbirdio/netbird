package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	gstatus "google.golang.org/grpc/status"

	"github.com/cenkalti/backoff/v4"
	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/protobuf/protoadapt"

	nbgrpc "github.com/netbirdio/netbird/client/grpc"
	"github.com/netbirdio/netbird/client/hbwatch"
	"github.com/netbirdio/netbird/client/netevents"
	"github.com/netbirdio/netbird/client/system"
	"github.com/netbirdio/netbird/encryption"
	"github.com/netbirdio/netbird/shared/alignedhb"
	"github.com/netbirdio/netbird/shared/management/domain"
	nbmgmtgrpc "github.com/netbirdio/netbird/shared/management/grpc"
	"github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/management/securitykey/keyproof"
	"github.com/netbirdio/netbird/shared/peerauth"
	"github.com/netbirdio/netbird/shared/relay/messages"
	"github.com/netbirdio/netbird/util/wsproxy"
)

const ConnectTimeout = 10 * time.Second

const healthCheckTimeout = 5 * time.Second

// stockCheckInterval is how long a Sync stream without aligned heartbeats may stay
// silent. It is the ping interval of clients that do not ask for them.
const stockCheckInterval = 30 * time.Second

const (
	// EnvMaxRecvMsgSize overrides the default gRPC max receive message size
	// for the management client connection. Value is in bytes.
	EnvMaxRecvMsgSize = "NB_MANAGEMENT_GRPC_MAX_MSG_SIZE"

	// defaultMaxRecvMsgSize is the max gRPC receive message size used for the
	// management client connection when EnvMaxRecvMsgSize is unset or invalid.
	// It overrides the gRPC library default of 4 MB.
	defaultMaxRecvMsgSize = 1024 * 1024 * 16

	errMsgMgmtPublicKey    = "failed getting Management Service public key: %s"
	errMsgNoMgmtConnection = "no connection to management"
)

// ErrSecurityKeysUnsupported reports that the management server does not implement the
// security key RPCs.
var ErrSecurityKeysUnsupported = errors.New("management server does not support security keys")

// ConnStateNotifier is a wrapper interface of the status recorders
type ConnStateNotifier interface {
	MarkManagementDisconnected(error)
	MarkManagementConnected()
}

type GrpcClient struct {
	key                   wgtypes.Key
	authPub               []byte
	realClient            proto.ManagementServiceClient
	ctx                   context.Context
	conn                  *grpc.ClientConn
	connStateCallback     ConnStateNotifier
	connStateCallbackLock sync.RWMutex
	serverURL             string

	// netMgr gates the stream retry loop on OS-reported network
	// availability and sweeps the transport on network change.
	netMgr *netevents.Manager

	// syncStreamErr holds the last Sync stream error, or nil while the stream
	// is established and healthy. GetServerKey succeeds even when the peer
	// cannot sync (e.g. the server returns "settings not found"), so the
	// health probe must consult this to avoid reporting a healthy management
	// connection while the Sync stream keeps failing.
	syncStreamMu  sync.RWMutex
	syncStreamErr error

	// alignedPeriod is the heartbeat period Management confirmed on the
	// current Sync stream in nanoseconds, zero without an aligned answer.
	alignedPeriod atomic.Int64
	// lastReceived is when the Sync stream last opened or delivered a message, in
	// Unix nanoseconds.
	lastReceived atomic.Int64
	// updateInProgress is set while the receive loop applies an update. It reads no
	// heartbeats then, so a healthy stream looks silent.
	updateInProgress atomic.Bool
	// tcpKeepAlive follows the TCP keepalive of the connection to the answer.
	tcpKeepAlive nbgrpc.TCPKeepAlive
}

// alignedRequest returns the aligned heartbeat period this client asks for. A
// var so tests can turn the request on outside mobile builds.
var alignedRequest = alignedhb.ClientPeriod

type ExposeRequest struct {
	NamePrefix string
	Domain     string
	Port       uint16
	Protocol   int
	Pin        string
	Password   string
	UserGroups []string
	ListenPort uint16
}

type ExposeResponse struct {
	ServiceName      string
	Domain           string
	ServiceURL       string
	PortAutoAssigned bool
}

// MaxRecvMsgSize returns the configured max gRPC receive message size from
// the environment, or defaultMaxRecvMsgSize (16 MB) if unset or invalid.
func MaxRecvMsgSize() int {
	val := os.Getenv(EnvMaxRecvMsgSize)
	if val == "" {
		return defaultMaxRecvMsgSize
	}

	size, err := strconv.Atoi(val)
	if err != nil {
		log.Warnf("invalid %s value %q, using default: %v", EnvMaxRecvMsgSize, val, err)
		return defaultMaxRecvMsgSize
	}

	if size <= 0 {
		log.Warnf("invalid %s value %d, must be positive, using default", EnvMaxRecvMsgSize, size)
		return defaultMaxRecvMsgSize
	}

	return size
}

// Option configures optional GrpcClient behavior.
type Option func(*GrpcClient)

// WithAuthKey sends the peer's auth public key on login, so Management can issue Signal and
// Relay tokens bound to it.
func WithAuthKey(pub *peerauth.PublicKey) Option {
	return func(c *GrpcClient) {
		c.authPub = nil
		if pub != nil {
			c.authPub = pub.Bytes()
		}
	}
}

// WithNetEvents injects the OS network event handling.
func WithNetEvents(events *netevents.Manager) Option {
	return func(c *GrpcClient) { c.netMgr = events }
}

// NewClient creates a new client to Management service
func NewClient(ctx context.Context, addr string, ourPrivateKey wgtypes.Key, tlsEnabled bool, opts ...Option) (*GrpcClient, error) {
	// Options apply before dialing: the sweeper must wrap the first connection too.
	c := &GrpcClient{
		key:                   ourPrivateKey,
		ctx:                   ctx,
		connStateCallbackLock: sync.RWMutex{},
		serverURL:             addr,
	}
	for _, opt := range opts {
		opt(c)
	}

	var extraOpts []grpc.DialOption
	if maxSize := MaxRecvMsgSize(); maxSize > 0 {
		extraOpts = append(extraOpts, grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxSize)))
		log.Infof("management gRPC max receive message size set to %d bytes", maxSize)
	}
	var sweeper nbgrpc.Sweeper
	if c.netMgr != nil {
		sweeper = c.netMgr
	}
	extraOpts = append(extraOpts, nbgrpc.WithDialHooks(sweeper, &c.tcpKeepAlive))

	var conn *grpc.ClientConn
	operation := func() error {
		var err error
		conn, err = nbgrpc.CreateConnection(ctx, addr, tlsEnabled, wsproxy.ManagementComponent, extraOpts...)
		if err != nil {
			return fmt.Errorf("create connection: %w", err)
		}
		return nil
	}

	err := nbgrpc.Retry(ctx, operation, nbgrpc.Backoff(ctx), nil)
	if err != nil {
		log.Errorf("failed creating connection to Management Service: %v", err)
		return nil, err
	}

	c.conn = conn
	c.realClient = proto.NewManagementServiceClient(conn)
	return c, nil
}

// GetServerURL returns the management server URL
func (c *GrpcClient) GetServerURL() string {
	return c.serverURL
}

// Close closes connection to the Management Service
func (c *GrpcClient) Close() error {
	return c.conn.Close()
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

// ready indicates whether the client is okay and ready to be used
// for now it just checks whether gRPC connection to the service is ready
func (c *GrpcClient) ready() bool {
	return c.conn.GetState() == connectivity.Ready || c.conn.GetState() == connectivity.Idle
}

// Sync wraps the real client's Sync endpoint call and takes care of retries and encryption/decryption of messages
// Blocking request. The result will be sent via msgHandler callback function
func (c *GrpcClient) Sync(ctx context.Context, getInfo func(ctx context.Context) *system.Info, msgHandler func(msg *proto.SyncResponse) error) error {
	return c.withMgmtStream(ctx, func(ctx context.Context, serverPubKey wgtypes.Key, backOff backoff.BackOff) error {
		return c.handleSyncStream(ctx, serverPubKey, getInfo, msgHandler, backOff)
	})
}

// Job wraps the real client's Job endpoint call and takes care of retries and encryption/decryption of messages
// Blocking request. The result will be sent via msgHandler callback function
func (c *GrpcClient) Job(ctx context.Context, msgHandler func(msg *proto.JobRequest) *proto.JobResponse) error {
	return c.withMgmtStream(ctx, func(ctx context.Context, serverPubKey wgtypes.Key, backOff backoff.BackOff) error {
		return c.handleJobStream(ctx, serverPubKey, msgHandler, backOff)
	})
}

// withMgmtStream runs a streaming operation against the ManagementService
// It takes care of retries, connection readiness, and fetching server public key.
func (c *GrpcClient) withMgmtStream(
	ctx context.Context,
	handler func(ctx context.Context, serverPubKey wgtypes.Key, backOff backoff.BackOff) error,
) error {
	backOff := c.netMgr.QuickRetryBackoff(ctx, defaultBackoff(ctx))
	operation := func() error {
		// suspend reconnect attempts while the OS reports no usable network.
		// Wait only errors on a cancelled context, which means shutdown, so
		// stop the loop without reporting a failure.
		if waited, err := c.netMgr.Wait(ctx); err != nil {
			log.Debugf("management connection context has been canceled while offline, this usually indicates shutdown")
			return nil //nolint:nilerr // a cancelled context means shutdown, not a retryable failure
		} else if waited {
			backOff.Reset()
			// dials attempted while offline grew the channel's internal backoff;
			// reset it too, or the reconnect waits out that timer first
			c.conn.ResetConnectBackoff()
		}

		connState := c.conn.GetState()
		log.Debugf("management connection state %v", connState)
		if connState == connectivity.Shutdown {
			return backoff.Permanent(fmt.Errorf("connection to management has been shut down"))
		}
		if !(connState == connectivity.Ready || connState == connectivity.Idle) {
			// A dial may already be in flight (e.g. the other stream triggered
			// it after a network change); wait for it to settle and proceed if
			// the channel became usable, instead of burning a backoff round on
			// a successful dial. A failed dial errors out as before.
			c.conn.WaitForStateChange(ctx, connState)
			connState = c.conn.GetState()
			if !(connState == connectivity.Ready || connState == connectivity.Idle) {
				return fmt.Errorf("connection to management is not ready and in %s state", connState)
			}
		}

		serverPubKey, err := c.getServerPublicKey()
		if err != nil {
			log.Debugf(errMsgMgmtPublicKey, err)
			return err
		}

		return handler(ctx, *serverPubKey, backOff)
	}

	err := nbgrpc.Retry(ctx, operation, backOff, c.netMgr)
	if err != nil {
		log.Warnf("exiting the Management service connection retry loop due to the unrecoverable error: %s", err)
	}

	return err
}

func (c *GrpcClient) handleJobStream(
	ctx context.Context,
	serverPubKey wgtypes.Key,
	msgHandler func(msg *proto.JobRequest) *proto.JobResponse,
	backOff backoff.BackOff,
) error {
	ctx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	stream, err := c.realClient.Job(ctx)
	if err != nil {
		log.Errorf("failed to open job stream: %v", err)
		return err
	}

	// Handshake with the server
	if err := c.sendHandshake(ctx, stream, serverPubKey); err != nil {
		return err
	}

	log.Debug("job stream handshake sent successfully")

	// The stream is up, so reset the backoff. This matters for two reasons,
	// both caused by the backoff lib not resetting its state on a successful
	// connection:
	//  1. Without a reset, after a connect followed by an error the next retry
	//     starts from the accumulated (large) interval instead of retrying
	//     promptly, delaying reconnection.
	//  2. Worse, once the accumulated elapsed time exceeds MaxElapsedTime, the
	//     next stream error makes NextBackOff() return Stop, so the retry loop
	//     exits immediately. That error is then mislabeled unrecoverable and
	//     bubbles up to trigger a full engine restart / data-plane teardown
	//     instead of a silent reconnection.
	backOff.Reset()

	// Main loop: receive, process, respond
	for {
		jobReq, err := c.receiveJobRequest(ctx, stream, serverPubKey)
		if err != nil {
			if ctx.Err() != nil {
				log.Debugf("job stream context has been canceled, this usually indicates shutdown")
				return nil
			}
			if s, ok := gstatus.FromError(err); ok {
				switch s.Code() {
				case codes.PermissionDenied:
					c.notifyDisconnected(err)
					return backoff.Permanent(err) // unrecoverable error, propagate to the upper layer
				case codes.Unimplemented:
					log.Warn("Job feature is not supported by the current management server version. " +
						"Please update the management service to use this feature.")
					return nil
				}
			}
			log.Warnf("job stream disconnected, will retry silently. Reason: %v", err)
			return err
		}

		if jobReq == nil || len(jobReq.ID) == 0 {
			log.Debug("received unknown or empty job request, skipping")
			continue
		}

		log.Infof("received a new job from the management server (ID: %s)", jobReq.ID)
		jobResp := c.processJobRequest(ctx, jobReq, msgHandler)
		if err := c.sendJobResponse(ctx, stream, serverPubKey, jobResp); err != nil {
			return err
		}
	}
}

// sendHandshake sends the initial handshake message
func (c *GrpcClient) sendHandshake(ctx context.Context, stream proto.ManagementService_JobClient, serverPubKey wgtypes.Key) error {
	handshakeReq := &proto.JobRequest{
		ID: []byte(uuid.New().String()),
	}
	encHello, err := encryption.EncryptMessage(serverPubKey, c.key, handshakeReq)
	if err != nil {
		log.Errorf("failed to encrypt handshake message: %v", err)
		return err
	}
	return stream.Send(&proto.EncryptedMessage{
		WgPubKey: c.key.PublicKey().String(),
		Body:     encHello,
	})
}

// receiveJobRequest waits for and decrypts a job request
func (c *GrpcClient) receiveJobRequest(
	ctx context.Context,
	stream proto.ManagementService_JobClient,
	serverPubKey wgtypes.Key,
) (*proto.JobRequest, error) {
	encryptedMsg, err := stream.Recv()
	if err != nil {
		return nil, err
	}

	jobReq := &proto.JobRequest{}
	if err := encryption.DecryptMessage(serverPubKey, c.key, encryptedMsg.Body, jobReq); err != nil {
		log.Warnf("failed to decrypt job request: %v", err)
		return nil, err
	}

	return jobReq, nil
}

// processJobRequest executes the handler and ensures a valid response
func (c *GrpcClient) processJobRequest(
	ctx context.Context,
	jobReq *proto.JobRequest,
	msgHandler func(msg *proto.JobRequest) *proto.JobResponse,
) *proto.JobResponse {
	jobResp := msgHandler(jobReq)
	if jobResp == nil {
		jobResp = &proto.JobResponse{
			ID:     jobReq.ID,
			Status: proto.JobStatus_failed,
			Reason: []byte("handler returned nil response"),
		}
		log.Warnf("job handler returned nil for job %s", string(jobReq.ID))
	}
	return jobResp
}

// sendJobResponse encrypts and sends a job response
func (c *GrpcClient) sendJobResponse(
	ctx context.Context,
	stream proto.ManagementService_JobClient,
	serverPubKey wgtypes.Key,
	resp *proto.JobResponse,
) error {
	encResp, err := encryption.EncryptMessage(serverPubKey, c.key, resp)
	if err != nil {
		log.Errorf("failed to encrypt job response for job %s: %v", string(resp.ID), err)
		return err
	}

	if err := stream.Send(&proto.EncryptedMessage{
		WgPubKey: c.key.PublicKey().String(),
		Body:     encResp,
	}); err != nil {
		log.Errorf("failed to send job response for job %s: %v", string(resp.ID), err)
		return err
	}

	log.Infof("job response sent for job %s (status: %s)", string(resp.ID), resp.Status.String())
	return nil
}

func (c *GrpcClient) handleSyncStream(ctx context.Context, serverPubKey wgtypes.Key, getInfo func(ctx context.Context) *system.Info, msgHandler func(msg *proto.SyncResponse) error, backOff backoff.BackOff) error {
	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	stream, err := c.connectToSyncStream(streamCtx, serverPubKey, getInfo(streamCtx))
	if err != nil {
		log.Debugf("failed to open Management Service stream: %s", err)
		c.notifyDisconnected(err)
		c.setSyncStreamDisconnected(err)
		if s, ok := gstatus.FromError(err); ok && s.Code() == codes.PermissionDenied {
			return backoff.Permanent(err) // unrecoverable error, propagate to the upper layer
		}
		return err
	}

	log.Infof("connected to the Management Service stream")
	c.notifyConnected()
	c.setSyncStreamConnected()

	// The stream is up, so reset the backoff. This matters for two reasons,
	// both caused by the backoff lib not resetting its state on a successful
	// connection:
	//  1. Without a reset, after a connect followed by an error the next retry
	//     starts from the accumulated (large) interval instead of retrying
	//     promptly, delaying reconnection.
	//  2. Worse, once the accumulated elapsed time exceeds MaxElapsedTime, the
	//     next stream error makes NextBackOff() return Stop, so the retry loop
	//     exits immediately. That error is then mislabeled unrecoverable and
	//     bubbles up to trigger a full engine restart / data-plane teardown
	//     instead of a silent reconnection.
	backOff.Reset()

	c.markReceived()
	if _, asked := alignedRequest(); asked {
		go c.checkStockStream(streamCtx)
	}

	// A stale stream is cancelled and the retry loop reconnects.
	unregisterStale := hbwatch.Register(hbwatch.Management, hbwatch.Registration{
		Kind:  hbwatch.ActionReconnect,
		Stale: c.staleReconnect(cancelStream),
		Addr:  c.serverURL,
	})
	defer unregisterStale()

	// blocking until error
	err = c.receiveUpdatesEvents(stream, serverPubKey, msgHandler)
	if err != nil {
		c.notifyDisconnected(err)
		c.setSyncStreamDisconnected(err)
		if ctx.Err() != nil {
			log.Debugf("management connection context has been canceled, this usually indicates shutdown")
			return nil
		}
		if s, ok := gstatus.FromError(err); ok && s.Code() == codes.PermissionDenied {
			return backoff.Permanent(err) // unrecoverable error, propagate to the upper layer
		}
		log.Warnf("disconnected from the Management service but will retry silently. Reason: %v", err)
		return err
	}

	return nil
}

func (c *GrpcClient) connectToSyncStream(ctx context.Context, serverPubKey wgtypes.Key, sysInfo *system.Info) (proto.ManagementService_SyncClient, error) {
	req := &proto.SyncRequest{Meta: infoToMetaData(sysInfo)}
	if period, ok := alignedRequest(); ok {
		req.AlignedHeartbeat = &proto.AlignedHeartbeatRequest{PeriodSeconds: alignedhb.PeriodSeconds(period)}
	}
	// A new stream starts unaligned until its own answer arrives.
	c.setAlignedPeriod(0)

	myPrivateKey := c.key
	myPublicKey := myPrivateKey.PublicKey()

	encryptedReq, err := encryption.EncryptMessage(serverPubKey, myPrivateKey, req)
	if err != nil {
		log.Errorf("failed encrypting message: %s", err)
		return nil, err
	}
	syncReq := &proto.EncryptedMessage{WgPubKey: myPublicKey.String(), Body: encryptedReq}
	sync, err := c.realClient.Sync(ctx, syncReq)
	if err != nil {
		return nil, err
	}
	return sync, nil
}

// staleReconnect returns the hbwatch stale action of a stream: cancel it, unless the
// receive loop is busy with an update.
func (c *GrpcClient) staleReconnect(cancelStream context.CancelFunc) func() {
	return func() {
		if c.updateInProgress.Load() {
			log.Debugf("management sync stream is stale while an update is applied, keeping it")
			return
		}
		log.Warnf("management sync stream is stale, reconnecting")
		cancelStream()
	}
}

// checkStockStream sends a health request whenever the Sync stream was silent for
// stockCheckInterval, until the server confirms the aligned heartbeat. A client that asks
// for the heartbeat pings only every 70 s, too rare for a proxy with a 60 s idle timeout.
func (c *GrpcClient) checkStockStream(ctx context.Context) {
	timer := time.NewTimer(stockCheckInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		if c.getAlignedPeriod() > 0 {
			return
		}

		// A negative silence means the wall clock went back: check now.
		silent := time.Since(time.Unix(0, c.lastReceived.Load()))
		if silent >= 0 && silent < stockCheckInterval {
			timer.Reset(stockCheckInterval - silent)
			continue
		}

		timer.Reset(stockCheckInterval)
		c.sendStockCheck(ctx)
	}
}

// sendStockCheck sends one health request. A failure is only logged: the gRPC ping finds
// a dead connection, and a reconnect would add load to a slow server.
func (c *GrpcClient) sendStockCheck(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, healthCheckTimeout)
	defer cancel()
	if _, err := c.realClient.IsHealthy(ctx, &proto.Empty{}); err != nil {
		log.Debugf("failed to send a health request on a silent management connection: %v", err)
	}
}

func (c *GrpcClient) markReceived() {
	c.lastReceived.Store(time.Now().UnixNano())
}

func (c *GrpcClient) setAlignedPeriod(period time.Duration) {
	c.alignedPeriod.Store(int64(period))
}

func (c *GrpcClient) getAlignedPeriod() time.Duration {
	return time.Duration(c.alignedPeriod.Load())
}

// applyAlignedAnswer reads the aligned heartbeat answer of the first
// response on a Sync stream that carries a peer config. An aligned answer
// switches the TCP keepalive; a peer config without one is a stock answer and
// the stream runs stock on the connection it has. decided is false for a
// response without either, so the next one is read.
func (c *GrpcClient) applyAlignedAnswer(resp *proto.SyncResponse) (decided bool) {
	cfg := alignedConfig(resp)
	if cfg == nil && resp.GetPeerConfig() == nil && resp.GetNetworkMap().GetPeerConfig() == nil {
		return false
	}
	if cfg.GetEnabled() && cfg.GetPeriodSeconds() > 0 {
		period := alignedhb.ClampPeriod(time.Duration(cfg.GetPeriodSeconds()) * time.Second)
		c.setAlignedPeriod(period)
		hbwatch.Confirm(hbwatch.Management, period)
		c.tcpKeepAlive.SetAligned(period)
		phase := alignedhb.Phase(messages.HashID(c.key.PublicKey().String()), period)
		log.Infof("aligned heartbeat on the Management stream, period %s, phase %d ms", period, phase.Milliseconds())
		return true
	}
	c.setAlignedPeriod(0)
	if _, asked := alignedRequest(); asked {
		log.Infof("Management answered stock, the stream runs stock")
	}
	return true
}

// alignedConfig returns the aligned heartbeat config of resp, in the peer
// config or in the network map peer config, or nil when resp has neither.
func alignedConfig(resp *proto.SyncResponse) *proto.AlignedHeartbeatConfig {
	if cfg := resp.GetPeerConfig().GetAlignedHeartbeat(); cfg != nil {
		return cfg
	}
	return resp.GetNetworkMap().GetPeerConfig().GetAlignedHeartbeat()
}

func (c *GrpcClient) receiveUpdatesEvents(stream proto.ManagementService_SyncClient, serverPubKey wgtypes.Key, msgHandler func(msg *proto.SyncResponse) error) error {
	first := true
	for {
		update, err := stream.Recv()
		if err == io.EOF {
			log.Debugf("Management stream has been closed by server: %s", err)
			return err
		}
		if err != nil {
			log.Debugf("disconnected from Management Service sync stream: %v", err)
			return err
		}

		c.markReceived()

		log.Debugf("got an update message from Management Service")
		decryptedResp := &proto.SyncResponse{}
		err = encryption.DecryptMessage(serverPubKey, c.key, update.Body, decryptedResp)
		if err != nil {
			log.Errorf("failed decrypting update message from Management Service: %s", err)
			return err
		}

		// A heartbeat only proves the stream is alive: it never reaches
		// the network map handler.
		if decryptedResp.GetHeartbeat() != nil {
			if period := c.getAlignedPeriod(); period > 0 {
				hbwatch.Seen(hbwatch.Management, period)
			}
			continue
		}

		if first && c.applyAlignedAnswer(decryptedResp) {
			first = false
		}

		c.updateInProgress.Store(true)
		err = msgHandler(decryptedResp)
		c.updateInProgress.Store(false)
		if err != nil {
			log.Errorf("failed handling an update message received from Management Service: %v", err.Error())
		}
	}
}

// HealthCheck actively probes the management server and returns an error if unreachable.
// Used to validate connectivity before committing configuration changes.
func (c *GrpcClient) HealthCheck() error {
	if !c.ready() {
		return errors.New(errMsgNoMgmtConnection)
	}

	_, err := c.getServerPublicKey()
	return err
}

// getServerPublicKey fetches the server's WireGuard public key.
func (c *GrpcClient) getServerPublicKey() (*wgtypes.Key, error) {
	mgmCtx, cancel := context.WithTimeout(c.ctx, 5*time.Second)
	defer cancel()
	resp, err := c.realClient.GetServerKey(mgmCtx, &proto.Empty{})
	if err != nil {
		return nil, fmt.Errorf("failed getting Management Service public key: %w", err)
	}

	serverKey, err := wgtypes.ParseKey(resp.Key)
	if err != nil {
		return nil, err
	}

	return &serverKey, nil
}

// IsHealthy returns the current connection status without blocking.
// Used by the engine to monitor connectivity in the background.
func (c *GrpcClient) IsHealthy() bool {
	switch c.conn.GetState() {
	case connectivity.TransientFailure:
		return false
	case connectivity.Connecting:
		return true
	case connectivity.Shutdown:
		return true
	case connectivity.Idle:
	case connectivity.Ready:
	}

	ctx, cancel := context.WithTimeout(c.ctx, healthCheckTimeout)
	defer cancel()

	_, err := c.realClient.IsHealthy(ctx, &proto.Empty{})
	if err != nil {
		c.notifyDisconnected(err)
		log.Warnf("health check returned: %s", err)
		return false
	}

	if syncErr := c.syncStreamError(); syncErr != nil {
		c.notifyDisconnected(syncErr)
		log.Warnf("management transport is up but the Sync stream is unhealthy: %s", syncErr)
		return false
	}

	c.notifyConnected()
	return true
}

func (c *GrpcClient) login(req *proto.LoginRequest) (*proto.LoginResponse, error) {
	if !c.ready() {
		return nil, gstatus.Error(codes.Unavailable, errMsgNoMgmtConnection)
	}

	serverKey, err := c.getServerPublicKey()
	if err != nil {
		return nil, err
	}

	loginReq, err := encryption.EncryptMessage(*serverKey, c.key, req)
	if err != nil {
		log.Errorf("failed to encrypt message: %s", err)
		return nil, err
	}

	var resp *proto.EncryptedMessage
	operation := func() error {
		mgmCtx, cancel := context.WithTimeout(context.Background(), ConnectTimeout)
		defer cancel()

		var err error
		resp, err = c.realClient.Login(mgmCtx, &proto.EncryptedMessage{
			WgPubKey: c.key.PublicKey().String(),
			Body:     loginReq,
		})
		if err != nil {
			// retry only on context canceled
			if s, ok := gstatus.FromError(err); ok && s.Code() == codes.Canceled {
				return err
			}
			return backoff.Permanent(err)
		}

		return nil
	}

	err = backoff.Retry(operation, nbgrpc.Backoff(c.ctx))
	if err != nil {
		// PermissionDenied is how management asks an unknown peer to register,
		// which the caller does next, so it is not an error worth reporting.
		if s, ok := gstatus.FromError(err); ok && s.Code() == codes.PermissionDenied {
			log.Debugf("login to Management Service refused: %v", err)
		} else {
			log.Errorf("failed to login to Management Service: %v", err)
		}
		return nil, err
	}

	loginResp := &proto.LoginResponse{}
	err = encryption.DecryptMessage(*serverKey, c.key, resp.Body, loginResp)
	if err != nil {
		log.Errorf("failed to decrypt login response: %s", err)
		return nil, err
	}

	return loginResp, nil
}

// Register registers peer on Management Server. It actually calls a Login endpoint with a provided setup key
// Takes care of encrypting and decrypting messages.
// This method will also collect system info and send it with the request (e.g. hostname, os, etc)
func (c *GrpcClient) Register(setupKey string, jwtToken string, sysInfo *system.Info, pubSSHKey []byte, dnsLabels domain.List) (*proto.LoginResponse, error) {
	keys := &proto.PeerKeys{
		SshPubKey:  pubSSHKey,
		WgPubKey:   []byte(c.key.PublicKey().String()),
		AuthPubKey: c.authPub,
	}
	return c.login(&proto.LoginRequest{SetupKey: setupKey, Meta: infoToMetaData(sysInfo), JwtToken: jwtToken, PeerKeys: keys, DnsLabels: dnsLabels.ToPunycodeList()})
}

// Login attempts login to Management Server. Takes care of encrypting and decrypting messages.
func (c *GrpcClient) Login(sysInfo *system.Info, pubSSHKey []byte, dnsLabels domain.List) (*proto.LoginResponse, error) {
	keys := &proto.PeerKeys{
		SshPubKey:  pubSSHKey,
		WgPubKey:   []byte(c.key.PublicKey().String()),
		AuthPubKey: c.authPub,
	}
	return c.login(&proto.LoginRequest{Meta: infoToMetaData(sysInfo), PeerKeys: keys, DnsLabels: dnsLabels.ToPunycodeList()})
}

// ExtendAuthSession refreshes the peer's SSO session deadline on the management
// server using a freshly issued JWT. The tunnel is untouched: no network map
// sync, no peer reconnect. Returns the new absolute UTC deadline (zero time
// when the server reports the field empty).
func (c *GrpcClient) ExtendAuthSession(sysInfo *system.Info, jwtToken string) (*proto.ExtendAuthSessionResponse, error) {
	if !c.ready() {
		return nil, errors.New(errMsgNoMgmtConnection)
	}

	serverKey, err := c.getServerPublicKey()
	if err != nil {
		return nil, err
	}

	reqBody, err := encryption.EncryptMessage(*serverKey, c.key, &proto.ExtendAuthSessionRequest{
		JwtToken: jwtToken,
		Meta:     infoToMetaData(sysInfo),
	})
	if err != nil {
		log.Errorf("failed to encrypt extend auth session message: %s", err)
		return nil, err
	}

	mgmCtx, cancel := context.WithTimeout(c.ctx, ConnectTimeout)
	defer cancel()

	resp, err := c.realClient.ExtendAuthSession(mgmCtx, &proto.EncryptedMessage{
		WgPubKey: c.key.PublicKey().String(),
		Body:     reqBody,
	})
	if err != nil {
		log.Errorf("failed to extend auth session on Management Service: %v", err)
		return nil, err
	}

	out := &proto.ExtendAuthSessionResponse{}
	if err := encryption.DecryptMessage(*serverKey, c.key, resp.Body, out); err != nil {
		log.Errorf("failed to decrypt extend auth session response: %s", err)
		return nil, err
	}
	return out, nil
}

// GetDeviceAuthorizationFlow returns a device authorization flow information.
// It also takes care of encrypting and decrypting messages.
func (c *GrpcClient) GetDeviceAuthorizationFlow() (*proto.DeviceAuthorizationFlow, error) {
	if !c.ready() {
		return nil, fmt.Errorf("no connection to management in order to get device authorization flow")
	}

	serverKey, err := c.getServerPublicKey()
	if err != nil {
		return nil, err
	}

	mgmCtx, cancel := context.WithTimeout(c.ctx, time.Second*2)
	defer cancel()

	message := &proto.DeviceAuthorizationFlowRequest{}
	encryptedMSG, err := encryption.EncryptMessage(*serverKey, c.key, message)
	if err != nil {
		return nil, err
	}

	resp, err := c.realClient.GetDeviceAuthorizationFlow(mgmCtx, &proto.EncryptedMessage{
		WgPubKey: c.key.PublicKey().String(),
		Body:     encryptedMSG},
	)
	if err != nil {
		return nil, err
	}

	flowInfoResp := &proto.DeviceAuthorizationFlow{}
	err = encryption.DecryptMessage(*serverKey, c.key, resp.Body, flowInfoResp)
	if err != nil {
		errWithMSG := fmt.Errorf("failed to decrypt device authorization flow message: %s", err)
		log.Error(errWithMSG)
		return nil, errWithMSG
	}

	return flowInfoResp, nil
}

// GetPKCEAuthorizationFlow returns the PKCE authorization flow information.
// It also takes care of encrypting and decrypting messages.
//
// sessionExtend tells the server the flow will renew an existing peer's session
// rather than log one in, so it can rule out a configuration that would let the
// IdP answer from an unrelated account. See PKCEAuthorizationFlowRequest.
func (c *GrpcClient) GetPKCEAuthorizationFlow(sessionExtend bool) (*proto.PKCEAuthorizationFlow, error) {
	if !c.ready() {
		return nil, fmt.Errorf("no connection to management in order to get pkce authorization flow")
	}

	serverKey, err := c.getServerPublicKey()
	if err != nil {
		return nil, err
	}

	mgmCtx, cancel := context.WithTimeout(c.ctx, time.Second*2)
	defer cancel()

	message := &proto.PKCEAuthorizationFlowRequest{SessionExtend: sessionExtend}
	encryptedMSG, err := encryption.EncryptMessage(*serverKey, c.key, message)
	if err != nil {
		return nil, err
	}

	resp, err := c.realClient.GetPKCEAuthorizationFlow(mgmCtx, &proto.EncryptedMessage{
		WgPubKey: c.key.PublicKey().String(),
		Body:     encryptedMSG,
	})
	if err != nil {
		return nil, err
	}

	flowInfoResp := &proto.PKCEAuthorizationFlow{}
	err = encryption.DecryptMessage(*serverKey, c.key, resp.Body, flowInfoResp)
	if err != nil {
		errWithMSG := fmt.Errorf("failed to decrypt pkce authorization flow message: %s", err)
		log.Error(errWithMSG)
		return nil, errWithMSG
	}

	return flowInfoResp, nil
}

// SyncMeta sends updated system metadata to the Management Service.
// It should be used if there is changes on peer posture check after initial sync.
func (c *GrpcClient) SyncMeta(sysInfo *system.Info) error {
	if !c.ready() {
		return errors.New(errMsgNoMgmtConnection)
	}

	serverPubKey, err := c.getServerPublicKey()
	if err != nil {
		log.Debugf(errMsgMgmtPublicKey, err)
		return err
	}

	syncMetaReq, err := encryption.EncryptMessage(*serverPubKey, c.key, &proto.SyncMetaRequest{Meta: infoToMetaData(sysInfo)})
	if err != nil {
		log.Errorf("failed to encrypt message: %s", err)
		return err
	}

	mgmCtx, cancel := context.WithTimeout(c.ctx, ConnectTimeout)
	defer cancel()

	_, err = c.realClient.SyncMeta(mgmCtx, &proto.EncryptedMessage{
		WgPubKey: c.key.PublicKey().String(),
		Body:     syncMetaReq,
	})
	return err
}

func (c *GrpcClient) setSyncStreamConnected() {
	c.syncStreamMu.Lock()
	defer c.syncStreamMu.Unlock()
	c.syncStreamErr = nil
}

func (c *GrpcClient) setSyncStreamDisconnected(err error) {
	c.syncStreamMu.Lock()
	defer c.syncStreamMu.Unlock()
	c.syncStreamErr = err
}

func (c *GrpcClient) syncStreamError() error {
	c.syncStreamMu.RLock()
	defer c.syncStreamMu.RUnlock()
	return c.syncStreamErr
}

func (c *GrpcClient) notifyDisconnected(err error) {
	c.connStateCallbackLock.RLock()
	defer c.connStateCallbackLock.RUnlock()

	if c.connStateCallback == nil {
		return
	}
	c.connStateCallback.MarkManagementDisconnected(err)
}

func (c *GrpcClient) notifyConnected() {
	c.connStateCallbackLock.RLock()
	defer c.connStateCallbackLock.RUnlock()

	if c.connStateCallback == nil {
		return
	}
	c.connStateCallback.MarkManagementConnected()
}

func (c *GrpcClient) Logout() error {
	serverKey, err := c.getServerPublicKey()
	if err != nil {
		return fmt.Errorf("get server public key: %w", err)
	}

	mgmCtx, cancel := context.WithTimeout(c.ctx, time.Second*15)
	defer cancel()

	message := &proto.Empty{}
	encryptedMSG, err := encryption.EncryptMessage(*serverKey, c.key, message)
	if err != nil {
		return fmt.Errorf("encrypt logout message: %w", err)
	}

	_, err = c.realClient.Logout(mgmCtx, &proto.EncryptedMessage{
		WgPubKey: c.key.PublicKey().String(),
		Body:     encryptedMSG,
	})
	if err != nil {
		return fmt.Errorf("logout: %w", err)
	}

	return nil
}

// CreateExpose calls the management server to create a new expose service.
func (c *GrpcClient) CreateExpose(ctx context.Context, req ExposeRequest) (*ExposeResponse, error) {
	serverPubKey, err := c.getServerPublicKey()
	if err != nil {
		return nil, err
	}

	protoReq, err := toProtoExposeServiceRequest(req)
	if err != nil {
		return nil, err
	}

	encReq, err := encryption.EncryptMessage(*serverPubKey, c.key, protoReq)
	if err != nil {
		return nil, fmt.Errorf("encrypt create expose request: %w", err)
	}

	mgmCtx, cancel := context.WithTimeout(ctx, ConnectTimeout)
	defer cancel()

	resp, err := c.realClient.CreateExpose(mgmCtx, &proto.EncryptedMessage{
		WgPubKey: c.key.PublicKey().String(),
		Body:     encReq,
	})
	if err != nil {
		return nil, err
	}

	exposeResp := &proto.ExposeServiceResponse{}
	if err := encryption.DecryptMessage(*serverPubKey, c.key, resp.Body, exposeResp); err != nil {
		return nil, fmt.Errorf("decrypt create expose response: %w", err)
	}

	return fromProtoExposeResponse(exposeResp), nil
}

// RenewExpose extends the TTL of an active expose session on the management server.
func (c *GrpcClient) RenewExpose(ctx context.Context, domain string) error {
	serverPubKey, err := c.getServerPublicKey()
	if err != nil {
		return err
	}

	req := &proto.RenewExposeRequest{Domain: domain}
	encReq, err := encryption.EncryptMessage(*serverPubKey, c.key, req)
	if err != nil {
		return fmt.Errorf("encrypt renew expose request: %w", err)
	}

	mgmCtx, cancel := context.WithTimeout(ctx, ConnectTimeout)
	defer cancel()

	_, err = c.realClient.RenewExpose(mgmCtx, &proto.EncryptedMessage{
		WgPubKey: c.key.PublicKey().String(),
		Body:     encReq,
	})
	return err
}

// StopExpose terminates an active expose session on the management server.
func (c *GrpcClient) StopExpose(ctx context.Context, domain string) error {
	serverPubKey, err := c.getServerPublicKey()
	if err != nil {
		return err
	}

	req := &proto.StopExposeRequest{Domain: domain}
	encReq, err := encryption.EncryptMessage(*serverPubKey, c.key, req)
	if err != nil {
		return fmt.Errorf("encrypt stop expose request: %w", err)
	}

	mgmCtx, cancel := context.WithTimeout(ctx, ConnectTimeout)
	defer cancel()

	_, err = c.realClient.StopExpose(mgmCtx, &proto.EncryptedMessage{
		WgPubKey: c.key.PublicKey().String(),
		Body:     encReq,
	})
	return err
}

// GetSecurityKeyChallenge returns the nonce the peer signs with its security keys and the
// credentials it may sign with.
func (c *GrpcClient) GetSecurityKeyChallenge(ctx context.Context) (*proto.SecurityKeyChallengeResponse, error) {
	resp := &proto.SecurityKeyChallengeResponse{}
	if err := c.securityKeyCall(ctx, c.realClient.GetSecurityKeyChallenge, &proto.SecurityKeyChallengeRequest{}, resp); err != nil {
		return nil, fmt.Errorf("get security key challenge: %w", err)
	}
	return resp, nil
}

// ProveSecurityKeys sends the proofs of the security keys present and returns how long
// management accepts them.
func (c *GrpcClient) ProveSecurityKeys(ctx context.Context, proofs []keyproof.Proof) (time.Duration, error) {
	req := &proto.SecurityKeyProofRequest{Proofs: make([]*proto.SecurityKeyProof, 0, len(proofs))}
	for _, p := range proofs {
		req.Proofs = append(req.Proofs, &proto.SecurityKeyProof{
			Nonce:             p.Nonce,
			CredentialId:      p.CredentialID,
			AuthenticatorData: p.AuthenticatorData,
			Signature:         p.Signature,
		})
	}
	resp := &proto.SecurityKeyProofResponse{}
	if err := c.securityKeyCall(ctx, c.realClient.ProveSecurityKeys, req, resp); err != nil {
		return 0, fmt.Errorf("prove security keys: %w", err)
	}
	return resp.GetTtl().AsDuration(), nil
}

// securityKeyCall encrypts req, invokes call and decrypts its answer into resp. A server
// without the RPC yields ErrSecurityKeysUnsupported.
func (c *GrpcClient) securityKeyCall(
	ctx context.Context,
	call func(context.Context, *proto.EncryptedMessage, ...grpc.CallOption) (*proto.EncryptedMessage, error),
	req, resp protoadapt.MessageV1,
) error {
	if !c.ready() {
		return errors.New(errMsgNoMgmtConnection)
	}
	serverKey, err := c.getServerPublicKey()
	if err != nil {
		return err
	}
	body, err := encryption.EncryptMessage(*serverKey, c.key, req)
	if err != nil {
		return fmt.Errorf("encrypt request: %w", err)
	}

	mgmCtx, cancel := context.WithTimeout(ctx, ConnectTimeout)
	defer cancel()
	encResp, err := call(mgmCtx, &proto.EncryptedMessage{
		WgPubKey: c.key.PublicKey().String(),
		Body:     body,
	})
	if err != nil {
		if gstatus.Code(err) == codes.Unimplemented {
			return ErrSecurityKeysUnsupported
		}
		return err
	}
	if err := encryption.DecryptMessage(*serverKey, c.key, encResp.Body, resp); err != nil {
		return fmt.Errorf("decrypt response: %w", err)
	}
	return nil
}

func fromProtoExposeResponse(resp *proto.ExposeServiceResponse) *ExposeResponse {
	return &ExposeResponse{
		ServiceName:      resp.ServiceName,
		Domain:           resp.Domain,
		ServiceURL:       resp.ServiceUrl,
		PortAutoAssigned: resp.PortAutoAssigned,
	}
}

func toProtoExposeServiceRequest(req ExposeRequest) (*proto.ExposeServiceRequest, error) {
	var protocol proto.ExposeProtocol

	switch req.Protocol {
	case int(proto.ExposeProtocol_EXPOSE_HTTP):
		protocol = proto.ExposeProtocol_EXPOSE_HTTP
	case int(proto.ExposeProtocol_EXPOSE_HTTPS):
		protocol = proto.ExposeProtocol_EXPOSE_HTTPS
	case int(proto.ExposeProtocol_EXPOSE_TCP):
		protocol = proto.ExposeProtocol_EXPOSE_TCP
	case int(proto.ExposeProtocol_EXPOSE_UDP):
		protocol = proto.ExposeProtocol_EXPOSE_UDP
	case int(proto.ExposeProtocol_EXPOSE_TLS):
		protocol = proto.ExposeProtocol_EXPOSE_TLS
	default:
		return nil, fmt.Errorf("invalid expose protocol: %d", req.Protocol)
	}

	return &proto.ExposeServiceRequest{
		NamePrefix: req.NamePrefix,
		Domain:     req.Domain,
		Port:       uint32(req.Port),
		Protocol:   protocol,
		Pin:        req.Pin,
		Password:   req.Password,
		UserGroups: req.UserGroups,
		ListenPort: uint32(req.ListenPort),
	}, nil
}

func infoToMetaData(info *system.Info) *proto.PeerSystemMeta {
	if info == nil {
		return nil
	}

	addresses := make([]*proto.NetworkAddress, 0, len(info.NetworkAddresses))
	for _, addr := range info.NetworkAddresses {
		addresses = append(addresses, &proto.NetworkAddress{
			NetIP: addr.NetIP.String(),
			Mac:   addr.Mac,
		})
	}

	files := make([]*proto.File, 0, len(info.Files))
	for _, file := range info.Files {
		files = append(files, &proto.File{
			Path:             file.Path,
			Exist:            file.Exist,
			ProcessIsRunning: file.ProcessIsRunning,
		})
	}

	proofs := make([]*proto.CertificateProof, 0, len(info.CertificateProofs))
	for _, p := range info.CertificateProofs {
		proofs = append(proofs, &proto.CertificateProof{
			Nonce:     p.Nonce,
			Chain:     p.Chain,
			SigAlg:    p.SigAlg,
			Signature: p.Signature,
		})
	}
	if len(proofs) > 0 {
		log.Debugf("peer meta carries %d certificate posture proofs", len(proofs))
	}

	return &proto.PeerSystemMeta{
		Hostname:         info.Hostname,
		GoOS:             info.GoOS,
		OS:               info.OS,
		Core:             info.OSVersion,
		OSVersion:        info.OSVersion,
		Platform:         info.Platform,
		Kernel:           info.Kernel,
		NetbirdVersion:   info.NetbirdVersion,
		UiVersion:        info.UIVersion,
		KernelVersion:    info.KernelVersion,
		NetworkAddresses: addresses,
		SysSerialNumber:  info.SystemSerialNumber,
		SysManufacturer:  info.SystemManufacturer,
		SysProductName:   info.SystemProductName,
		SysHardwareUUID:  info.SystemHardwareUUID,
		Environment: &proto.Environment{
			Cloud:    info.Environment.Cloud,
			Platform: info.Environment.Platform,
		},
		Files:             files,
		CertificateProofs: proofs,

		Flags: &proto.Flags{
			RosenpassEnabled:    info.RosenpassEnabled,
			RosenpassPermissive: info.RosenpassPermissive,
			ServerSSHAllowed:    info.ServerSSHAllowed,
			RemoteJobsAllowed:   info.RemoteJobsAllowed,
			ServerVNCAllowed:    info.ServerVNCAllowed,

			DisableClientRoutes: info.DisableClientRoutes,
			DisableServerRoutes: info.DisableServerRoutes,
			DisableDNS:          info.DisableDNS,
			DisableFirewall:     info.DisableFirewall,
			BlockLANAccess:      info.BlockLANAccess,
			BlockInbound:        info.BlockInbound,
			DisableIPv6:         info.DisableIPv6,

			DisableSSHAuth: info.DisableSSHAuth,

			PqMlkemEnabled: info.PQMLKEMEnabled,
			PqMlkemStrict:  info.PQMLKEMStrict,
		},

		Capabilities: peerCapabilities(*info),

		SyncMessageVersion: syncMessageVersion(*info),
	}
}

// peerCapabilities returns the capabilities this client supports.
func peerCapabilities(info system.Info) []proto.PeerCapability {
	caps := []proto.PeerCapability{
		proto.PeerCapability_PeerCapabilitySourcePrefixes,
		proto.PeerCapability_PeerCapabilityPQMLKEM,
	}
	if !info.DisableIPv6 {
		caps = append(caps, proto.PeerCapability_PeerCapabilityIPv6Overlay)
	}
	if _, ok := alignedRequest(); ok {
		caps = append(caps, proto.PeerCapability_PeerCapabilityAlignedHeartbeat)
	}
	return caps
}

func syncMessageVersion(info system.Info) int32 {
	if info.SyncMessageVersion != nil {
		return int32(*info.SyncMessageVersion)
	}
	return int32(nbmgmtgrpc.HighestSyncMessageVersion)
}
