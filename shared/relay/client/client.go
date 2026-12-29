package client

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/netevents/sweep"
	"github.com/netbirdio/netbird/shared/alignedhb"
	"github.com/netbirdio/netbird/shared/peerauth"
	auth "github.com/netbirdio/netbird/shared/relay/auth/hmac"
	"github.com/netbirdio/netbird/shared/relay/client/dialer"
	"github.com/netbirdio/netbird/shared/relay/messages"
)

const (
	bufferSize            = 8820
	serverResponseTimeout = 8 * time.Second
	connChannelSize       = 100

	// legacyRelayTTL bounds how long a Relay stays on v1 after a v2 handshake failed, so a Relay
	// upgraded in place, or one that dropped the v2 handshake for another reason, gets v2 again.
	legacyRelayTTL = time.Hour
)

var (
	ErrConnAlreadyExists = fmt.Errorf("connection already exists")
	// ErrServerDisconnected is the cancellation cause of a relayed Conn when the
	// client lost the connection to the relay server.
	ErrServerDisconnected = fmt.Errorf("relay server disconnected")
	// ErrPeerDisconnected is the cancellation cause of a relayed Conn when the
	// remote peer went offline.
	ErrPeerDisconnected = fmt.Errorf("remote peer disconnected")

	errReadTimeout = errors.New("read operation timed out")
	// errClosedWithoutAuthResponse marks a v2 handshake of a legacy token whose response read
	// failed for a reason other than a timeout. A Relay predating v2 rejects it that way, but so
	// does any connection dropped mid-handshake.
	errClosedWithoutAuthResponse = errors.New("relay closed the v2 handshake without a response")
)

type internalStopFlag struct {
	sync.Mutex
	stop bool
}

func newInternalStopFlag() *internalStopFlag {
	return &internalStopFlag{}
}

func (isf *internalStopFlag) set() {
	isf.Lock()
	defer isf.Unlock()
	isf.stop = true
}

func (isf *internalStopFlag) isSet() bool {
	isf.Lock()
	defer isf.Unlock()
	return isf.stop
}

// Msg carry the payload from the server to the client. With this struct, the net.Conn can free the buffer.
type Msg struct {
	Payload []byte

	bufPool *sync.Pool
	bufPtr  *[]byte
}

func (m *Msg) Free() {
	m.bufPool.Put(m.bufPtr)
}

// connContainer is a container for the connection to the peer. It is responsible for managing the messages from the
// server and forwarding them to the upper layer content reader.
type connContainer struct {
	log         *log.Entry
	conn        *Conn
	messages    chan Msg
	msgChanLock sync.Mutex
	closed      bool // flag to check if channel is closed
	ctx         context.Context
	cancel      context.CancelCauseFunc
}

func newConnContainer(log *log.Entry, s *session, peerID messages.PeerID, instanceURL *RelayAddr) *connContainer {
	ctx, cancel := context.WithCancelCause(context.Background())
	msgChan := make(chan Msg, connChannelSize)
	cn := &Conn{
		dstID:        peerID,
		messageChan:  msgChan,
		reregistered: make(chan struct{}, 1),
		instanceURL:  instanceURL,
		ctx:          ctx,
	}
	cc := &connContainer{
		log:      log,
		conn:     cn,
		messages: msgChan,
		ctx:      ctx,
		cancel:   cancel,
	}

	// bind conn to the session
	cn.writeFn = func(dstID messages.PeerID, payload []byte) (int, error) {
		return s.writeTo(cc, dstID, payload)
	}
	cn.closeFn = func(dstID messages.PeerID) error {
		return s.closeConn(cc, dstID)
	}
	cn.localAddrFn = func() net.Addr {
		return s.conn.LocalAddr()
	}
	cn.batchWriter = s
	return cc
}

func (cc *connContainer) writeMsg(msg Msg) {
	cc.msgChanLock.Lock()
	defer cc.msgChanLock.Unlock()

	if cc.closed {
		msg.Free()
		return
	}

	select {
	case cc.messages <- msg:
	case <-cc.ctx.Done():
		msg.Free()
	default:
		msg.Free()
	}
}

func (cc *connContainer) notifyPeerReregistered() {
	select {
	case cc.conn.reregistered <- struct{}{}:
	default:
	}
}

func (cc *connContainer) close(cause error) {
	cc.cancel(cause)

	cc.msgChanLock.Lock()
	defer cc.msgChanLock.Unlock()

	if cc.closed {
		return
	}

	cc.closed = true
	close(cc.messages)

	for msg := range cc.messages {
		msg.Free()
	}
}

// NetEvents is the OS network event view the relay consumes: availability
// gating for the reconnect guard and dial registration for the network change
// sweep.
type NetEvents interface {
	NetworkWatcher
	StartDial(ctx context.Context) *sweep.Dial
}

// Client is a client for the relay server. It is responsible for establishing a connection to the relay server and
// managing connections to other peers. All exported functions are safe to call concurrently. After close the connection,
// the client can be reused by calling Connect again. When the client is closed, all connections are closed too.
// While the Connect is in progress, the OpenConn function will block until the connection is established with relay server.
type Client struct {
	log            *log.Entry
	connectionURL  string
	serverIP       netip.Addr
	authTokenStore *auth.TokenStore
	hashedID       messages.PeerID
	// authKey signs the proof presented with the auth token. Shared via the manager.
	authKey ed25519.PrivateKey

	bufPool *sync.Pool

	session   *session
	mu        sync.Mutex // protect session
	connectMu sync.Mutex

	mtu uint16

	// transportFallback, when set, records datagram-too-large failures so a
	// datagram-sized transport is avoided on subsequent connects. Shared via
	// the manager.
	transportFallback *transportFallback

	// netEvents registers the relay dial for the network change sweep; the
	// read loop reports the disconnect and the guard reconnects. Shared via
	// the manager.
	netEvents NetEvents

	// alignedRequest returns the aligned heartbeat period to ask for, ok
	// false for none.
	alignedRequest func() (period time.Duration, ok bool)

	// legacyRelayUntil is when connects stop skipping the v2 attempt after the Relay accepted the
	// legacy token only with v1. Guarded by connectMu.
	legacyRelayUntil time.Time
}

// SetTransportFallback wires the shared datagram-transport fallback tracker.
func (c *Client) SetTransportFallback(tf *transportFallback) {
	c.transportFallback = tf
}

// NewClient creates a new client for the relay server. The client is not connected to the server until the Connect
// is called.
func NewClient(serverURL string, authTokenStore *auth.TokenStore, peerID string, mtu uint16) *Client {
	return NewClientWithServerIP(serverURL, netip.Addr{}, authTokenStore, peerID, mtu)
}

// NewClientWithServerIP creates a new client for the relay server with a known server IP. serverIP, when valid, is
// dialed directly first; the FQDN is only attempted if the IP-based dial fails. TLS verification still uses the
// FQDN from serverURL via SNI.
func NewClientWithServerIP(serverURL string, serverIP netip.Addr, authTokenStore *auth.TokenStore, peerID string, mtu uint16) *Client {
	hashedID := messages.HashID(peerID)
	relayLog := log.WithFields(log.Fields{"relay": serverURL})

	c := &Client{
		log:            relayLog,
		connectionURL:  serverURL,
		serverIP:       serverIP,
		authTokenStore: authTokenStore,
		hashedID:       hashedID,
		mtu:            mtu,
		bufPool: &sync.Pool{
			New: func() any {
				buf := make([]byte, bufferSize)
				return &buf
			},
		},
		alignedRequest: alignedhb.ClientPeriod,
	}

	c.log.Infof("create new relay connection: local peerID: %s, local peer hashedID: %s", peerID, hashedID)
	return c
}

// Connect establishes a connection to the relay server. It blocks until the connection is established or an error occurs.
func (c *Client) Connect(ctx context.Context) error {
	_, err := c.ConnectSession(ctx)
	return err
}

// OpenConn create a new Conn for the destination peer ID. In case if the connection is in progress
// to the relay server, the function will block until the connection is established or timed out. Otherwise,
// it will return immediately.
// It block until the server confirm the peer is online.
// todo: what should happen if call with the same peerID with multiple times?
func (c *Client) OpenConn(ctx context.Context, dstPeerID string) (*Conn, error) {
	c.connectMu.Lock()
	s := c.CurrentSession()
	c.connectMu.Unlock()
	if s == nil {
		return nil, fmt.Errorf("relay connection is not established")
	}
	return s.OpenConn(ctx, messages.HashID(dstPeerID))
}

// ServerInstanceURL returns the address of the relay server. It could change after the close and reopen the connection.
func (c *Client) ServerInstanceURL() (string, error) {
	s := c.CurrentSession()
	if s == nil {
		return "", fmt.Errorf("relay connection is not established")
	}
	return s.instanceURL.String(), nil
}

// HasConns returns true if there are connections.
func (c *Client) HasConns() bool {
	s := c.CurrentSession()
	return s != nil && s.HasConns()
}

func (c *Client) Ready() bool {
	return c.CurrentSession() != nil
}

// Close closes the connection to the relay server and all connections to other peers,
// and waits until the session has ended. It returns nil right away when the client has
// no current session. A session is detached as the first step of its teardown, so
// Close does not wait for a teardown that was started elsewhere and is still running.
func (c *Client) Close() error {
	c.connectMu.Lock()
	s := c.CurrentSession()
	c.connectMu.Unlock()
	if s == nil {
		return nil
	}

	err := s.Close(true)
	s.Wait(context.Background())
	return err
}

func (c *Client) ConnectSession(ctx context.Context) (*session, error) {
	c.log.Infof("connecting to relay server")
	c.connectMu.Lock()
	defer c.connectMu.Unlock()

	if s := c.CurrentSession(); s != nil {
		return s, nil
	}

	s, err := c.connectWithV1Fallback(ctx)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	c.session = s
	c.mu.Unlock()

	s.log.Infof("relay connection established, server IP: %s", connectedIP(s.conn))

	go s.ListenForStopEvents(ctx)
	go s.ReadLoop()

	return s, nil
}

func (c *Client) DetachSession(s *session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == s {
		c.session = nil
	}
}

func (c *Client) CurrentSession() *session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.session
}

// askedPeriod returns the aligned heartbeat period this client asks for, ok
// false for none, also on a Client built without NewClient.
func (c *Client) askedPeriod() (time.Duration, bool) {
	if c.alignedRequest == nil {
		return 0, false
	}
	return c.alignedRequest()
}

// connectWithV1Fallback retries once with v1 when the Relay closed the v2 handshake of a legacy
// token, and remembers v1 only when that retry succeeds: a Relay that refuses the token itself
// fails both, and must not lose v2 for later connects.
func (c *Client) connectWithV1Fallback(ctx context.Context) (*session, error) {
	s, err := c.connect(ctx, time.Now().Before(c.legacyRelayUntil))
	if !errors.Is(err, errClosedWithoutAuthResponse) {
		return s, err
	}

	c.log.Infof("relay closed the v2 handshake without a response, retrying with protocol v1")
	s, err = c.connect(ctx, true)
	if err != nil {
		return nil, err
	}
	c.log.Infof("relay accepts the token only with protocol v1, using v1 for the next %s", legacyRelayTTL)
	c.legacyRelayUntil = time.Now().Add(legacyRelayTTL)
	return s, nil
}

func (c *Client) connect(ctx context.Context, legacyV1 bool) (*session, error) {
	// A sweep cancels this context, so a dial started on the old network
	// aborts instead of waiting out its handshake timeout.
	var dial *sweep.Dial
	if c.netEvents != nil {
		dial = c.netEvents.StartDial(ctx)
	} else {
		dial = (*sweep.Sweeper)(nil).StartDial(ctx)
	}
	defer dial.Release()
	ctx = dial.Ctx()

	mode := transportModeFromEnv()
	dialers := c.getDialers(mode)

	var conn dialer.Conn
	useServerIP := c.serverIP.IsValid()
	if useServerIP && !c.serverIPDialAllowed() {
		c.log.Debugf("not dialing server IP %s: an HTTP proxy applies, dialing by name", c.serverIP)
		useServerIP = false
	}
	if useServerIP {
		var err error
		conn, err = c.dialRaceDirect(ctx, mode, dialers)
		if err != nil {
			c.log.Infof("dial via server IP %s failed, falling back to FQDN: %v", c.serverIP, err)
			conn = nil
		}
	}

	if conn == nil {
		rd := dialer.NewRaceDial(c.log, dialer.DefaultConnectionTimeout, c.connectionURL, dialers...)
		if mode.sequential() {
			rd.WithSequential()
		}
		var err error
		conn, err = rd.Dial(ctx)
		if err != nil {
			return nil, fmt.Errorf("dial via FQDN: %w", err)
		}
	}

	release, err := dial.Register(conn)
	if err != nil {
		return nil, fmt.Errorf("register connection: %w", err)
	}
	conn = &registeredConn{Conn: conn, release: release}

	instanceURL, version, alignedPeriod, err := c.handShake(ctx, conn, legacyV1)
	if err != nil {
		cErr := conn.Close()
		if cErr != nil {
			c.log.Errorf("failed to close connection: %s", cErr)
		}
		return nil, err
	}

	return newSession(c, conn, instanceURL, messages.NewEncoder(version, conn.MaxMessageSize()), alignedPeriod), nil
}

// dialRaceDirect dials c.serverIP, preserving the original FQDN as the TLS ServerName for SNI.
func (c *Client) dialRaceDirect(ctx context.Context, mode TransportMode, dialers []dialer.DialeFn) (dialer.Conn, error) {
	directURL, serverName, err := substituteHost(c.connectionURL, c.serverIP)
	if err != nil {
		return nil, fmt.Errorf("substitute host: %w", err)
	}

	c.log.Debugf("dialing via server IP %s (SNI=%s)", c.serverIP, serverName)

	rd := dialer.NewRaceDial(c.log, dialer.DefaultConnectionTimeout, directURL, dialers...).
		WithServerName(serverName)
	if mode.sequential() {
		rd.WithSequential()
	}
	return rd.Dial(ctx)
}

// substituteHost replaces the host portion of a rel/rels URL with ip,
// preserving the scheme and port. Returns the rewritten URL and the
// original host to use as the TLS ServerName, or empty if the original
// host is itself an IP literal (SNI requires a DNS name).
func substituteHost(serverURL string, ip netip.Addr) (string, string, error) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return "", "", fmt.Errorf("parse %q: %w", serverURL, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return "", "", fmt.Errorf("invalid relay URL %q", serverURL)
	}
	if !ip.IsValid() {
		return "", "", errors.New("invalid server IP")
	}
	origHost := u.Hostname()
	if _, err := netip.ParseAddr(origHost); err == nil {
		origHost = ""
	}
	ip = ip.Unmap()
	newHost := ip.String()
	if ip.Is6() {
		newHost = "[" + newHost + "]"
	}
	if port := u.Port(); port != "" {
		u.Host = newHost + ":" + port
	} else {
		u.Host = newHost
	}
	return u.String(), origHost, nil
}

// handShake authenticates the connection and returns the relay instance URL, the selected
// protocol version and the aligned heartbeat period the relay confirmed, zero for a stock
// connection.
func (c *Client) handShake(ctx context.Context, conn dialer.Conn, legacyV1 bool) (*RelayAddr, messages.ProtocolVersion, time.Duration, error) {
	msg, advertised, bound, err := c.authMsg(legacyV1)
	if err != nil {
		c.log.Errorf("failed to marshal auth message: %s", err)
		return nil, 0, 0, err
	}

	_, err = conn.Write(msg)
	if err != nil {
		c.log.Errorf("failed to send auth message: %s", err)
		return nil, 0, 0, err
	}
	buf := make([]byte, messages.MaxHandshakeRespSize)
	n, err := c.readWithTimeout(ctx, conn, buf)
	if err != nil {
		if canRetryWithV1(ctx, advertised, bound, err) {
			c.log.Debugf("failed to read auth response to protocol version %d: %s", advertised, err)
			return nil, 0, 0, fmt.Errorf("%w: %w", errClosedWithoutAuthResponse, err)
		}
		c.log.Errorf("failed to read auth response, protocol version: %d, bound token presented: %t: %s", advertised, bound, err)
		return nil, 0, 0, err
	}

	version, err := messages.ValidateSelectedVersion(buf[:n], advertised)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("validate version: %w", err)
	}

	msgType, err := messages.DetermineServerMessageType(buf[:n])
	if err != nil {
		c.log.Errorf("failed to determine message type: %s", err)
		return nil, 0, 0, err
	}

	if msgType != messages.MsgTypeAuthResponse {
		c.log.Errorf("unexpected message type: %s", msgType)
		return nil, 0, 0, fmt.Errorf("unexpected message type")
	}

	addr, err := messages.UnmarshalAuthResponse(buf[:n])
	if err != nil {
		return nil, 0, 0, err
	}

	var alignedPeriod time.Duration
	if c.asksAligned(advertised) {
		alignedPeriod = c.confirmedPeriod(buf[:n])
	}
	return &RelayAddr{addr: addr}, version, alignedPeriod, nil
}

// confirmedPeriod returns the clamped aligned heartbeat period of an AuthResponse, zero when
// the relay did not confirm one. A malformed entry never fails the handshake; the connection
// stays stock.
func (c *Client) confirmedPeriod(resp []byte) time.Duration {
	ext, err := messages.UnmarshalAuthResponseExtension(resp)
	if err != nil {
		c.log.Debugf("relay answer without an aligned heartbeat period: %s", err)
		return 0
	}
	periodSeconds, ok, err := messages.AlignedHeartbeatEntry(ext)
	switch {
	case err != nil:
		c.log.Debugf("relay answer without an aligned heartbeat period: %s", err)
		return 0
	case !ok:
		c.log.Debugf("relay did not confirm the aligned heartbeat, staying stock")
		return 0
	}
	return alignedhb.ClampPeriod(time.Duration(periodSeconds) * time.Second)
}

// asksAligned reports whether an Auth message of the advertised version carries the aligned
// heartbeat request: only the v2 envelope has room for it.
func (c *Client) asksAligned(advertised messages.ProtocolVersion) bool {
	_, ok := c.askedPeriod()
	return ok && advertised >= messages.ProtocolV2
}

// authMsg builds the auth envelope with a proof when the store holds the auth token, otherwise
// the legacy token message, and returns the version it advertises and whether the token is bound.
// A client that asks for the aligned heartbeat adds the period with either token.
func (c *Client) authMsg(legacyV1 bool) ([]byte, messages.ProtocolVersion, bool, error) {
	token, isAuthToken := c.authTokenStore.Credentials()
	if !isAuthToken {
		msg, version, err := c.legacyAuthMsg(token, legacyV1)
		return msg, version, false, err
	}
	if c.authKey == nil {
		return nil, 0, true, errors.New("auth token without auth key")
	}

	u, err := url.Parse(c.connectionURL)
	if err != nil {
		return nil, 0, true, fmt.Errorf("parse relay URL: %w", err)
	}
	proof, err := peerauth.SignProof(c.authKey, peerauth.ServiceRelay, token, u.Hostname(), time.Now())
	if err != nil {
		return nil, 0, true, fmt.Errorf("sign proof: %w", err)
	}
	ext, err := peerauth.MarshalRelayExtension(proof)
	if err != nil {
		return nil, 0, true, fmt.Errorf("marshal proof: %w", err)
	}
	msg, err := messages.MarshalAuthEnvelope(messages.ProtocolV2, c.hashedID, token, c.appendAlignedRequest(ext))
	return msg, messages.ProtocolV2, true, err
}

// legacyAuthMsg sends the legacy token in the v2 envelope with no proof entry, which the Relay
// validates as before. An empty token has no envelope form and keeps the v1 message, which has
// no room for the aligned heartbeat request.
func (c *Client) legacyAuthMsg(token []byte, legacyV1 bool) ([]byte, messages.ProtocolVersion, error) {
	if legacyV1 || len(token) == 0 {
		msg, err := messages.MarshalAuthMsg(c.hashedID, token)
		return msg, messages.CurrentProtocolVersion, err
	}
	msg, err := messages.MarshalAuthEnvelope(messages.ProtocolV2, c.hashedID, token, c.appendAlignedRequest(nil))
	return msg, messages.ProtocolV2, err
}

// appendAlignedRequest adds the asked aligned heartbeat period to the extension area ext, and
// returns ext as it is for a client that does not ask.
func (c *Client) appendAlignedRequest(ext []byte) []byte {
	period, ok := c.askedPeriod()
	if !ok {
		return ext
	}
	return messages.AppendAlignedHeartbeatEntry(ext, uint16(alignedhb.ClampPeriod(period)/time.Second))
}

func (c *Client) serverInstanceAddress() (string, netip.Addr, error) {
	s := c.CurrentSession()
	if s == nil {
		return "", netip.Addr{}, fmt.Errorf("relay connection is not established")
	}
	return s.instanceURL.String(), connectedIP(s.conn), nil
}

// closeConnExcept closes the connection to dstPeerID unless it is keep. It
// reports whether a connection was closed.
func (c *Client) closeConnExcept(dstPeerID string, keep *Conn) bool {
	s := c.CurrentSession()
	if s == nil {
		return false
	}
	peerID := messages.HashID(dstPeerID)

	s.mu.Lock()
	container, ok := s.conns[peerID]
	s.mu.Unlock()
	if !ok || container.conn == keep {
		return false
	}

	// closeConn rejects the container if it was replaced in the meantime.
	return s.closeConn(container, peerID) == nil
}

func (c *Client) readWithTimeout(ctx context.Context, conn dialer.Conn, buf []byte) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, serverResponseTimeout)
	defer cancel()

	n, err := conn.Read(ctx, buf)
	if err != nil && ctx.Err() != nil {
		return 0, errReadTimeout
	}
	return n, err
}

// canRetryWithV1 reports whether a failed read of the auth response looks like a Relay predating
// v2, which closes the connection on a version it does not know. A bound token is never retried:
// such a Relay cannot verify it with any version.
func canRetryWithV1(ctx context.Context, advertised messages.ProtocolVersion, bound bool, readErr error) bool {
	return advertised >= messages.ProtocolV2 && !bound && ctx.Err() == nil && !errors.Is(readErr, errReadTimeout)
}

func connectedIP(conn dialer.Conn) netip.Addr {
	if conn == nil {
		return netip.Addr{}
	}
	addr := conn.RemoteAddr()
	if addr == nil {
		return netip.Addr{}
	}
	return extractIPLiteral(addr.String())
}

// extractIPLiteral returns the IP from address forms produced by the relay
// dialers (URL or host:port). Zero value if the host is not an IP.
func extractIPLiteral(s string) netip.Addr {
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		s = u.Host
	}
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		host = s
	}
	host = strings.Trim(host, "[]")
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return ip.Unmap()
}
