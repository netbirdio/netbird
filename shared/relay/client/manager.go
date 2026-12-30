package client

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/shared/peerauth"
	relayAuth "github.com/netbirdio/netbird/shared/relay/auth/hmac"
)

var (
	relayCleanupInterval = 60 * time.Second
	keepUnusedServerTime = 5 * time.Second

	ErrRelayClientNotConnected = fmt.Errorf("relay client not connected")

	errForeignTrackGone = errors.New("foreign relay track is gone")
)

// RelayTrack hold the relay clients for the foreign relay servers.
// With the mutex can ensure we can open new connection in case the relay connection has been established with
// the relay server.
type RelayTrack struct {
	sync.RWMutex
	relayClient *Client
	session     *session
	err         error
	created     time.Time
	// ready is closed once the dial started by openConnVia finishes (relayClient
	// or err is set). Callers reusing a track wait on this instead of the track
	// lock, so the dial never runs under rt.Lock.
	ready   chan struct{}
	opening int
}

func NewRelayTrack() *RelayTrack {
	return &RelayTrack{
		created: time.Now(),
		ready:   make(chan struct{}),
	}
}

// ManagerOption configures a Manager at construction time.
type ManagerOption func(*Manager)

// RelayConnState is the connection state of a single relay server.
type RelayConnState struct {
	// URL is the server's instance address when connected, otherwise the
	// configured server URL.
	URL string
	// Transport is the negotiated transport, empty if not connected.
	Transport string
	// Err is set when the relay is not connected.
	Err error
}

// WithMaxBackoffInterval caps the exponential backoff between reconnect
// attempts to the home relay. A non-positive value keeps the default.
func WithMaxBackoffInterval(d time.Duration) ManagerOption {
	return func(m *Manager) { m.maxBackoffInterval = d }
}

// WithAuthKey sets the key that signs the proof presented with the auth token.
func WithAuthKey(key *peerauth.PrivateKey) ManagerOption {
	return func(m *Manager) { m.authKey = key }
}

// WithNetEvents injects the OS network event handling.
func WithNetEvents(events NetEvents) ManagerOption {
	return func(m *Manager) { m.netEvents = events }
}

// Manager is a manager for the relay client instances. It establishes one persistent connection to the given relay URL
// and automatically reconnect to them in case disconnection.
// The manager also manage temporary relay connection. If a client wants to communicate with a client on a
// different relay server, the manager will establish a new connection to the relay server. The connection with these
// relay servers will be closed if there is no active connection. Periodically the manager will check if there is any
// unused relay connection and close it.
type Manager struct {
	ctx          context.Context
	peerID       string
	running      bool
	tokenStore   *relayAuth.TokenStore
	serverPicker *ServerPicker

	relayClient *Client
	// the guard logic can overwrite the relayClient variable, this mutex protect the usage of the variable
	relayClientMu  sync.RWMutex
	reconnectGuard *Guard

	relayClients      map[string]*RelayTrack
	relayClientsMutex sync.RWMutex

	// openedMu guards openedConns and serializes the stale-connection cleanup, so
	// a cleanup that finds a newer open for its peer leaves every connection alone.
	openedMu sync.Mutex
	// openedConns holds the most recently opened connection per peer key.
	openedConns map[string]*Conn

	onReconnectedListenerFn func()
	listenerLock            sync.Mutex

	mtu                uint16
	maxBackoffInterval time.Duration
	netEvents          NetEvents
	authKey            *peerauth.PrivateKey

	cleanupInterval      time.Duration
	keepUnusedServerTime time.Duration

	// transportFallback is shared across home and foreign relay clients so a
	// datagram-too-large failure makes that server avoid datagram-sized transports across reconnects.
	transportFallback *transportFallback
}

// NewManager creates a new manager instance.
// The serverURL address can be empty. In this case, the manager will not serve.
func NewManager(ctx context.Context, serverURLs []string, peerID string, mtu uint16, opts ...ManagerOption) *Manager {
	tokenStore := &relayAuth.TokenStore{}
	tf := newTransportFallback()

	m := &Manager{
		ctx:               ctx,
		peerID:            peerID,
		tokenStore:        tokenStore,
		mtu:               mtu,
		transportFallback: tf,
		serverPicker: &ServerPicker{
			TokenStore:        tokenStore,
			PeerID:            peerID,
			MTU:               mtu,
			ConnectionTimeout: defaultConnectionTimeout,
			TransportFallback: tf,
		},
		relayClients:         make(map[string]*RelayTrack),
		openedConns:          make(map[string]*Conn),
		cleanupInterval:      relayCleanupInterval,
		keepUnusedServerTime: keepUnusedServerTime,
	}
	for _, opt := range opts {
		opt(m)
	}
	m.serverPicker.NetEvents = m.netEvents
	m.serverPicker.AuthKey = m.authKey
	m.serverPicker.ServerURLs.Store(serverURLs)
	m.reconnectGuard = NewGuard(m.serverPicker, m.maxBackoffInterval, m.netEvents)
	return m
}

// Serve starts the manager, attempting to establish a connection with the relay server.
// If the connection fails, it will keep trying to reconnect in the background.
// Additionally, it starts a cleanup loop to remove unused relay connections.
// The manager will automatically reconnect to the relay server in case of disconnection.
func (m *Manager) Serve() error {
	if m.running {
		return fmt.Errorf("manager already serving")
	}
	m.running = true
	log.Debugf("starting relay client manager with %v relay servers", m.serverPicker.ServerURLs.Load())

	s, err := m.serverPicker.Pick(m.ctx)
	if err != nil {
		// record the initial failure so status shows the real reason before
		// the guard's first retry tick
		m.reconnectGuard.setLastError(err)
	} else {
		m.adoptHome(s)
	}

	go m.superviseHome(s)
	go m.startCleanupLoop()
	return err
}

// OpenConn opens a connection to the given peer key. If the peer is on the same relay server, the connection will be
// established via the relay server. If the peer is on a different relay server, the manager will establish a new
// connection to the relay server. It returns the relayed connection to the remote peer.
//
// serverIP, when valid and serverAddress is foreign, is used as a dial target if the FQDN-based dial fails.
// Ignored for the local home-server path. TLS verification still uses the FQDN via SNI.
func (m *Manager) OpenConn(ctx context.Context, serverAddress, peerKey string, serverIP netip.Addr) (*Conn, error) {
	m.relayClientMu.RLock()
	homeClient := m.relayClient
	m.relayClientMu.RUnlock()

	if homeClient == nil {
		return nil, ErrRelayClientNotConnected
	}

	foreign, err := m.isForeignServer(homeClient, serverAddress)
	if err != nil {
		return nil, err
	}

	var netConn *Conn
	if !foreign {
		log.Debugf("open peer connection via permanent server: %s", peerKey)
		netConn, err = homeClient.OpenConn(ctx, peerKey)
	} else {
		log.Debugf("open peer connection via foreign server: %s", serverAddress)
		netConn, err = m.openConnVia(ctx, serverAddress, peerKey, serverIP)
	}
	if err != nil {
		return nil, err
	}

	m.markOpened(peerKey, netConn)
	m.closeStaleConns(peerKey, netConn)
	return netConn, nil
}

// markOpened records conn as the newest connection opened to peerKey.
func (m *Manager) markOpened(peerKey string, conn *Conn) {
	m.openedMu.Lock()
	defer m.openedMu.Unlock()
	m.openedConns[peerKey] = conn
}

// closeStaleConns closes the connections to peerKey on every relay client other
// than the one that owns keep. A peer that moved to another relay leaves its old
// connection behind, and nothing else would notice it is dead. It runs only after
// the new connection is established, so a failed dial keeps the old one.
//
// Only the newest open for a peer cleans up. When opens for the same peer overlap,
// the older one finds a newer connection recorded and returns, as it would
// otherwise close the newer connection as if it were stale.
func (m *Manager) closeStaleConns(peerKey string, keep *Conn) {
	m.openedMu.Lock()
	defer m.openedMu.Unlock()

	if m.openedConns[peerKey] != keep {
		log.Debugf("skip stale connection cleanup for peer %s: a newer connection was opened meanwhile", peerKey)
		return
	}
	// The newest open is settled once its cleanup ran, so the entry is not kept
	// for every peer ever opened. Only this open removes it: the check above
	// guarantees no newer connection is recorded.
	defer delete(m.openedConns, peerKey)

	m.relayClientMu.RLock()
	clients := []*Client{m.relayClient}
	m.relayClientMu.RUnlock()

	// Snapshot the tracks and read each outside the map lock, as a track may be
	// held by an in-progress dial.
	m.relayClientsMutex.RLock()
	tracks := make([]*RelayTrack, 0, len(m.relayClients))
	for _, rt := range m.relayClients {
		tracks = append(tracks, rt)
	}
	m.relayClientsMutex.RUnlock()

	for _, rt := range tracks {
		rt.RLock()
		clients = append(clients, rt.relayClient)
		rt.RUnlock()
	}

	for _, c := range clients {
		if c == nil {
			continue
		}
		if c.closeConnExcept(peerKey, keep) {
			log.Infof("closed stale relayed connection to peer %s on %s", peerKey, c.connectionURL)
		}
	}
}

// Ready returns true if the home Relay client is connected to the relay server.
func (m *Manager) Ready() bool {
	m.relayClientMu.RLock()
	defer m.relayClientMu.RUnlock()

	if m.relayClient == nil {
		return false
	}
	return m.relayClient.Ready()
}

func (m *Manager) SetOnReconnectedListener(f func()) {
	m.listenerLock.Lock()
	defer m.listenerLock.Unlock()

	m.onReconnectedListenerFn = f
}

// RelayInstanceAddress returns the address and resolved IP of the permanent relay server. It could change if the
// network connection is lost. The address is sent to the target peer to choose the common relay server for the
// communication; the IP is sent alongside so remote peers can dial directly without their own DNS lookup. Both
// values are read under the same lock so they cannot diverge across a reconnection.
func (m *Manager) RelayInstanceAddress() (string, netip.Addr, error) {
	m.relayClientMu.RLock()
	defer m.relayClientMu.RUnlock()

	if m.relayClient == nil {
		return "", netip.Addr{}, ErrRelayClientNotConnected
	}
	return m.relayClient.serverInstanceAddress()
}

// ServerURLs returns the addresses of the relay servers.
func (m *Manager) ServerURLs() []string {
	return m.serverPicker.ServerURLs.Load().([]string)
}

// RelayConnectError returns the error from the most recent failed home relay
// reconnect attempt, or nil if the relay last connected successfully.
func (m *Manager) RelayConnectError() error {
	return m.reconnectGuard.LastError()
}

// RelayStates returns the connection state of the home relay and every foreign
// relay the manager currently tracks.
func (m *Manager) RelayStates() []RelayConnState {
	var states []RelayConnState

	m.relayClientMu.RLock()
	home := m.relayClient
	m.relayClientMu.RUnlock()
	if home != nil {
		st := relayConnState(home)
		// The home relay reconnects through the guard, so the real failure
		// reason lives there rather than on the (stale) client.
		if st.Err != nil {
			if gErr := m.reconnectGuard.LastError(); gErr != nil {
				st.Err = gErr
			}
		}
		states = append(states, st)
	}

	// Snapshot the tracks, then query each outside the map lock: a track can be
	// held by an in-progress Connect, and blocking on it must not stall other
	// relay operations.
	m.relayClientsMutex.RLock()
	tracks := make([]*RelayTrack, 0, len(m.relayClients))
	for _, rt := range m.relayClients {
		tracks = append(tracks, rt)
	}
	m.relayClientsMutex.RUnlock()

	// Only connected foreign relays carry state; a failed connect is evicted
	// immediately (openConnVia), so there is no error state to surface.
	for _, rt := range tracks {
		rt.RLock()
		rc := rt.relayClient
		rt.RUnlock()
		if rc != nil {
			states = append(states, relayConnState(rc))
		}
	}

	return states
}

// HasRelayAddress returns true if the manager is serving. With this method can check if the peer can communicate with
// Relay service.
func (m *Manager) HasRelayAddress() bool {
	return len(m.serverPicker.ServerURLs.Load().([]string)) > 0
}

func (m *Manager) UpdateServerURLs(serverURLs []string) {
	log.Infof("update relay server URLs: %v", serverURLs)
	m.serverPicker.ServerURLs.Store(serverURLs)
}

// UpdateToken updates the token in the token store.
func (m *Manager) UpdateToken(token *relayAuth.Token) error {
	return m.tokenStore.UpdateToken(token)
}

// UpdateAuthToken replaces the token in the token store with the auth token.
func (m *Manager) UpdateAuthToken(token []byte) error {
	return m.tokenStore.UpdateAuthToken(token)
}

func (m *Manager) openConnVia(ctx context.Context, serverAddress, peerKey string, serverIP netip.Addr) (*Conn, error) {
	conn, err := m.openConnViaTrack(ctx, serverAddress, peerKey, serverIP)
	if !errors.Is(err, errForeignTrackGone) {
		return conn, err
	}
	return m.openConnViaTrack(ctx, serverAddress, peerKey, serverIP)
}

func (m *Manager) openConnViaTrack(ctx context.Context, serverAddress, peerKey string, serverIP netip.Addr) (*Conn, error) {
	// check if already has a connection to the desired relay server
	m.relayClientsMutex.RLock()
	rt, ok := m.relayClients[serverAddress]
	m.relayClientsMutex.RUnlock()
	if ok {
		return m.openConnOnTrack(ctx, serverAddress, rt, peerKey)
	}

	// if not, establish a new connection but check it again (because changed the lock type) before starting the
	// connection
	m.relayClientsMutex.Lock()
	rt, ok = m.relayClients[serverAddress]
	if ok {
		m.relayClientsMutex.Unlock()
		return m.openConnOnTrack(ctx, serverAddress, rt, peerKey)
	}

	// Publish the track and release the map lock BEFORE dialing, so the dial does
	// not run under rt.Lock (which would block RelayStates and the cleanup loop
	// for the full dial). Concurrent callers find this track and wait on rt.ready.
	rt = NewRelayTrack()
	m.relayClients[serverAddress] = rt
	m.relayClientsMutex.Unlock()

	relayClient := NewClientWithServerIP(serverAddress, serverIP, m.tokenStore, m.peerID, m.mtu)
	relayClient.SetTransportFallback(m.transportFallback)
	relayClient.netEvents = m.netEvents
	relayClient.authKey = m.authKey
	s, err := relayClient.ConnectSession(m.ctx)
	if err != nil {
		rt.Lock()
		rt.err = err
		rt.Unlock()
		close(rt.ready)
		m.removeForeignTrack(serverAddress, rt)
		return nil, err
	}
	m.publishForeignSession(serverAddress, rt, s)

	return m.openConnOnTrack(ctx, serverAddress, rt, peerKey)
}

// openConnOnTrack opens a peer connection through an existing relay track,
// waiting for the dial started by another openConnVia call to finish. It waits
// on rt.ready rather than the track lock, so it neither holds nor contends the
// track lock across the dial.
func (m *Manager) openConnOnTrack(ctx context.Context, serverAddress string, rt *RelayTrack, peerKey string) (*Conn, error) {
	select {
	case <-rt.ready:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	rt.Lock()
	if rt.err != nil {
		rt.Unlock()
		return nil, rt.err
	}
	if rt.relayClient == nil {
		rt.Unlock()
		return nil, ErrRelayClientNotConnected
	}
	relayClient := rt.relayClient
	s := rt.session
	rt.opening++
	rt.Unlock()

	defer func() {
		rt.Lock()
		rt.opening--
		rt.Unlock()
	}()

	if s != nil && s.isClosed() {
		m.removeForeignTrack(serverAddress, rt)
		return nil, errForeignTrackGone
	}

	return relayClient.OpenConn(ctx, peerKey)
}

func (m *Manager) onServerConnected() {
	m.listenerLock.Lock()
	defer m.listenerLock.Unlock()

	if m.onReconnectedListenerFn == nil {
		return
	}
	go m.onReconnectedListenerFn()
}

func (m *Manager) publishForeignSession(serverAddress string, rt *RelayTrack, s *session) {
	rt.Lock()
	rt.relayClient = s.client
	rt.session = s
	rt.Unlock()
	close(rt.ready)

	go m.watchForeignSession(serverAddress, rt, s)
}

func (m *Manager) watchForeignSession(serverAddress string, rt *RelayTrack, s *session) {
	if !s.Wait(m.ctx) {
		return
	}
	if m.removeForeignTrack(serverAddress, rt) {
		log.Debugf("evicted disconnected foreign relay client: %s", serverAddress)
	}
}

func (m *Manager) removeForeignTrack(serverAddress string, rt *RelayTrack) bool {
	m.relayClientsMutex.Lock()
	defer m.relayClientsMutex.Unlock()

	if m.relayClients[serverAddress] != rt {
		return false
	}
	delete(m.relayClients, serverAddress)
	return true
}

func (m *Manager) superviseHome(s *session) {
	var home *Client
	for {
		if s != nil {
			home = s.client
			if !s.Wait(m.ctx) {
				return
			}
		}

		s = m.reconnectGuard.Reconnect(m.ctx, home)
		if s == nil {
			return
		}
		m.adoptHome(s)
		m.onServerConnected()
	}
}

func (m *Manager) adoptHome(s *session) {
	m.relayClientMu.Lock()
	defer m.relayClientMu.Unlock()

	m.relayClient = s.client
	// Only the home relay session registers with hbwatch; foreign and
	// picker-loser sessions never do.
	s.startWatch()
}

func (m *Manager) isForeignServer(homeClient *Client, address string) (bool, error) {
	rAddr, err := homeClient.ServerInstanceURL()
	if err != nil {
		return false, fmt.Errorf("relay client not connected")
	}
	return rAddr != address, nil
}

func (m *Manager) startCleanupLoop() {
	ticker := time.NewTicker(m.cleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-ticker.C:
			m.cleanUpUnusedRelays()
		}
	}
}

func (m *Manager) cleanUpUnusedRelays() {
	m.relayClientsMutex.Lock()
	defer m.relayClientsMutex.Unlock()

	for addr, rt := range m.relayClients {
		rt.Lock()
		// err marks a track that can no longer be used. Only a failed dial is
		// still in the map with it set, until openConnViaTrack evicts the track;
		// a retired track is deleted below under this same lock.
		if rt.err != nil {
			rt.Unlock()
			continue
		}

		// dial still in progress (openConnVia publishes the track before Connect
		// completes and no longer holds rt.Lock during it), nothing to clean up.
		if rt.relayClient == nil {
			rt.Unlock()
			continue
		}

		if time.Since(rt.created) <= m.keepUnusedServerTime {
			rt.Unlock()
			continue
		}

		if rt.opening > 0 || rt.relayClient.HasConns() {
			rt.Unlock()
			continue
		}
		rt.err = errForeignTrackGone
		go func() {
			_ = rt.relayClient.Close()
		}()
		log.Debugf("clean up unused relay server connection: %s", addr)
		delete(m.relayClients, addr)
		rt.Unlock()
	}
}

func relayConnState(c *Client) RelayConnState {
	s := c.CurrentSession()
	if s == nil {
		return RelayConnState{URL: c.connectionURL, Err: fmt.Errorf("relay connection is not established")}
	}
	return RelayConnState{URL: s.instanceURL.String(), Transport: s.transport}
}
