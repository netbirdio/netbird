package client

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	auth "github.com/netbirdio/netbird/shared/relay/auth/hmac"
)

const (
	maxConcurrentServers     = 7
	defaultConnectionTimeout = 30 * time.Second
	// maxQueuedTransportAge is how long a transport may wait for its turn to
	// authenticate before it is dialed again. A relay closes a connection that
	// has not authenticated within 10 seconds.
	maxQueuedTransportAge = 5 * time.Second
)

type connResult struct {
	// Session is set once the candidate is authenticated and handed over.
	Session *session
	Client  *Client
	Url     string
	Err     error
	// transport is the connection that still has to authenticate; nil when Err is set.
	transport *transportDial
	// dialCtx bounds the dials of this attempt.
	dialCtx context.Context
	// attempt is the index of the dial in the server list.
	attempt int
}

type ServerPicker struct {
	TokenStore        *auth.TokenStore
	ServerURLs        atomic.Value
	PeerID            string
	MTU               uint16
	ConnectionTimeout time.Duration
	TransportFallback *transportFallback
	NetEvents         NetEvents
	AuthKey           ed25519.PrivateKey
}

// Pick dials every server and returns the session of the first one that
// connects. Only the transport dials are raced: the auth message registers the
// peer on the relay, so it is sent on the chosen connection alone. A relay never
// sees a peer from a dial that lost, so closing that dial cannot be reported as
// the peer going offline.
func (sp *ServerPicker) Pick(parentCtx context.Context) (*session, error) {
	ctx, cancel := context.WithTimeout(parentCtx, sp.ConnectionTimeout)
	defer cancel()

	serverURLs := sp.ServerURLs.Load().([]string)

	connResultChan := make(chan connResult, len(serverURLs))
	pickedChan := make(chan connResult)
	concurrentLimiter := make(chan struct{}, maxConcurrentServers)

	// Each attempt dials on its own context so a dial that lost is aborted
	// instead of finishing and being dropped.
	dialCtxs := make([]context.Context, len(serverURLs))
	dialCancels := make([]context.CancelFunc, len(serverURLs))
	for i := range serverURLs {
		dialCtxs[i], dialCancels[i] = context.WithCancel(parentCtx)
	}

	log.Debugf("pick server from list: %v", serverURLs)
	go sp.processConnResults(ctx, parentCtx, connResultChan, pickedChan, concurrentLimiter, func() { cancelDials(dialCancels) })

	for i, url := range serverURLs {
		// todo check if we have a successful connection so we do not need to connect to other servers
		select {
		case concurrentLimiter <- struct{}{}:
		case <-ctx.Done():
			failUnstarted(connResultChan, serverURLs, i, ctx.Err())
			return awaitPick(ctx, pickedChan, dialCancels)
		}
		go func(attempt int, url string) {
			defer func() {
				<-concurrentLimiter
			}()
			sp.startConnection(dialCtxs[attempt], connResultChan, url, attempt)
		}(i, url)
	}

	return awaitPick(ctx, pickedChan, dialCancels)
}

// failUnstarted queues one failed result for every dial from index first on, so
// the result channel still carries exactly one result per server.
func failUnstarted(resultChan chan connResult, urls []string, first int, err error) {
	for i := first; i < len(urls); i++ {
		resultChan <- connResult{Url: urls[i], Err: err, attempt: i}
	}
}

func awaitPick(ctx context.Context, pickedChan chan connResult, dialCancels []context.CancelFunc) (*session, error) {

	select {
	case cr := <-pickedChan:
		if cr.Err != nil {
			return nil, cr.Err
		}
		log.Infof("chosen home Relay server: %s, instance URL: %s, server IP: %s", cr.Url, cr.Session.instanceURL, connectedIP(cr.Session.conn))
		return cr.Session, nil
	case <-ctx.Done():
		cancelDials(dialCancels)
		return nil, fmt.Errorf("connect to relay server: %w", ctx.Err())
	}
}

func cancelDials(cancels []context.CancelFunc) {
	for _, cancel := range cancels {
		cancel()
	}
}

func (sp *ServerPicker) startConnection(ctx context.Context, resultChan chan connResult, url string, attempt int) {
	log.Infof("try to connecting to relay server: %s", url)
	relayClient := NewClient(url, sp.TokenStore, sp.PeerID, sp.MTU)
	relayClient.SetTransportFallback(sp.TransportFallback)
	relayClient.netEvents = sp.NetEvents
	relayClient.authKey = sp.AuthKey
	td, err := relayClient.dialTransport(ctx)
	resultChan <- connResult{
		Client:    relayClient,
		Url:       url,
		Err:       err,
		transport: td,
		dialCtx:   ctx,
		attempt:   attempt,
	}
}

// processConnResults authenticates on the first transport connection that
// arrives and hands its session to pickedChan; the others are dropped without
// authenticating. A transport that arrives after ctx ended is dropped too, so a
// pick that gave up never registers the peer. The session lives until sessionCtx
// ends. A transport that waited too long for its turn is dialed again without
// holding back the others, within the dial slots of limiter. release cancels the dial contexts: it runs once the winner is
// authenticated, to abort the dials still in flight, and again on return.
func (sp *ServerPicker) processConnResults(ctx, sessionCtx context.Context, resultChan chan connResult, pickedChan chan connResult, limiter chan struct{}, release func()) {
	defer release()
	var hasSuccess bool
	var errs []error
	for pending := cap(resultChan); pending > 0; pending-- {
		cr := <-resultChan
		if cr.Err != nil {
			log.Tracef("failed to connect to Relay server: %s: %v", cr.Url, cr.Err)
			errs = append(errs, cr.Err)
			continue
		}

		if hasSuccess || ctx.Err() != nil {
			log.Infof("dropping unnecessary Relay connection to: %s", cr.Url)
			cr.transport.discard()
			continue
		}

		if age := time.Since(cr.transport.dialedAt); age >= maxQueuedTransportAge {
			log.Infof("dialing Relay server %s again, its connection waited %s to authenticate", cr.Url, age.Round(time.Second))
			cr.transport.discard()
			pending++
			go redial(cr, resultChan, limiter)
			continue
		}

		s, err := cr.Client.connectSessionOn(sessionCtx, cr.transport)
		if err != nil {
			log.Tracef("failed to authenticate on Relay server: %s: %v", cr.Url, err)
			errs = append(errs, err)
			continue
		}
		log.Infof("connected to Relay server: %s", cr.Url)

		hasSuccess = true
		release()
		cr.Session = s
		if handOver(ctx, pickedChan, cr) {
			continue
		}

		log.Infof("closing unnecessary Relay connection to: %s", cr.Url)
		if err := s.Close(true); err != nil {
			log.Errorf("failed to close connection to %s: %v", cr.Url, err)
		}
	}
	if !hasSuccess {
		handOver(ctx, pickedChan, connResult{Err: pickErr(errs)})
	}
}

// redial opens a new transport for cr once a dial slot of limiter is free and
// queues the result on resultChan.
func redial(cr connResult, resultChan chan<- connResult, limiter chan struct{}) {
	select {
	case limiter <- struct{}{}:
		defer func() { <-limiter }()
	case <-cr.dialCtx.Done():
		cr.Err = fmt.Errorf("dial again: %w", cr.dialCtx.Err())
		resultChan <- cr
		return
	}

	var err error
	if cr.transport, err = cr.Client.dialTransport(cr.dialCtx); err != nil {
		cr.Err = fmt.Errorf("dial again: %w", err)
	}
	resultChan <- cr
}

func handOver(ctx context.Context, pickedChan chan connResult, cr connResult) bool {
	select {
	case pickedChan <- cr:
		return true
	case <-ctx.Done():
		return false
	}
}

// pickErr combines per-server connection failures into a single error.
func pickErr(errs []error) error {
	if len(errs) == 0 {
		return errors.New("no relay server available")
	}
	return errors.Join(errs...)
}
