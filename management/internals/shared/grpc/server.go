package grpc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"
	pb "github.com/golang/protobuf/proto" // nolint
	"github.com/golang/protobuf/ptypes/timestamp"
	"github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/realip"
	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/shared/management/client/common"
	"github.com/netbirdio/netbird/shared/management/grpc"
	"github.com/netbirdio/netbird/shared/management/networkmap"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/modules"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/operations"
	rpservice "github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service"
	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
	"github.com/netbirdio/netbird/management/server/affectedpeers"
	"github.com/netbirdio/netbird/management/server/idp"
	"github.com/netbirdio/netbird/management/server/job"

	"github.com/netbirdio/netbird/management/server/integrations/integrated_validator"
	"github.com/netbirdio/netbird/management/server/store"

	"github.com/netbirdio/netbird/encryption"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/auth"
	nbContext "github.com/netbirdio/netbird/management/server/context"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/certposture"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
	"github.com/netbirdio/netbird/shared/management/proto"
	internalStatus "github.com/netbirdio/netbird/shared/management/status"
)

const (
	envLogBlockedPeers = "NB_LOG_BLOCKED_PEERS"
	envBlockPeers      = "NB_BLOCK_SAME_PEERS"
	envConcurrentSyncs = "NB_MAX_CONCURRENT_SYNCS"
	// envNewPeerLoginSelectAccount sets SelectAccount in the PKCE flow for peers that are
	// not registered yet. Registered peers follow their account setting.
	envNewPeerLoginSelectAccount = "NB_NEW_PEER_LOGIN_SELECT_ACCOUNT"

	defaultSyncLim = 1000
)

// Server an instance of a Management gRPC API server
type Server struct {
	accountManager     account.Manager
	settingsManager    settings.Manager
	permissionsManager permissions.Manager
	proto.UnimplementedManagementServiceServer
	jobManager     *job.Manager
	config         *nbconfig.Config
	secretsManager SecretsManager
	appMetrics     telemetry.AppMetrics
	peerLocks      sync.Map
	authManager    auth.Manager
	sessionStore   *auth.SessionStore
	challenger     *certposture.Challenger

	logBlockedPeers          bool
	blockPeersWithSameConfig bool
	integratedPeerValidator  integrated_validator.IntegratedValidator

	loginFilter *loginFilter

	networkMapController network_map.Controller

	oAuthConfigProvider idp.OAuthConfigProvider

	syncSem        atomic.Int32
	syncLimEnabled bool
	syncLim        int32

	newPeerSelectAccount bool

	reverseProxyManager rpservice.Manager
	reverseProxyMu      sync.RWMutex

	// draining makes ending sync streams of regular peers skip their disconnect write;
	// the liveness controller's Release retires all of this instance's connections.
	draining atomic.Bool
}

// NewServer creates a new Management server
func NewServer(
	config *nbconfig.Config,
	accountManager account.Manager,
	settingsManager settings.Manager,
	permissionsManager permissions.Manager,
	jobManager *job.Manager,
	secretsManager SecretsManager,
	appMetrics telemetry.AppMetrics,
	authManager auth.Manager,
	integratedPeerValidator integrated_validator.IntegratedValidator,
	networkMapController network_map.Controller,
	oAuthConfigProvider idp.OAuthConfigProvider,
	sessionStore *auth.SessionStore,
) (*Server, error) {
	if appMetrics != nil {
		// update gauge based on number of connected peers which is equal to open gRPC streams
		err := appMetrics.GRPCMetrics().RegisterConnectedStreams(func() int64 {
			return int64(networkMapController.CountStreams())
		})
		if err != nil {
			return nil, err
		}
	}

	logBlockedPeers := strings.ToLower(os.Getenv(envLogBlockedPeers)) == "true"
	blockPeersWithSameConfig := strings.ToLower(os.Getenv(envBlockPeers)) == "true"

	syncLim := int32(defaultSyncLim)
	syncLimEnabled := true
	if syncLimStr := os.Getenv(envConcurrentSyncs); syncLimStr != "" {
		syncLimParsed, err := strconv.Atoi(syncLimStr)
		if err != nil {
			log.Errorf("invalid value for %s: %v using %d", envConcurrentSyncs, err, defaultSyncLim)
		} else {
			//nolint:gosec
			syncLim = int32(syncLimParsed)
			if syncLim < 0 {
				syncLimEnabled = false
			}
		}
	}

	serverKey, err := secretsManager.GetWGKey()
	if err != nil {
		return nil, fmt.Errorf("get server WireGuard key: %w", err)
	}

	return &Server{
		challenger:               newCertChallenger(config.DataStoreEncryptionKey, serverKey),
		jobManager:               jobManager,
		accountManager:           accountManager,
		settingsManager:          settingsManager,
		permissionsManager:       permissionsManager,
		config:                   config,
		secretsManager:           secretsManager,
		authManager:              authManager,
		appMetrics:               appMetrics,
		logBlockedPeers:          logBlockedPeers,
		blockPeersWithSameConfig: blockPeersWithSameConfig,
		integratedPeerValidator:  integratedPeerValidator,
		networkMapController:     networkMapController,
		oAuthConfigProvider:      oAuthConfigProvider,
		sessionStore:             sessionStore,

		loginFilter: newLoginFilter(),

		syncLim:        syncLim,
		syncLimEnabled: syncLimEnabled,

		newPeerSelectAccount: newPeerSelectAccountFromEnv(),
	}, nil
}

func newPeerSelectAccountFromEnv() bool {
	val := os.Getenv(envNewPeerLoginSelectAccount)
	if val == "" {
		return false
	}
	enabled, err := strconv.ParseBool(val)
	if err != nil {
		log.Warnf("failed to parse %s: %v", envNewPeerLoginSelectAccount, err)
		return false
	}
	return enabled
}

func (s *Server) GetServerKey(ctx context.Context, req *proto.Empty) (*proto.ServerKeyResponse, error) {
	ip := ""
	p, ok := peer.FromContext(ctx)
	if ok {
		ip = p.Addr.String()
	}

	log.WithContext(ctx).Tracef("GetServerKey request from %s", ip)

	// todo introduce something more meaningful with the key expiration/rotation
	if s.appMetrics != nil {
		s.appMetrics.GRPCMetrics().CountGetKeyRequest()
	}
	now := time.Now().Add(24 * time.Hour)
	secs := int64(now.Second())
	nanos := int32(now.Nanosecond())
	expiresAt := &timestamp.Timestamp{Seconds: secs, Nanos: nanos}

	key, err := s.secretsManager.GetWGKey()
	if err != nil {
		log.WithContext(ctx).Errorf("failed to get wireguard key: %v", err)
		return nil, errors.New("failed to get wireguard key")
	}

	return &proto.ServerKeyResponse{
		Key:       key.PublicKey().String(),
		ExpiresAt: expiresAt,
	}, nil
}

func getRealIP(ctx context.Context) net.IP {
	if addr, ok := realip.FromContext(ctx); ok {
		return net.IP(addr.AsSlice())
	}
	return nil
}

func (s *Server) Job(srv proto.ManagementService_JobServer) error {
	reqStart := time.Now()
	ctx := srv.Context()

	peerKey, err := s.handleHandshake(ctx, srv)
	if err != nil {
		return err
	}

	accountID, err := s.accountManager.GetAccountIDForPeerKey(ctx, peerKey.String())
	if err != nil {
		//nolint:staticcheck
		ctx = context.WithValue(ctx, nbContext.AccountIDKey, "UNKNOWN")
		log.WithContext(ctx).Tracef("peer %s is not registered", peerKey.String())
		if errStatus, ok := internalStatus.FromError(err); ok && errStatus.Type() == internalStatus.NotFound {
			return status.Errorf(codes.PermissionDenied, "peer is not registered")
		}
		return err
	}
	//nolint:staticcheck
	ctx = context.WithValue(ctx, nbContext.AccountIDKey, accountID)
	peer, err := s.accountManager.GetStore().GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, peerKey.String())
	if err != nil {
		return status.Errorf(codes.Unauthenticated, "peer is not registered")
	}

	if err = s.accountManager.CheckPeerMaySync(ctx, accountID, peerKey.String(), nil); err != nil {
		return mapError(ctx, err)
	}

	s.startResponseReceiver(ctx, srv)

	updates := s.jobManager.CreateJobChannel(ctx, accountID, peer.ID)
	log.WithContext(ctx).Debugf("Job: took %v", time.Since(reqStart))

	return s.sendJobsLoop(ctx, accountID, peerKey, peer, updates, srv)
}

// Sync validates the existence of a connecting peer, sends an initial state (all available for the connecting peers) and
// notifies the connected peer of any updates (e.g. new peers under the same account)
func (s *Server) Sync(req *proto.EncryptedMessage, srv proto.ManagementService_SyncServer) error {
	if s.syncLimEnabled && s.syncSem.Load() >= s.syncLim {
		return status.Errorf(codes.ResourceExhausted, "too many concurrent sync requests, please try again later")
	}
	s.syncSem.Add(1)

	reqStart := time.Now()
	syncStart := reqStart.UTC()

	ctx := srv.Context()

	syncReq := &proto.SyncRequest{}
	peerKey, err := s.parseRequest(ctx, req, syncReq)
	if err != nil {
		s.syncSem.Add(-1)
		return err
	}
	realIP := getRealIP(ctx)
	sRealIP := realIP.String()
	peerMeta := extractPeerMeta(ctx, syncReq.GetMeta())
	peerMeta.Certificates = s.verifiedCertificates(ctx, peerKey, syncReq.GetMeta().GetCertificateProofs())

	metahashed := metaHash(peerMeta)
	if !s.loginFilter.allowLogin(peerKey.String(), metahashed) {
		if s.appMetrics != nil {
			s.appMetrics.GRPCMetrics().CountSyncRequestBlocked()
		}
		if s.logBlockedPeers {
			log.WithContext(ctx).Tracef("peer %s with meta hash %d is blocked from syncing", peerKey.String(), metahashed)
		}
		if s.blockPeersWithSameConfig {
			s.syncSem.Add(-1)
			return mapError(ctx, internalStatus.ErrPeerAlreadyLoggedIn)
		}
	}

	if s.appMetrics != nil {
		s.appMetrics.GRPCMetrics().CountSyncRequest()
	}

	//nolint:staticcheck
	ctx = context.WithValue(ctx, nbContext.PeerIDKey, peerKey.String())

	accountID, err := s.accountManager.GetAccountIDForPeerKey(ctx, peerKey.String())
	if err != nil {
		//nolint:staticcheck
		ctx = context.WithValue(ctx, nbContext.AccountIDKey, "UNKNOWN")
		log.WithContext(ctx).Tracef("peer %s is not registered", peerKey.String())
		if errStatus, ok := internalStatus.FromError(err); ok && errStatus.Type() == internalStatus.NotFound {
			s.syncSem.Add(-1)
			return status.Errorf(codes.PermissionDenied, "peer is not registered")
		}
		s.syncSem.Add(-1)
		return err
	}

	//nolint:staticcheck
	ctx = context.WithValue(ctx, nbContext.AccountIDKey, accountID)

	start := time.Now()
	unlock := s.acquirePeerLockByUID(ctx, peerKey.String())
	defer func() {
		if unlock != nil {
			unlock()
		}
	}()
	log.WithContext(ctx).Tracef("acquired peer lock for peer %s took %v", peerKey.String(), time.Since(start))
	log.WithContext(ctx).Debugf("Sync request from peer [%s] [%s]", req.WgPubKey, sRealIP)

	if syncReq.GetMeta() == nil {
		log.WithContext(ctx).Tracef("peer system meta has to be provided on sync. Peer %s, remote addr %s", peerKey.String(), realIP)
	}

	metahash := metaHash(peerMeta)
	s.loginFilter.addLogin(peerKey.String(), metahash)

	settings, err := s.settingsManager.GetSettings(ctx, accountID, activity.SystemInitiator)
	if err != nil {
		log.WithContext(ctx).Debugf("error while getting settings for peer %s: %v", peerKey.String(), err)
		s.syncSem.Add(-1)
		return status.Errorf(codes.Internal, "error handling request")
	}

	syncedPeer, peerNotValid, requiresPeerUpdate, metaDiff, err := s.accountManager.SyncPeer(ctx, types.PeerSync{WireGuardPubKey: peerKey.String(), Meta: peerMeta, RealIP: realIP, Settings: settings}, accountID)
	if err != nil {
		log.WithContext(ctx).Debugf("error while syncing peer %s: %v", peerKey.String(), err)
		s.syncSem.Add(-1)
		return mapError(ctx, err)
	}

	if err := s.accountManager.MarkPeerConnected(ctx, peerKey.String(), accountID, syncStart.UnixNano(), settings); err != nil {
		log.WithContext(ctx).Warnf("failed marking peer as connected %s %v", peerKey.String(), err)
		s.syncSem.Add(-1)
		return mapError(ctx, err)
	}

	// register the updates channel before reading the data of the initial sync, so a later change is queued for the peer
	updates, err := s.networkMapController.OnPeerConnected(ctx, accountID, syncedPeer.ID)
	if err != nil {
		log.WithContext(ctx).Debugf("error while notify peer connected for %s: %v", peerKey.String(), err)
		s.syncSem.Add(-1)
		s.cancelPeerRoutinesWithoutLock(context.WithoutCancel(ctx), accountID, syncedPeer, syncStart, nil)
		return err
	}

	settings, err = s.settingsManager.GetSettings(ctx, accountID, activity.SystemInitiator)
	if err != nil {
		log.WithContext(ctx).Debugf("error while getting settings for peer %s: %v", peerKey.String(), err)
		s.syncSem.Add(-1)
		s.cancelPeerRoutinesWithoutLock(context.WithoutCancel(ctx), accountID, syncedPeer, syncStart, updates)
		return status.Errorf(codes.Internal, "error handling request")
	}

	peer, nmapData, postureChecks, dnsFwdPort, err := s.networkMapController.GetValidatedPeerWithNetworkMapData(ctx, peerNotValid, accountID, syncedPeer)
	if err != nil {
		s.syncSem.Add(-1)
		s.cancelPeerRoutinesWithoutLock(context.WithoutCancel(ctx), accountID, syncedPeer, syncStart, updates)
		return mapError(ctx, err)
	}

	aligned := alignedHeartbeatAnswer(syncReq, peerKey)
	trackChallenge := func() { s.accountManager.TrackCertificateChallenges(ctx, accountID, peer.ID, syncStart) }
	err = s.sendInitialSync(ctx, peerKey, peer, nmapData, postureChecks, srv, dnsFwdPort, settings, aligned, trackChallenge)
	if err != nil {
		log.WithContext(ctx).Debugf("error while sending initial sync for %s: %v", peerKey.String(), err)
		s.syncSem.Add(-1)
		s.cancelPeerRoutinesWithoutLock(context.WithoutCancel(ctx), accountID, peer, syncStart, updates)
		return err
	}

	affectedPeersHelper := affectedpeers.NewAffectedPeersHelper(ctx, s.accountManager.GetStore(), accountID)
	affectedPeerIDs := affectedPeersHelper.SyncPeerAffectedPeers(peer.ID, nmapData, peerNotValid, requiresPeerUpdate, &metaDiff, postureChecks)
	if peer.ProxyMeta.Embedded {
		affectedPeerIDs = append(affectedPeerIDs, affectedPeersHelper.MarkConnectedAffectedPeers(peer.ID, nmapData)...)
	}
	if len(affectedPeerIDs) > 0 {
		if err = s.networkMapController.OnPeersUpdated(ctx, accountID, []string{peer.ID}, affectedPeerIDs); err != nil {
			log.WithContext(ctx).Debugf("notify network map controller of peer update %s: %v", peerKey.String(), err)
			s.syncSem.Add(-1)
			s.cancelPeerRoutinesWithoutLock(context.WithoutCancel(ctx), accountID, peer, syncStart, updates)
			return err
		}
	}

	if err = s.accountManager.CheckPeerMaySync(ctx, accountID, peerKey.String(), settings); err != nil {
		log.WithContext(ctx).Debugf("peer %s may no longer sync after connecting: %v", peerKey.String(), err)
		s.syncSem.Add(-1)
		s.cancelPeerRoutinesWithoutLock(context.WithoutCancel(ctx), accountID, peer, syncStart, updates)
		return mapError(ctx, err)
	}

	s.secretsManager.SetupRefresh(ctx, accountID, peer.ID, peerAuthKeys(peer))

	unlock()
	unlock = nil

	if s.appMetrics != nil {
		s.appMetrics.GRPCMetrics().CountSyncRequestDuration(time.Since(reqStart), accountID)
	}
	log.WithContext(ctx).Debugf("Sync took %s", time.Since(reqStart))

	s.syncSem.Add(-1)

	return PeerUpdateHandlerFactory(peerKey, updates, s.secretsManager, s.challenger,
		trackChallenge,
		srv, func() { s.cancelPeerRoutines(ctx, accountID, peer, syncStart, updates) }).
		WithMetrics(s.appMetrics).WithAlignedHeartbeat(aligned).HandleUpdates(ctx)
}

func (s *Server) handleHandshake(ctx context.Context, srv proto.ManagementService_JobServer) (wgtypes.Key, error) {
	hello, err := srv.Recv()
	if err != nil {
		return wgtypes.Key{}, status.Errorf(codes.InvalidArgument, "missing hello: %v", err)
	}

	jobReq := &proto.JobRequest{}
	peerKey, err := s.parseRequest(ctx, hello, jobReq)
	if err != nil {
		return wgtypes.Key{}, err
	}

	return peerKey, nil
}

func (s *Server) startResponseReceiver(ctx context.Context, srv proto.ManagementService_JobServer) {
	go func() {
		for {
			msg, err := srv.Recv()
			if err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
					return
				}
				log.WithContext(ctx).Warnf("recv job response error: %v", err)
				return
			}

			jobResp := &proto.JobResponse{}
			if _, err := s.parseRequest(ctx, msg, jobResp); err != nil {
				log.WithContext(ctx).Warnf("invalid job response: %v", err)
				continue
			}

			if err := s.jobManager.HandleResponse(ctx, jobResp, msg.WgPubKey); err != nil {
				log.WithContext(ctx).Errorf("handle job response failed: %v", err)
			}
		}
	}()
}

func (s *Server) sendJobsLoop(ctx context.Context, accountID string, peerKey wgtypes.Key, peer *nbpeer.Peer, updates *job.Channel, srv proto.ManagementService_JobServer) error {
	// todo figure out better error handling strategy
	defer s.jobManager.CloseChannel(ctx, accountID, peer.ID, updates)

	for {
		event, err := updates.Event(ctx)
		if err != nil {
			if errors.Is(err, job.ErrJobChannelClosed) {
				log.WithContext(ctx).Debugf("jobs channel for peer %s was closed", peerKey.String())
				return nil
			}

			// happens when connection drops, e.g. client disconnects
			log.WithContext(ctx).Debugf("stream of peer %s has been closed", peerKey.String())
			return ctx.Err()
		}

		if err := s.sendJob(ctx, peerKey, event, srv); err != nil {
			log.WithContext(ctx).Warnf("send job failed: %v", err)
			return nil
		}
	}
}

// sendJob encrypts the update message using the peer key and the server's wireguard key,
// then sends the encrypted message to the connected peer via the sync server.
func (s *Server) sendJob(ctx context.Context, peerKey wgtypes.Key, job *job.Event, srv proto.ManagementService_JobServer) error {
	wgKey, err := s.secretsManager.GetWGKey()
	if err != nil {
		log.WithContext(ctx).Errorf("failed to get wg key for peer %s: %v", peerKey.String(), err)
		return status.Errorf(codes.Internal, "failed processing job message")
	}

	encryptedResp, err := encryption.EncryptMessage(peerKey, wgKey, job.Request)
	if err != nil {
		log.WithContext(ctx).Errorf("failed to encrypt job for peer %s: %v", peerKey.String(), err)
		return status.Errorf(codes.Internal, "failed processing job message")
	}
	err = srv.Send(&proto.EncryptedMessage{
		WgPubKey: wgKey.PublicKey().String(),
		Body:     encryptedResp,
	})
	if err != nil {
		return status.Errorf(codes.Internal, "failed sending job message")
	}
	log.WithContext(ctx).Debugf("sent a job to peer: %s", peerKey.String())
	return nil
}

// cancelPeerRoutines tears down the stream under the peer lock.
func (s *Server) cancelPeerRoutines(ctx context.Context, accountID string, peer *nbpeer.Peer, streamStartTime time.Time, session chan *network_map.UpdateMessage) {
	uncanceledCTX := context.WithoutCancel(ctx)
	unlock := s.acquirePeerLockByUID(uncanceledCTX, peer.Key)
	defer unlock()

	s.cancelPeerRoutinesWithoutLock(uncanceledCTX, accountID, peer, streamStartTime, session)
}

// cancelPeerRoutinesWithoutLock tears down the stream of the session identified by streamStartTime
// and its updates channel. A nil session means the stream failed before it registered a channel;
// the controller then closes any channel still registered.
func (s *Server) cancelPeerRoutinesWithoutLock(ctx context.Context, accountID string, peer *nbpeer.Peer, streamStartTime time.Time, session chan *network_map.UpdateMessage) {
	if !s.skipDisconnectWrite(peer) {
		err := s.accountManager.OnPeerDisconnected(ctx, accountID, peer.Key, streamStartTime)
		if err != nil {
			log.WithContext(ctx).Errorf("failed to disconnect peer %s properly: %v", peer.Key, err)
		}
	}
	if !s.networkMapController.OnPeerDisconnected(ctx, accountID, peer.ID, session) {
		log.WithContext(ctx).Debugf("skipped peer routines teardown for %s: a newer session owns the peer", peer.Key)
		return
	}
	s.secretsManager.CancelRefresh(peer.ID)
	s.accountManager.UntrackCertificateChallenges(accountID, peer.ID, streamStartTime)

	log.WithContext(ctx).Debugf("peer %s has been disconnected", peer.Key)
}

// skipDisconnectWrite reports whether the disconnect write of an ending stream is left to
// the shutdown release of the liveness controller. Embedded proxy peers always write their
// own because their disconnect refreshes the network maps of the peers using them.
func (s *Server) skipDisconnectWrite(peer *nbpeer.Peer) bool {
	return s.draining.Load() && !peer.ProxyMeta.Embedded
}

// StartDraining makes ending sync streams of regular peers skip their disconnect write.
func (s *Server) StartDraining() {
	s.draining.Store(true)
}

func (s *Server) validateToken(ctx context.Context, peerKey, jwtToken string) (string, error) {
	if s.authManager == nil {
		return "", status.Errorf(codes.Internal, "missing auth manager")
	}

	userAuth, token, err := s.authManager.ValidateAndParseToken(ctx, jwtToken)
	if err != nil {
		return "", status.Errorf(codes.InvalidArgument, "invalid jwt token, err: %v", err)
	}

	if err := s.claimLoginToken(ctx, peerKey, jwtToken, token); err != nil {
		return "", err
	}

	// we need to call this method because if user is new, we will automatically add it to existing or create a new account
	accountId, _, err := s.accountManager.GetAccountIDFromUserAuth(ctx, userAuth)
	if err != nil {
		return "", status.Errorf(codes.Internal, "unable to fetch account with claims, err: %v", err)
	}

	if userAuth.AccountId != accountId {
		log.WithContext(ctx).Debugf("gRPC server sets accountId from ensure, before %s, now %s", userAuth.AccountId, accountId)
		userAuth.AccountId = accountId
	}

	userAuth, err = s.authManager.EnsureUserAccessByJWTGroups(ctx, userAuth, token)
	if err != nil {
		return "", status.Error(codes.PermissionDenied, err.Error())
	}

	err = s.accountManager.SyncUserJWTGroups(ctx, userAuth)
	if err != nil {
		log.WithContext(ctx).Errorf("gRPC server failed to sync user JWT groups: %s", err)
	}

	return userAuth.UserId, nil
}

func (s *Server) acquirePeerLockByUID(ctx context.Context, uniqueID string) (unlock func()) {
	log.WithContext(ctx).Tracef("acquiring peer lock for ID %s", uniqueID)

	start := time.Now()
	value, _ := s.peerLocks.LoadOrStore(uniqueID, &sync.RWMutex{})
	mtx := value.(*sync.RWMutex)
	mtx.Lock()
	log.WithContext(ctx).Tracef("acquired peer lock for ID %s in %v", uniqueID, time.Since(start))
	start = time.Now()

	unlock = func() {
		mtx.Unlock()
		log.WithContext(ctx).Tracef("released peer lock for ID %s in %v", uniqueID, time.Since(start))
	}

	return unlock
}

// maps internal internalStatus.Error to gRPC status.Error
func mapError(ctx context.Context, err error) error {
	if e, ok := internalStatus.FromError(err); ok {
		switch e.Type() {
		case internalStatus.PermissionDenied:
			return status.Error(codes.PermissionDenied, e.Message)
		case internalStatus.Unauthorized:
			return status.Error(codes.PermissionDenied, e.Message)
		case internalStatus.Unauthenticated:
			return status.Error(codes.PermissionDenied, e.Message)
		case internalStatus.PreconditionFailed:
			return status.Error(codes.FailedPrecondition, e.Message)
		case internalStatus.NotFound:
			return status.Error(codes.NotFound, e.Message)
		default:
		}
	}
	if errors.Is(err, internalStatus.ErrPeerAlreadyLoggedIn) {
		return status.Error(codes.PermissionDenied, internalStatus.ErrPeerAlreadyLoggedIn.Error())
	}
	log.WithContext(ctx).Errorf("got an unhandled error: %s", err)
	return status.Errorf(codes.Internal, "failed handling request")
}

func extractPeerMeta(ctx context.Context, meta *proto.PeerSystemMeta) nbpeer.PeerSystemMeta {
	if meta == nil {
		return nbpeer.PeerSystemMeta{}
	}

	osVersion := cleanClientString(meta.GetOSVersion())
	if osVersion == "" {
		osVersion = cleanClientString(meta.GetCore())
	}

	networkAddresses := make([]nbpeer.NetworkAddress, 0, len(meta.GetNetworkAddresses()))
	for _, addr := range meta.GetNetworkAddresses() {
		netAddr, err := netip.ParsePrefix(addr.GetNetIP())
		if err != nil {
			log.WithContext(ctx).Warnf("failed to parse netip address, %s: %v", addr.GetNetIP(), err)
			continue
		}
		networkAddresses = append(networkAddresses, nbpeer.NetworkAddress{
			NetIP: netAddr,
			Mac:   cleanClientString(addr.GetMac()),
		})
	}

	files := make([]nbpeer.File, 0, len(meta.GetFiles()))
	for _, file := range meta.GetFiles() {
		files = append(files, nbpeer.File{
			Path:             cleanClientString(file.GetPath()),
			Exist:            file.GetExist(),
			ProcessIsRunning: file.GetProcessIsRunning(),
		})
	}

	return nbpeer.PeerSystemMeta{
		Hostname:           cleanClientString(meta.GetHostname()),
		GoOS:               cleanClientString(meta.GetGoOS()),
		Kernel:             cleanClientString(meta.GetKernel()),
		Platform:           cleanClientString(meta.GetPlatform()),
		OS:                 cleanClientString(meta.GetOS()),
		OSVersion:          osVersion,
		WtVersion:          cleanClientString(meta.GetNetbirdVersion()),
		UIVersion:          cleanClientString(meta.GetUiVersion()),
		KernelVersion:      cleanClientString(meta.GetKernelVersion()),
		NetworkAddresses:   networkAddresses,
		SystemSerialNumber: cleanClientString(meta.GetSysSerialNumber()),
		SystemProductName:  cleanClientString(meta.GetSysProductName()),
		SystemManufacturer: cleanClientString(meta.GetSysManufacturer()),
		SystemHardwareUUID: cleanClientString(meta.GetSysHardwareUUID()),
		Environment: nbpeer.Environment{
			Cloud:    cleanClientString(meta.GetEnvironment().GetCloud()),
			Platform: cleanClientString(meta.GetEnvironment().GetPlatform()),
		},
		Flags: nbpeer.Flags{
			RosenpassEnabled:      meta.GetFlags().GetRosenpassEnabled(),
			RosenpassPermissive:   meta.GetFlags().GetRosenpassPermissive(),
			ServerSSHAllowed:      meta.GetFlags().GetServerSSHAllowed(),
			RemoteJobsAllowed:     meta.GetFlags().GetRemoteJobsAllowed(),
			ServerVNCAllowed:      meta.GetFlags().GetServerVNCAllowed(),
			DisableClientRoutes:   meta.GetFlags().GetDisableClientRoutes(),
			DisableServerRoutes:   meta.GetFlags().GetDisableServerRoutes(),
			DisableDNS:            meta.GetFlags().GetDisableDNS(),
			DisableFirewall:       meta.GetFlags().GetDisableFirewall(),
			BlockLANAccess:        meta.GetFlags().GetBlockLANAccess(),
			BlockInbound:          meta.GetFlags().GetBlockInbound(),
			LazyConnectionEnabled: meta.GetFlags().GetLazyConnectionEnabled(),
			DisableIPv6:           meta.GetFlags().GetDisableIPv6(),
			PQMLKEMEnabled:        meta.GetFlags().GetPqMlkemEnabled(),
			PQMLKEMStrict:         meta.GetFlags().GetPqMlkemStrict(),
		},
		Files:              files,
		Capabilities:       capabilitiesToInt32(meta.GetCapabilities()),
		SyncMessageVersion: int(meta.GetSyncMessageVersion()),
	}
}

// cleanClientString removes NUL bytes and invalid UTF-8 from a client-reported string, which Postgres rejects in text columns.
func cleanClientString(s string) string {
	return strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "")
}

func capabilitiesToInt32(caps []proto.PeerCapability) []int32 {
	result := make([]int32, len(caps))
	for i, c := range caps {
		result[i] = int32(c)
	}
	return result
}

func (s *Server) parseRequest(ctx context.Context, req *proto.EncryptedMessage, parsed pb.Message) (wgtypes.Key, error) {
	peerKey, err := wgtypes.ParseKey(req.GetWgPubKey())
	if err != nil {
		log.WithContext(ctx).Warnf("error while parsing peer's WireGuard public key %s.", req.WgPubKey)
		return wgtypes.Key{}, status.Errorf(codes.InvalidArgument, "provided wgPubKey %s is invalid", req.WgPubKey)
	}

	key, err := s.secretsManager.GetWGKey()
	if err != nil {
		return wgtypes.Key{}, status.Errorf(codes.Internal, "failed processing request")
	}

	err = encryption.DecryptMessage(peerKey, key, req.Body, parsed)
	if err != nil {
		return wgtypes.Key{}, status.Errorf(codes.InvalidArgument, "invalid request message")
	}

	return peerKey, nil
}

// Login endpoint first checks whether peer is registered under any account
// In case it is, the login is successful
// In case it isn't, the endpoint checks whether setup key is provided within the request and tries to register a peer.
// In case of the successful registration login is also successful
func (s *Server) Login(ctx context.Context, req *proto.EncryptedMessage) (*proto.EncryptedMessage, error) {
	reqStart := time.Now()
	realIP := getRealIP(ctx)
	sRealIP := realIP.String()

	loginReq := &proto.LoginRequest{}
	peerKey, err := s.parseRequest(ctx, req, loginReq)
	if err != nil {
		return nil, err
	}

	peerMeta := extractPeerMeta(ctx, loginReq.GetMeta())
	peerMeta.Certificates = s.verifiedCertificates(ctx, peerKey, loginReq.GetMeta().GetCertificateProofs())
	metahashed := metaHash(peerMeta)
	if !s.loginFilter.allowLogin(peerKey.String(), metahashed) {
		if s.logBlockedPeers {
			log.WithContext(ctx).Tracef("peer %s with meta hash %d is blocked from login", peerKey.String(), metahashed)
		}
		if s.appMetrics != nil {
			s.appMetrics.GRPCMetrics().CountLoginRequestBlocked()
		}
		if s.blockPeersWithSameConfig {
			return nil, internalStatus.ErrPeerAlreadyLoggedIn
		}
	}

	if s.appMetrics != nil {
		s.appMetrics.GRPCMetrics().CountLoginRequest()
	}

	//nolint
	ctx = context.WithValue(ctx, nbContext.PeerIDKey, peerKey.String())
	accountID, err := s.accountManager.GetAccountIDForPeerKey(ctx, peerKey.String())
	accountKnown := err == nil
	if err != nil {
		// this case should not happen and already indicates an issue but we don't want the system to fail due to being unable to log in detail
		accountID = "UNKNOWN"
	}
	//nolint
	ctx = context.WithValue(ctx, nbContext.AccountIDKey, accountID)

	log.WithContext(ctx).Debugf("Login request from peer [%s] [%s]", req.WgPubKey, sRealIP)

	if loginReq.GetMeta() == nil {
		msg := status.Errorf(codes.FailedPrecondition,
			"peer system meta has to be provided to log in. Peer %s, remote addr %s", peerKey.String(), realIP)
		log.WithContext(ctx).Warn(msg)
		return nil, msg
	}

	userID, err := s.processJwtToken(ctx, loginReq, peerKey)
	if err != nil {
		return nil, err
	}

	var sshKey []byte
	if loginReq.GetPeerKeys() != nil {
		sshKey = loginReq.GetPeerKeys().GetSshPubKey()
	}

	var settings *types.Settings
	if accountKnown {
		settings, err = s.settingsManager.GetSettings(ctx, accountID, activity.SystemInitiator)
		if err != nil {
			log.WithContext(ctx).Warnf("failed getting settings for peer %s: %s", peerKey, err)
			return nil, status.Errorf(codes.Internal, "failed logging in peer")
		}
	}

	peer, network, postureChecks, enableSSH, err := s.accountManager.LoginPeer(ctx, types.PeerLogin{
		WireGuardPubKey: peerKey.String(),
		SSHKey:          cleanClientString(string(sshKey)),
		AuthPubKey:      loginAuthPubKey(loginReq),
		Meta:            peerMeta,
		UserID:          userID,
		SetupKey:        loginReq.GetSetupKey(),
		ConnectionIP:    realIP,
		ExtraDNSLabels:  loginReq.GetDnsLabels(),
		Settings:        settings,
	})
	if err != nil {
		if errors.Is(err, internalStatus.ErrNoAuthMethodProvided) {
			log.WithContext(ctx).Tracef("failed logging in peer %s: %s", peerKey, err)
		} else {
			log.WithContext(ctx).Warnf("failed logging in peer %s: %s", peerKey, err)
		}
		return nil, mapError(ctx, err)
	}

	loginResp, err := s.prepareLoginResponse(ctx, peer, network, postureChecks, enableSSH, settings)
	if err != nil {
		log.WithContext(ctx).Warnf("failed preparing login response for peer %s: %s", peerKey, err)
		return nil, status.Errorf(codes.Internal, "failed logging in peer")
	}

	key, err := s.secretsManager.GetWGKey()
	if err != nil {
		log.WithContext(ctx).Warnf("failed getting server's WireGuard private key: %s", err)
		return nil, status.Errorf(codes.Internal, "failed logging in peer")
	}

	// Renewal is tracked by the sync stream that follows, on whichever instance it lands.
	stampCertificateChallenges(loginResp.Checks, s.challenger, peerKey)
	encryptedResp, err := encryption.EncryptMessage(peerKey, key, loginResp)
	if err != nil {
		log.WithContext(ctx).Warnf("failed encrypting peer %s message", peer.ID)
		return nil, status.Errorf(codes.Internal, "failed logging in peer")
	}

	if s.appMetrics != nil {
		s.appMetrics.GRPCMetrics().CountLoginRequestDuration(time.Since(reqStart), accountID)
	}
	log.WithContext(ctx).Debugf("Login took %s", time.Since(reqStart))

	return &proto.EncryptedMessage{
		WgPubKey: key.PublicKey().String(),
		Body:     encryptedResp,
	}, nil
}

// ExtendAuthSession refreshes the peer's SSO session expiry deadline using a
// fresh JWT. The same JWT validation pipeline as Login is used. The tunnel
// stays up; no network map sync is performed. The new deadline is returned
// in ExtendAuthSessionResponse.SessionExpiresAt.
func (s *Server) ExtendAuthSession(ctx context.Context, req *proto.EncryptedMessage) (*proto.EncryptedMessage, error) {
	extendReq := &proto.ExtendAuthSessionRequest{}
	peerKey, err := s.parseRequest(ctx, req, extendReq)
	if err != nil {
		return nil, err
	}

	//nolint
	ctx = context.WithValue(ctx, nbContext.PeerIDKey, peerKey.String())
	if accountID, accErr := s.accountManager.GetAccountIDForPeerKey(ctx, peerKey.String()); accErr == nil {
		//nolint
		ctx = context.WithValue(ctx, nbContext.AccountIDKey, accountID)
	}

	jwt := extendReq.GetJwtToken()
	if jwt == "" {
		return nil, status.Errorf(codes.InvalidArgument, "jwt token is required")
	}

	var userID string
	const attempts = 3
	for i := 0; i < attempts; i++ {
		userID, err = s.validateToken(ctx, peerKey.String(), jwt)
		if err == nil {
			break
		}
		if i == attempts-1 {
			break
		}
		log.WithContext(ctx).Warnf("failed validating JWT token while extending session for peer %s: %v. Retrying (idP cache).", peerKey.String(), err)
		select {
		case <-time.After(200 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err != nil {
		return nil, err
	}
	if userID == "" {
		return nil, status.Errorf(codes.Unauthenticated, "jwt token did not yield a user id")
	}

	deadline, err := s.accountManager.ExtendPeerSession(ctx, peerKey.String(), userID)
	if err != nil {
		log.WithContext(ctx).Warnf("failed extending session for peer %s: %v", peerKey.String(), err)
		return nil, mapError(ctx, err)
	}

	// Success path normally returns a non-zero deadline. A defensive zero
	// would still encode as the explicit "disabled" sentinel rather than nil,
	// so the client clears any stale anchor instead of preserving it.
	resp := &proto.ExtendAuthSessionResponse{
		SessionExpiresAt: encodeSessionExpiresAt(deadline),
	}

	wgKey, err := s.secretsManager.GetWGKey()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed processing request")
	}
	encrypted, err := encryption.EncryptMessage(peerKey, wgKey, resp)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed encrypting response")
	}
	return &proto.EncryptedMessage{
		WgPubKey: wgKey.PublicKey().String(),
		Body:     encrypted,
	}, nil
}

func (s *Server) prepareLoginResponse(ctx context.Context, peer *nbpeer.Peer, network *types.Network, postureChecks []*nmdata.PostureChecks, enableSSH bool, settings *types.Settings) (*proto.LoginResponse, error) {
	var err error
	relayToken, authToken := s.relayCredentials(ctx, peer)

	if settings == nil {
		settings, err = s.settingsManager.GetSettings(ctx, peer.AccountID, activity.SystemInitiator)
		if err != nil {
			log.WithContext(ctx).Warnf("failed getting settings for peer %s: %s", peer.Key, err)
			return nil, status.Errorf(codes.Internal, "failed getting settings")
		}
	}

	// if peer has reached this point then it has logged in
	loginResp := &proto.LoginResponse{
		NetbirdConfig: toNetbirdConfig(s.config, nil, relayToken, nil, types.TwinAccountSettings(settings)),
		PeerConfig:    toPeerConfig(types.TwinPeer(peer), types.TwinNetwork(network), s.networkMapController.GetDNSDomain(settings), types.TwinAccountSettings(settings), s.config.HttpConfig, s.config.DeviceAuthorizationFlow, enableSSH, false),
		Checks:        toProtocolChecks(ctx, postureChecks),
	}
	setAuthToken(loginResp.NetbirdConfig, authToken)

	// settings is always non-nil here, so we never emit nil — encoder returns
	// either a valid deadline or the explicit-zero "disabled" sentinel.
	loginResp.SessionExpiresAt = encodeSessionExpiresAt(
		peer.SessionExpiresAt(settings.PeerLoginExpirationEnabled, settings.PeerLoginExpiration),
	)

	return loginResp, nil
}

func (s *Server) claimLoginToken(ctx context.Context, peerKey, jwtToken string, token *jwtv5.Token) error {
	if s.sessionStore == nil || token == nil {
		return nil
	}

	exp, err := token.Claims.GetExpirationTime()
	if err != nil || exp == nil {
		log.WithContext(ctx).Warnf("JWT has no usable exp claim for peer %s", peerKey)
		return status.Error(codes.Unauthenticated, "jwt token has no expiration")
	}

	err = s.sessionStore.RegisterToken(ctx, jwtToken, exp.Time)
	if err == nil {
		return nil
	}

	if errors.Is(err, auth.ErrTokenAlreadyUsed) || errors.Is(err, auth.ErrTokenExpired) {
		log.WithContext(ctx).Warnf("%v for peer %s", err, peerKey)
		return status.Error(codes.Unauthenticated, err.Error())
	}

	log.WithContext(ctx).Warnf("failed to claim JWT for peer %s: %v", peerKey, err)
	return status.Error(codes.Unavailable, "failed to claim jwt token")
}

// processJwtToken validates the existence of a JWT token in the login request, and returns the corresponding user ID if
// the token is valid.
//
// The user ID can be empty if the token is not provided, which is acceptable if the peer is already
// registered or if it uses a setup key to register.
func (s *Server) processJwtToken(ctx context.Context, loginReq *proto.LoginRequest, peerKey wgtypes.Key) (string, error) {
	userID := ""
	if loginReq.GetJwtToken() != "" {
		var err error
		for i := 0; i < 3; i++ {
			userID, err = s.validateToken(ctx, peerKey.String(), loginReq.GetJwtToken())
			if err == nil {
				break
			}
			log.WithContext(ctx).Warnf("failed validating JWT token sent from peer %s with error %v. "+
				"Trying again as it may be due to the IdP cache issue", peerKey.String(), err)
			time.Sleep(200 * time.Millisecond)
		}
		if err != nil {
			return "", err
		}
	}
	return userID, nil
}

// IsHealthy indicates whether the service is healthy
func (s *Server) IsHealthy(ctx context.Context, req *proto.Empty) (*proto.Empty, error) {
	return &proto.Empty{}, nil
}

// sendInitialSync sends initial proto.SyncResponse to the peer requesting synchronization
func (s *Server) sendInitialSync(ctx context.Context, peerKey wgtypes.Key, peer *nbpeer.Peer, nmapData *networkmap.NetworkMapData, postureChecks []*nmdata.PostureChecks, srv proto.ManagementService_SyncServer, dnsFwdPort int64, settings *types.Settings, aligned *alignedHeartbeat, onChallengeStamped func()) error {
	var err error
	var turnToken *Token

	if s.config.TURNConfig != nil && s.config.TURNConfig.TimeBasedCredentials {
		turnToken, err = s.secretsManager.GenerateTurnToken()
		if err != nil {
			log.Errorf("failed generating TURN token: %v", err)
		}
	}

	relayToken, authToken := s.relayCredentials(ctx, peer)

	peerGroups, err := s.accountManager.GetStore().GetPeerGroupIDs(ctx, store.LockingStrengthNone, peer.AccountID, peer.ID)
	if err != nil {
		return status.Errorf(codes.Internal, "failed to get peer groups %s", err)
	}

	dnsName := s.networkMapController.GetDNSDomain(settings)
	peersCustomZone := nmapData.PeersCustomZone(ctx, peer.AccountID, dnsName)

	var plainResp *proto.SyncResponse

	commonSyncMessageVersion := grpc.HighestCommonSyncMessageVersion(
		s.perAccountOrGlobalSyncMessageVersions(peer.AccountID),
		grpc.SyncMessageVersionFromConfig(&peer.Meta.SyncMessageVersion))

	log.WithContext(ctx).
		WithFields(log.Fields{
			"sync_message_version":        commonSyncMessageVersion,
			"server_sync_message_version": s.perAccountOrGlobalSyncMessageVersions(peer.AccountID),
			"peer_sync_message_version":   grpc.SyncMessageVersionFromConfig(&peer.Meta.SyncMessageVersion),
		}).Debug("common highest sync message version")

	if commonSyncMessageVersion == grpc.ComponentNetworkMap {
		// Capable peer: discard the legacy NetworkMap that SyncAndMarkPeer
		// computed and recompute the raw components instead. This wastes one
		// Calculate() call per initial-sync — the component-based wire
		// format is what the peer actually consumes. The streaming path
		// (network_map.Controller.UpdateAccountPeers) skips this duplication
		// because it dispatches by capability before computing.
		components := nmapData.GetPeerNetworkMapComponents(peer.ID, peersCustomZone)
		plainResp = ToComponentSyncResponse(ctx, s.config, s.config.HttpConfig, s.config.DeviceAuthorizationFlow, types.TwinPeer(peer), turnToken, relayToken, components, dnsName, postureChecks, types.TwinAccountSettings(settings), settings.Extra, peerGroups, dnsFwdPort)
	} else {
		start := time.Now()
		networkMap := nmapData.GetPeerNetworkMap(ctx, peer.ID, peersCustomZone)
		if metrics := s.appMetrics.AccountManagerMetrics(); metrics != nil {
			objectCount := int64(len(networkMap.Peers) + len(networkMap.OfflinePeers) + len(networkMap.Routes) + len(networkMap.FirewallRules) + len(networkMap.RoutesFirewallRules))
			metrics.CountNetworkMapObjects(objectCount)
			metrics.CountGetPeerNetworkMapDuration(time.Since(start))
		}
		plainResp = ToSyncResponse(ctx, s.config, s.config.HttpConfig, s.config.DeviceAuthorizationFlow, types.TwinPeer(peer), turnToken, relayToken, networkMap, dnsName, postureChecks, nil, types.TwinAccountSettings(settings), settings.Extra, peerGroups, dnsFwdPort)
	}

	setAlignedHeartbeatConfig(plainResp, aligned)
	setAuthToken(plainResp.NetbirdConfig, authToken)

	key, err := s.secretsManager.GetWGKey()
	if err != nil {
		return status.Errorf(codes.Internal, "failed getting server key")
	}

	if stampCertificateChallenges(plainResp.Checks, s.challenger, peerKey) {
		onChallengeStamped()
	}
	encryptedResp, err := encryption.EncryptMessage(peerKey, key, plainResp)
	if err != nil {
		return status.Errorf(codes.Internal, "error handling request")
	}

	err = srv.Send(&proto.EncryptedMessage{
		WgPubKey: key.PublicKey().String(),
		Body:     encryptedResp,
	})

	if err != nil {
		log.WithContext(ctx).Errorf("failed sending SyncResponse %v", err)
		return status.Errorf(codes.Internal, "error handling request")
	}

	return nil
}

func (s *Server) perAccountOrGlobalSyncMessageVersions(accountId string) grpc.SyncMessageVersion {
	if version, ok := s.config.PerAccountHighestSupportedSyncMessageVersion[accountId]; ok {
		return grpc.SyncMessageVersionFromConfig(&version)
	}
	return grpc.SyncMessageVersionFromConfig(s.config.HighestSupportedSyncMessageVersion)
}

// GetDeviceAuthorizationFlow returns a device authorization flow information
// This is used for initiating an Oauth 2 device authorization grant flow
// which will be used by our clients to Login
func (s *Server) GetDeviceAuthorizationFlow(ctx context.Context, req *proto.EncryptedMessage) (*proto.EncryptedMessage, error) {
	log.WithContext(ctx).Tracef("GetDeviceAuthorizationFlow request for pubKey: %s", req.WgPubKey)

	peerKey, err := wgtypes.ParseKey(req.GetWgPubKey())
	if err != nil {
		errMSG := fmt.Sprintf("error while parsing peer's Wireguard public key %s on GetDeviceAuthorizationFlow request.", req.WgPubKey)
		log.WithContext(ctx).Warn(errMSG)
		return nil, status.Error(codes.InvalidArgument, errMSG)
	}

	key, err := s.secretsManager.GetWGKey()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to get server key")
	}

	err = encryption.DecryptMessage(peerKey, key, req.Body, &proto.DeviceAuthorizationFlowRequest{})
	if err != nil {
		errMSG := fmt.Sprintf("error while decrypting peer's message with Wireguard public key %s.", req.WgPubKey)
		log.WithContext(ctx).Warn(errMSG)
		return nil, status.Error(codes.InvalidArgument, errMSG)
	}

	var flowInfoResp *proto.DeviceAuthorizationFlow

	// Use embedded IdP configuration if available
	if s.oAuthConfigProvider != nil {
		flowInfoResp = &proto.DeviceAuthorizationFlow{
			Provider: proto.DeviceAuthorizationFlow_HOSTED,
			ProviderConfig: &proto.ProviderConfig{
				ClientID:           s.oAuthConfigProvider.GetCLIClientID(),
				Audience:           s.oAuthConfigProvider.GetCLIClientID(),
				DeviceAuthEndpoint: s.oAuthConfigProvider.GetDeviceAuthEndpoint(),
				TokenEndpoint:      s.oAuthConfigProvider.GetTokenEndpoint(),
				Scope:              s.oAuthConfigProvider.GetDefaultScopes(),
			},
		}
	} else {
		if s.config.DeviceAuthorizationFlow == nil || s.config.DeviceAuthorizationFlow.Provider == string(nbconfig.NONE) {
			return nil, status.Error(codes.NotFound, "no device authorization flow information available")
		}

		provider, ok := proto.DeviceAuthorizationFlowProvider_value[strings.ToUpper(s.config.DeviceAuthorizationFlow.Provider)]
		if !ok {
			return nil, status.Errorf(codes.InvalidArgument, "no provider found in the protocol for %s", s.config.DeviceAuthorizationFlow.Provider)
		}

		flowInfoResp = &proto.DeviceAuthorizationFlow{
			Provider: proto.DeviceAuthorizationFlowProvider(provider),
			ProviderConfig: &proto.ProviderConfig{
				ClientID:           s.config.DeviceAuthorizationFlow.ProviderConfig.ClientID,
				ClientSecret:       s.config.DeviceAuthorizationFlow.ProviderConfig.ClientSecret, //nolint:staticcheck
				Domain:             s.config.DeviceAuthorizationFlow.ProviderConfig.Domain,
				Audience:           s.config.DeviceAuthorizationFlow.ProviderConfig.Audience,
				DeviceAuthEndpoint: s.config.DeviceAuthorizationFlow.ProviderConfig.DeviceAuthEndpoint,
				TokenEndpoint:      s.config.DeviceAuthorizationFlow.ProviderConfig.TokenEndpoint,
				Scope:              s.config.DeviceAuthorizationFlow.ProviderConfig.Scope,
				UseIDToken:         s.config.DeviceAuthorizationFlow.ProviderConfig.UseIDToken,
			},
		}
	}

	encryptedResp, err := encryption.EncryptMessage(peerKey, key, flowInfoResp)
	if err != nil {
		return nil, status.Error(codes.Internal, "failed to encrypt device authorization flow information")
	}

	return &proto.EncryptedMessage{
		WgPubKey: key.PublicKey().String(),
		Body:     encryptedResp,
	}, nil
}

// GetPKCEAuthorizationFlow returns a pkce authorization flow information
// This is used for initiating an Oauth 2 pkce authorization grant flow
// which will be used by our clients to Login
func (s *Server) GetPKCEAuthorizationFlow(ctx context.Context, req *proto.EncryptedMessage) (*proto.EncryptedMessage, error) {
	log.WithContext(ctx).Tracef("GetPKCEAuthorizationFlow request for pubKey: %s", req.WgPubKey)

	peerKey, err := wgtypes.ParseKey(req.GetWgPubKey())
	if err != nil {
		errMSG := fmt.Sprintf("error while parsing peer's Wireguard public key %s on GetPKCEAuthorizationFlow request.", req.WgPubKey)
		log.WithContext(ctx).Warn(errMSG)
		return nil, status.Error(codes.InvalidArgument, errMSG)
	}

	key, err := s.secretsManager.GetWGKey()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to get server key")
	}

	flowReq := &proto.PKCEAuthorizationFlowRequest{}
	err = encryption.DecryptMessage(peerKey, key, req.Body, flowReq)
	if err != nil {
		errMSG := fmt.Sprintf("error while decrypting peer's message with Wireguard public key %s.", req.WgPubKey)
		log.WithContext(ctx).Warn(errMSG)
		return nil, status.Error(codes.InvalidArgument, errMSG)
	}

	var initInfoFlow *proto.PKCEAuthorizationFlow

	// Use embedded IdP configuration if available
	if s.oAuthConfigProvider != nil {
		initInfoFlow = &proto.PKCEAuthorizationFlow{
			ProviderConfig: &proto.ProviderConfig{
				Audience:              s.oAuthConfigProvider.GetCLIClientID(),
				ClientID:              s.oAuthConfigProvider.GetCLIClientID(),
				TokenEndpoint:         s.oAuthConfigProvider.GetTokenEndpoint(),
				AuthorizationEndpoint: s.oAuthConfigProvider.GetAuthorizationEndpoint(),
				Scope:                 s.oAuthConfigProvider.GetDefaultScopes(),
				RedirectURLs:          s.oAuthConfigProvider.GetCLIRedirectURLs(),
				LoginFlag:             uint32(common.LoginFlagPromptLogin),
			},
		}
	} else {
		if s.config.PKCEAuthorizationFlow == nil {
			return nil, status.Error(codes.NotFound, "no pkce authorization flow information available")
		}

		initInfoFlow = &proto.PKCEAuthorizationFlow{
			ProviderConfig: &proto.ProviderConfig{
				Audience:              s.config.PKCEAuthorizationFlow.ProviderConfig.Audience,
				ClientID:              s.config.PKCEAuthorizationFlow.ProviderConfig.ClientID,
				ClientSecret:          s.config.PKCEAuthorizationFlow.ProviderConfig.ClientSecret, //nolint:staticcheck
				TokenEndpoint:         s.config.PKCEAuthorizationFlow.ProviderConfig.TokenEndpoint,
				AuthorizationEndpoint: s.config.PKCEAuthorizationFlow.ProviderConfig.AuthorizationEndpoint,
				Scope:                 s.config.PKCEAuthorizationFlow.ProviderConfig.Scope,
				RedirectURLs:          s.config.PKCEAuthorizationFlow.ProviderConfig.RedirectURLs,
				UseIDToken:            s.config.PKCEAuthorizationFlow.ProviderConfig.UseIDToken,
				DisablePromptLogin:    s.config.PKCEAuthorizationFlow.ProviderConfig.DisablePromptLogin,
				LoginFlag:             uint32(s.config.PKCEAuthorizationFlow.ProviderConfig.LoginFlag),
			},
		}
	}

	s.applyAccountLoginSettings(ctx, peerKey.String(), initInfoFlow)
	flowInfoResp := s.integratedPeerValidator.ValidateFlowResponse(ctx, peerKey.String(), initInfoFlow)
	applySessionExtendFlowPolicy(flowInfoResp, flowReq.GetSessionExtend())

	encryptedResp, err := encryption.EncryptMessage(peerKey, key, flowInfoResp)
	if err != nil {
		return nil, status.Error(codes.Internal, "failed to encrypt pkce authorization flow information")
	}

	return &proto.EncryptedMessage{
		WgPubKey: key.PublicKey().String(),
		Body:     encryptedResp,
	}, nil
}

// applyAccountLoginSettings sets the login options the peer's account configures. A peer
// that is not registered yet has no account, so its first login uses
// NB_NEW_PEER_LOGIN_SELECT_ACCOUNT. A lookup failure is logged and keeps the provider
// defaults, since the peer may be registered: it can still log in.
func (s *Server) applyAccountLoginSettings(ctx context.Context, peerKey string, flow *proto.PKCEAuthorizationFlow) {
	cfg := flow.GetProviderConfig()
	if cfg == nil {
		return
	}

	accountID, err := s.accountManager.GetStore().GetAccountIDByPeerPubKey(ctx, peerKey)
	if err != nil {
		if errStatus, ok := internalStatus.FromError(err); ok && errStatus.Type() == internalStatus.NotFound {
			log.WithContext(ctx).Tracef("peer is not registered, using new peer login options for pkce flow")
			cfg.SelectAccount = s.newPeerSelectAccount
			return
		}
		log.WithContext(ctx).Warnf("failed to get account of peer for pkce flow, using default login options: %v", err)
		return
	}

	settings, err := s.accountManager.GetStore().GetAccountSettings(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		log.WithContext(ctx).Warnf("failed to get settings of account %s for pkce flow, using default login options: %v", accountID, err)
		return
	}

	cfg.SelectAccount = settings.PeerLoginSelectAccountEnabled
}

// applySessionExtendFlowPolicy forces a prompt=login flow for a session extend.
//
// An extend renews the session of one specific peer, so its token has to come
// from the account that peer is registered under. A flow that does not prompt
// leaves the choice to the IdP, which answers a silent authorization from any
// session it already holds — not necessarily this peer's account when several
// are signed in, and login_hint is a suggestion the IdP may ignore. The token
// then fails the jwt.UserID == peer.UserID check in ExtendAuthSession, and the
// user is given no opportunity to pick a different account.
//
// LoginFlagPromptLogin rather than max_age=0: both re-authenticate, but with
// prompt=login the IdP honours login_hint and offers the peer's own account,
// whereas max_age=0 leaves the user to find it among every account signed in.
//
// DisablePromptLogin is left alone. It is set for IdPs that break on
// prompt=login — Authentik triggers a double authentication, and social logins
// fail outright — so overriding it would trade a recoverable session extend for
// a login that cannot complete at all. Those deployments keep the silent flow
// and, with several accounts signed in, an extend answered from the wrong one
// still fails the user match.
//
// SelectAccount is left alone too: the account picker lets the user choose the
// peer's account, and clients that honour it send no login_hint with it. LoginFlag
// stays the fallback for clients that do not know SelectAccount.
//
// Called after ValidateFlowResponse so that a per-peer override cannot reinstate
// the silent flow for an extend.
func applySessionExtendFlowPolicy(flow *proto.PKCEAuthorizationFlow, sessionExtend bool) {
	if !sessionExtend {
		return
	}
	cfg := flow.GetProviderConfig()
	if cfg == nil || cfg.GetDisablePromptLogin() {
		return
	}
	cfg.LoginFlag = uint32(common.LoginFlagPromptLogin)
}

// SyncMeta endpoint is used to synchronize peer's system metadata and notifies the connected,
// peer's under the same account of any updates.
func (s *Server) SyncMeta(ctx context.Context, req *proto.EncryptedMessage) (*proto.Empty, error) {
	realIP := getRealIP(ctx)
	log.WithContext(ctx).Debugf("Sync meta request from peer [%s] [%s]", req.WgPubKey, realIP.String())

	syncMetaReq := &proto.SyncMetaRequest{}
	peerKey, err := s.parseRequest(ctx, req, syncMetaReq)
	if err != nil {
		return nil, err
	}

	if syncMetaReq.GetMeta() == nil {
		msg := status.Errorf(codes.FailedPrecondition,
			"peer system meta has to be provided on sync. Peer %s, remote addr %s", peerKey.String(), realIP)
		log.WithContext(ctx).Warn(msg)
		return nil, msg
	}

	peerMeta := extractPeerMeta(ctx, syncMetaReq.GetMeta())
	peerMeta.Certificates = s.verifiedCertificates(ctx, peerKey, syncMetaReq.GetMeta().GetCertificateProofs())

	accountID, err := s.accountManager.GetStore().GetAccountIDByPeerPubKey(ctx, peerKey.String())
	if err != nil {
		return nil, mapError(ctx, err)
	}

	peer, peerNotValid, requiresPeerUpdate, metaDiff, err := s.accountManager.SyncPeer(ctx, types.PeerSync{WireGuardPubKey: peerKey.String(), Meta: peerMeta, RealIP: realIP, UpdateAccountPeers: true}, accountID)
	if err != nil {
		return nil, mapError(ctx, err)
	}

	peer, nmapData, postureChecks, _, err := s.networkMapController.GetValidatedPeerWithNetworkMapData(ctx, false, accountID, peer)
	if err != nil {
		return nil, mapError(ctx, err)
	}

	affectedPeersHelper := affectedpeers.NewAffectedPeersHelper(ctx, s.accountManager.GetStore(), accountID)
	affectedPeerIDs := affectedPeersHelper.SyncPeerAffectedPeers(peer.ID, nmapData, peerNotValid, requiresPeerUpdate, &metaDiff, postureChecks)
	if len(affectedPeerIDs) > 0 {
		if err = s.networkMapController.OnPeersUpdated(ctx, accountID, []string{peer.ID}, affectedPeerIDs); err != nil {
			log.WithContext(ctx).Debugf("notify network map controller of peer update %s: %v", peerKey.String(), err)
			return nil, mapError(ctx, err)
		}
	}

	return &proto.Empty{}, nil
}

func (s *Server) Logout(ctx context.Context, req *proto.EncryptedMessage) (*proto.Empty, error) {
	log.WithContext(ctx).Debugf("Logout request from peer [%s]", req.WgPubKey)
	start := time.Now()

	empty := &proto.Empty{}
	peerKey, err := s.parseRequest(ctx, req, empty)
	if err != nil {
		return nil, err
	}

	peer, err := s.accountManager.GetStore().GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, peerKey.String())
	if err != nil {
		log.WithContext(ctx).Debugf("peer %s is not registered for logout", peerKey.String())
		// TODO: consider idempotency
		return nil, mapError(ctx, err)
	}

	//nolint:staticcheck
	ctx = context.WithValue(ctx, nbContext.PeerIDKey, peer.ID)
	//nolint:staticcheck
	ctx = context.WithValue(ctx, nbContext.AccountIDKey, peer.AccountID)

	userID := peer.UserID
	if userID == "" {
		userID = activity.SystemInitiator
	}

	allowed, ctx, err := s.permissionsManager.ValidateUserPermissions(ctx, peer.AccountID, userID, modules.Peers, operations.Delete)
	if err != nil {
		return nil, mapError(ctx, internalStatus.NewPermissionValidationError(err))
	}
	if !allowed {
		return nil, mapError(ctx, internalStatus.NewPermissionDeniedError())
	}

	if err = s.accountManager.DeletePeer(ctx, peer.AccountID, peer.ID, userID); err != nil {
		log.WithContext(ctx).Errorf("failed to logout peer %s: %v", peerKey.String(), err)
		return nil, mapError(ctx, err)
	}

	log.WithContext(ctx).Debugf("peer %s logged out successfully after %s", peerKey.String(), time.Since(start))

	return &proto.Empty{}, nil
}

// toProtocolChecks converts posture checks to protocol checks.
func toProtocolChecks(ctx context.Context, postureChecks []*nmdata.PostureChecks) []*proto.Checks {
	protoChecks := make([]*proto.Checks, 0, len(postureChecks))
	for _, postureCheck := range postureChecks {
		check := toProtocolCheck(postureCheck)
		if check != nil {
			protoChecks = append(protoChecks, check)
		}
	}

	return protoChecks
}

// toProtocolCheck converts posture checks to a proto.Checks.
func toProtocolCheck(postureCheck *nmdata.PostureChecks) *proto.Checks {
	protoCheck := &proto.Checks{}

	if check := postureCheck.Checks.ProcessCheck; check != nil {
		for _, process := range check.Processes {
			if process.LinuxPath != "" {
				protoCheck.Files = append(protoCheck.Files, process.LinuxPath)
			}
			if process.MacPath != "" {
				protoCheck.Files = append(protoCheck.Files, process.MacPath)
			}
			if process.WindowsPath != "" {
				protoCheck.Files = append(protoCheck.Files, process.WindowsPath)
			}
		}
	}

	if check := postureCheck.Checks.CertificateCheck; check != nil {
		protoCheck.CertificateChallenge = &proto.CertificateChallenge{CaCertificates: check.CACertificates}
	}

	if len(protoCheck.Files) == 0 && protoCheck.CertificateChallenge == nil {
		return nil
	}

	return protoCheck
}
