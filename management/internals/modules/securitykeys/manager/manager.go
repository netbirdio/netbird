package manager

import (
	"cmp"
	"context"
	"crypto/sha256"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/rs/xid"
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	"github.com/netbirdio/netbird/management/internals/modules/securitykeys"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/affectedpeers"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/securitykey"
	"github.com/netbirdio/netbird/shared/management/securitykey/keyproof"
	"github.com/netbirdio/netbird/shared/management/status"
)

const (
	sweepBatchSize = 500
	maxNameLength  = 255
	maxKeysPerUser = 10

	relyingPartyName = "NetBird"
)

// verifier is the part of securitykey.Verifier that registers credentials.
type verifier interface {
	RegistrationChallenge(accountID, userID, rpID string, now time.Time) []byte
	VerifyRegistration(reg securitykey.Registration, accountID, userID string, now time.Time) (*securitykey.Credential, error)
}

type managerImpl struct {
	conn                 *db.Conn
	repo                 securitykeys.Repository
	store                store.Store
	accountManager       account.Manager
	networkMapController network_map.Controller
	verifier             verifier
	updatePeers          func(ctx context.Context, accountID string, peerIDs []string)

	sweepMu     sync.Mutex
	sweepCancel context.CancelFunc
}

// NewManager returns the security key manager. Transactions run on conn, which must be the
// connection repo is bound to. verifier must share its secret across management instances.
func NewManager(conn *db.Conn, repo securitykeys.Repository, store store.Store, accountManager account.Manager, networkMapController network_map.Controller, verifier *securitykey.Verifier) securitykeys.Manager {
	m := &managerImpl{
		conn:                 conn,
		repo:                 repo,
		store:                store,
		accountManager:       accountManager,
		networkMapController: networkMapController,
		verifier:             verifier,
	}
	m.updatePeers = m.pushNetworkMaps
	return m
}

func (m *managerImpl) ListKeys(ctx context.Context, accountID, userID string) ([]*securitykeys.UserSecurityKey, error) {
	if _, err := m.validateUser(ctx, accountID, userID); err != nil {
		return nil, err
	}

	keys, err := m.repo.ListKeysByUser(ctx, db.LockingStrengthNone, accountID, userID)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return keys, nil
	}

	proofs, err := m.userProofs(ctx, accountID, userID)
	if err != nil {
		return nil, err
	}
	lastProven := make(map[string]time.Time, len(proofs))
	for _, proof := range proofs {
		if proof.ProvenAt.After(lastProven[proof.KeyID]) {
			lastProven[proof.KeyID] = proof.ProvenAt
		}
	}
	for _, key := range keys {
		if t, ok := lastProven[key.ID]; ok {
			key.LastProvenAt = &t
		}
	}
	return keys, nil
}

func (m *managerImpl) RegistrationOptions(ctx context.Context, accountID, userID, rpID string) (*securitykeys.RegistrationOptions, error) {
	if rpID == "" {
		return nil, status.Errorf(status.InvalidArgument, "relying party ID is required")
	}
	user, err := m.validateUser(ctx, accountID, userID)
	if err != nil {
		return nil, err
	}
	keys, err := m.repo.ListKeysByUser(ctx, db.LockingStrengthNone, accountID, userID)
	if err != nil {
		return nil, err
	}
	credentialIDs := make([][]byte, 0, len(keys))
	for _, key := range keys {
		credentialIDs = append(credentialIDs, key.CredentialID)
	}

	return &securitykeys.RegistrationOptions{
		Challenge:          m.verifier.RegistrationChallenge(accountID, userID, rpID, time.Now()),
		RPID:               rpID,
		RPName:             relyingPartyName,
		UserHandle:         userHandle(accountID, userID),
		UserName:           cmp.Or(user.Email, user.Name, userID),
		UserDisplayName:    cmp.Or(user.Name, user.Email, userID),
		Algorithms:         slices.Clone(securitykey.Algorithms),
		ExcludeCredentials: credentialIDs,
		Timeout:            securitykey.RegistrationWindow,
	}, nil
}

// userHandle is the WebAuthn user handle of the user: a hash, because a handle holds at
// most 64 bytes and user IDs from external identity providers can be longer.
func userHandle(accountID, userID string) []byte {
	h := sha256.Sum256([]byte(accountID + "/" + userID))
	return h[:]
}

func (m *managerImpl) RegisterKey(ctx context.Context, accountID, initiatorUserID, userID, name string, reg securitykey.Registration, approved bool) (*securitykeys.UserSecurityKey, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, status.Errorf(status.InvalidArgument, "security key name is required")
	}
	if utf8.RuneCountInString(name) > maxNameLength {
		return nil, status.Errorf(status.InvalidArgument, "security key name must be at most %d characters", maxNameLength)
	}
	if _, err := m.validateUser(ctx, accountID, userID); err != nil {
		return nil, err
	}
	credential, err := m.verifier.VerifyRegistration(reg, accountID, userID, time.Now())
	if err != nil {
		return nil, status.Errorf(status.InvalidArgument, "security key registration rejected: %v", err)
	}

	key := &securitykeys.UserSecurityKey{
		ID:           xid.New().String(),
		AccountID:    accountID,
		UserID:       userID,
		CredentialID: credential.ID,
		PublicKey:    credential.PublicKey,
		RPID:         credential.RPID,
		AAGUID:       credential.AAGUID,
		SignCount:    int64(credential.SignCount),
		Name:         name,
		Approved:     approved,
		CreatedBy:    initiatorUserID,
		CreatedAt:    time.Now().UTC(),
	}
	err = m.conn.RunInTx(ctx, func(tx *db.Tx) error {
		repo := m.repo.WithTx(tx)
		_, err := repo.GetKeyByCredentialID(ctx, db.LockingStrengthUpdate, accountID, key.CredentialID)
		if err == nil {
			return status.Errorf(status.AlreadyExists, "security key is already registered in this account")
		}
		if s, ok := status.FromError(err); !ok || s.Type() != status.NotFound {
			return err
		}
		keys, err := repo.ListKeysByUser(ctx, db.LockingStrengthUpdate, accountID, userID)
		if err != nil {
			return err
		}
		if len(keys) >= maxKeysPerUser {
			return status.Errorf(status.PreconditionFailed, "a user can have at most %d security keys, delete one first", maxKeysPerUser)
		}
		return repo.CreateKey(ctx, key)
	})
	if err != nil {
		return nil, err
	}

	m.accountManager.StoreEvent(ctx, initiatorUserID, userID, accountID, activity.UserSecurityKeyRegistered, keyEventMeta(key))
	if key.Approved {
		m.updateUserPeers(ctx, accountID, userID)
	}
	return key, nil
}

func (m *managerImpl) ApproveKey(ctx context.Context, accountID, initiatorUserID, userID, keyID string) (*securitykeys.UserSecurityKey, error) {
	var key *securitykeys.UserSecurityKey
	var approved bool
	err := m.conn.RunInTx(ctx, func(tx *db.Tx) error {
		repo := m.repo.WithTx(tx)
		var err error
		key, err = findKey(ctx, repo, db.LockingStrengthUpdate, accountID, userID, keyID)
		if err != nil || key.Approved {
			return err
		}
		approved = true
		key.Approved, key.ApprovedBy = true, initiatorUserID
		return repo.ApproveKey(ctx, accountID, keyID, initiatorUserID)
	})
	if err != nil {
		return nil, err
	}

	if approved {
		m.accountManager.StoreEvent(ctx, initiatorUserID, userID, accountID, activity.SecurityKeyApproved, keyEventMeta(key))
		m.updateUserPeers(ctx, accountID, userID)
	}
	return key, nil
}

func (m *managerImpl) DeleteKey(ctx context.Context, accountID, initiatorUserID, userID, keyID string) error {
	var key *securitykeys.UserSecurityKey
	err := m.conn.RunInTx(ctx, func(tx *db.Tx) error {
		repo := m.repo.WithTx(tx)
		var err error
		key, err = findKey(ctx, repo, db.LockingStrengthUpdate, accountID, userID, keyID)
		if err != nil {
			return err
		}
		if err := repo.DeleteKey(ctx, accountID, userID, keyID); err != nil {
			return err
		}
		return repo.DeleteProofsByKey(ctx, accountID, keyID)
	})
	if err != nil {
		return err
	}

	m.accountManager.StoreEvent(ctx, initiatorUserID, userID, accountID, activity.UserSecurityKeyRemoved, keyEventMeta(key))
	if key.Approved {
		m.updateUserPeers(ctx, accountID, userID)
	}
	return nil
}

func (m *managerImpl) PeerCredentials(ctx context.Context, accountID, peerID string) ([]*securitykeys.UserSecurityKey, error) {
	peer, err := m.store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peerID)
	if err != nil {
		return nil, err
	}
	return m.approvedKeys(ctx, m.repo, db.LockingStrengthNone, accountID, peer.UserID)
}

func (m *managerImpl) SelfManagementEnabled(ctx context.Context, accountID string) (bool, error) {
	settings, err := m.store.GetAccountSettings(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return false, err
	}
	return settings.SecurityKeySelfManagementEnabled, nil
}

func (m *managerImpl) RecordProofs(ctx context.Context, accountID, peerID string, proven []securitykeys.Proven) error {
	peer, err := m.store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peerID)
	if err != nil {
		return err
	}

	now := time.Now()
	ttl := keyproof.ProofTTL()
	var changed []string
	err = m.conn.RunInTx(ctx, func(tx *db.Tx) error {
		repo := m.repo.WithTx(tx)
		// Locking the keys before any proof serializes the proofs of one user.
		keys, err := m.approvedKeys(ctx, repo, db.LockingStrengthUpdate, accountID, peer.UserID)
		if err != nil {
			return err
		}
		accepted, err := acceptProofs(ctx, repo, accountID, peerID, keys, proven)
		if err != nil {
			return err
		}
		proofs, keyIDs := newPeerProofs(accountID, peerID, accepted)

		moved, err := repo.ListProofsByKeys(ctx, db.LockingStrengthUpdate, accountID, keyIDs)
		if err != nil {
			return err
		}
		others := slices.DeleteFunc(proofPeerIDs(moved), func(id string) bool { return id == peerID })
		stored, err := repo.ListProofsByPeers(ctx, db.LockingStrengthUpdate, append([]string{peerID}, others...))
		if err != nil {
			return err
		}

		if err := repo.UpsertProofs(ctx, proofs); err != nil {
			return err
		}
		if err := repo.DeletePeerProofsExcept(ctx, peerID, keyIDs); err != nil {
			return err
		}
		if err := repo.DeleteKeyProofsExceptPeer(ctx, accountID, keyIDs, peerID); err != nil {
			return err
		}

		approved := make(map[string]struct{}, len(keys))
		for _, key := range keys {
			approved[key.ID] = struct{}{}
		}
		byPeer := make(map[string][]*securitykeys.PeerProof, len(others)+1)
		for _, proof := range stored {
			byPeer[proof.PeerID] = append(byPeer[proof.PeerID], proof)
		}

		before := byPeer[peerID]
		after := passes(mergeProofs(before, proofs), approved, now, ttl)
		if after != passes(before, approved, now, ttl) || after != passedUnswept(before, approved) {
			changed = append(changed, peerID)
		}
		for _, id := range others {
			remaining := slices.DeleteFunc(slices.Clone(byPeer[id]), func(proof *securitykeys.PeerProof) bool {
				return slices.Contains(keyIDs, proof.KeyID)
			})
			if passedUnswept(byPeer[id], approved) && !passes(remaining, approved, now, ttl) {
				changed = append(changed, id)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	if len(changed) > 0 {
		m.updatePeers(ctx, accountID, changed)
	}
	return nil
}

// acceptProofs returns the proofs made with one of keys whose signature counter advanced,
// and stores the new counters. A counter that stays zero belongs to an authenticator
// without one. It fails if the counters of all proven keys did not advance.
func acceptProofs(ctx context.Context, repo securitykeys.Repository, accountID, peerID string, keys []*securitykeys.UserSecurityKey, proven []securitykeys.Proven) ([]securitykeys.Proven, error) {
	counts := make(map[string]int64, len(keys))
	for _, key := range keys {
		counts[key.ID] = key.SignCount
	}

	accepted := make([]securitykeys.Proven, 0, len(proven))
	var replayed int
	for _, p := range proven {
		stored, ok := counts[p.KeyID]
		if !ok {
			continue
		}
		count := int64(p.SignCount)
		if (stored > 0 || count > 0) && count <= stored {
			log.WithContext(ctx).WithFields(log.Fields{"account_id": accountID, "peer_id": peerID, "key_id": p.KeyID}).
				Warn("security key signature counter did not increase; the key may be cloned")
			replayed++
			continue
		}
		if count != stored {
			if err := repo.UpdateSignCount(ctx, accountID, p.KeyID, count); err != nil {
				return nil, err
			}
			counts[p.KeyID] = count
		}
		accepted = append(accepted, p)
	}
	if replayed > 0 && replayed == len(proven) {
		return nil, status.Errorf(status.InvalidArgument, "security key signature counter did not increase")
	}
	return accepted, nil
}

func (m *managerImpl) StartExpirySweep(ctx context.Context) {
	m.sweepMu.Lock()
	defer m.sweepMu.Unlock()
	if m.sweepCancel != nil {
		return
	}
	ctx, m.sweepCancel = context.WithCancel(ctx)
	go m.runExpirySweep(ctx, keyproof.ProofTTL())
}

func (m *managerImpl) StopExpirySweep() {
	m.sweepMu.Lock()
	defer m.sweepMu.Unlock()
	if m.sweepCancel != nil {
		m.sweepCancel()
		m.sweepCancel = nil
	}
}

// runExpirySweep waits half a TTL after start so peers that were connected to an instance
// that went away can prove again, then marks proofs that ran out as expired.
func (m *managerImpl) runExpirySweep(ctx context.Context, ttl time.Duration) {
	grace := time.NewTimer(ttl / 2)
	defer grace.Stop()
	select {
	case <-ctx.Done():
		return
	case <-grace.C:
	}

	ticker := time.NewTicker(min(ttl/10, time.Minute))
	defer ticker.Stop()
	for {
		m.sweepExpiredProofs(ctx, time.Now(), ttl)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// sweepExpiredProofs claims every proof older than ttl that no instance has handled yet
// and pushes network maps to the peers whose passing proof just ran out.
func (m *managerImpl) sweepExpiredProofs(ctx context.Context, now time.Time, ttl time.Duration) {
	claimed := make(map[string][]*securitykeys.PeerProof)
	for more := true; more && ctx.Err() == nil; {
		more = m.claimStaleProofs(ctx, now.Add(-ttl), claimed)
	}

	ctx = context.WithoutCancel(ctx)
	for accountID, proofs := range claimed {
		peerIDs, err := m.peersWithApprovedProofs(ctx, accountID, proofs)
		if err != nil {
			log.WithContext(ctx).Errorf("security key expiry sweep for account %s, updating every claimed peer: %v", accountID, err)
			peerIDs = proofPeerIDs(proofs)
		}
		if len(peerIDs) > 0 {
			m.updatePeers(ctx, accountID, peerIDs)
		}
	}
}

// claimStaleProofs claims one batch of proofs older than provenBefore into claimed by account
// and reports whether another batch may follow. A failure ends the run; the next tick retries.
func (m *managerImpl) claimStaleProofs(ctx context.Context, provenBefore time.Time, claimed map[string][]*securitykeys.PeerProof) bool {
	stale, err := m.repo.ListStaleProofs(ctx, db.LockingStrengthNone, provenBefore, sweepBatchSize)
	if err != nil {
		log.WithContext(ctx).Errorf("security key expiry sweep: %v", err)
		return false
	}
	for _, proof := range stale {
		ok, err := m.repo.ClaimStaleProof(ctx, proof)
		if err != nil {
			log.WithContext(ctx).Errorf("security key expiry sweep: %v", err)
			return false
		}
		if ok {
			claimed[proof.AccountID] = append(claimed[proof.AccountID], proof)
		}
	}
	return len(stale) == sweepBatchSize
}

// peersWithApprovedProofs returns the peers among proofs whose proven key is an approved key of the peer's user.
func (m *managerImpl) peersWithApprovedProofs(ctx context.Context, accountID string, proofs []*securitykeys.PeerProof) ([]string, error) {
	peers, err := m.store.GetPeersByIDs(ctx, store.LockingStrengthNone, accountID, proofPeerIDs(proofs))
	if err != nil {
		return nil, err
	}
	keys, err := m.repo.ListKeysByAccount(ctx, db.LockingStrengthNone, accountID)
	if err != nil {
		return nil, err
	}
	type userKey struct {
		userID string
		keyID  string
	}
	approved := make(map[userKey]struct{}, len(keys))
	for _, key := range keys {
		if key.Approved {
			approved[userKey{key.UserID, key.ID}] = struct{}{}
		}
	}

	matching := make([]*securitykeys.PeerProof, 0, len(proofs))
	for _, proof := range proofs {
		peer, ok := peers[proof.PeerID]
		if !ok || peer.UserID == "" {
			continue
		}
		if _, ok := approved[userKey{peer.UserID, proof.KeyID}]; ok {
			matching = append(matching, proof)
		}
	}
	return proofPeerIDs(matching), nil
}

func (m *managerImpl) validateUser(ctx context.Context, accountID, userID string) (*types.User, error) {
	user, err := m.store.GetUserByUserID(ctx, store.LockingStrengthNone, userID)
	if err != nil {
		return nil, err
	}
	if user.AccountID != accountID {
		return nil, status.NewUserNotFoundError(userID)
	}
	return user, nil
}

func (m *managerImpl) userProofs(ctx context.Context, accountID, userID string) ([]*securitykeys.PeerProof, error) {
	peerIDs, err := m.userPeerIDs(ctx, accountID, userID)
	if err != nil {
		return nil, err
	}
	return m.repo.ListProofsByPeers(ctx, db.LockingStrengthNone, peerIDs)
}

func (m *managerImpl) userPeerIDs(ctx context.Context, accountID, userID string) ([]string, error) {
	peers, err := m.store.GetUserPeers(ctx, store.LockingStrengthNone, accountID, userID)
	if err != nil {
		return nil, err
	}
	peerIDs := make([]string, 0, len(peers))
	for _, peer := range peers {
		peerIDs = append(peerIDs, peer.ID)
	}
	return peerIDs, nil
}

// updateUserPeers pushes network maps to all of the user's peers, whose result may change
// with the user's approved keys.
func (m *managerImpl) updateUserPeers(ctx context.Context, accountID, userID string) {
	ctx = context.WithoutCancel(ctx)
	peerIDs, err := m.userPeerIDs(ctx, accountID, userID)
	if err != nil {
		log.WithContext(ctx).Errorf("load peers of user %s after a security key change: %v", userID, err)
		return
	}
	if len(peerIDs) > 0 {
		m.updatePeers(ctx, accountID, peerIDs)
	}
}

// approvedKeys returns the approved keys of the user, none for an empty userID.
func (m *managerImpl) approvedKeys(ctx context.Context, repo securitykeys.Repository, lockStrength db.LockingStrength, accountID, userID string) ([]*securitykeys.UserSecurityKey, error) {
	if userID == "" {
		return nil, nil
	}
	keys, err := repo.ListKeysByUser(ctx, lockStrength, accountID, userID)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(keys, func(key *securitykeys.UserSecurityKey) bool { return !key.Approved }), nil
}

func findKey(ctx context.Context, repo securitykeys.Repository, lockStrength db.LockingStrength, accountID, userID, keyID string) (*securitykeys.UserSecurityKey, error) {
	keys, err := repo.ListKeysByUser(ctx, lockStrength, accountID, userID)
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		if key.ID == keyID {
			return key, nil
		}
	}
	return nil, status.Errorf(status.NotFound, "security key %s not found", keyID)
}

// pushNetworkMaps bumps the account network serial, so a read replica serves the changed
// proof state, and sends fresh network maps to the peers and every peer whose map they appear in.
// If those cannot be determined, every peer of the account is updated.
func (m *managerImpl) pushNetworkMaps(ctx context.Context, accountID string, peerIDs []string) {
	ctx = context.WithoutCancel(ctx)
	if err := m.store.IncrementNetworkSerial(ctx, accountID); err != nil {
		log.WithContext(ctx).Errorf("failed to increment the network serial after a security key change in account %s: %v", accountID, err)
	}

	change := affectedpeers.Change{ChangedPeerIDs: peerIDs}
	snap, err := affectedpeers.Load(ctx, m.store, accountID, change)
	if err != nil {
		log.WithContext(ctx).Errorf("load affected peers after a security key change in account %s, updating all peers: %v", accountID, err)
		reason := types.UpdateReason{Resource: types.UpdateResourcePeer, Operation: types.UpdateOperationUpdate}
		if err := m.networkMapController.BufferUpdateAccountPeers(ctx, accountID, reason); err != nil {
			log.WithContext(ctx).Errorf("update all peers after a security key change in account %s: %v", accountID, err)
		}
		return
	}
	affected := snap.Expand(ctx, accountID, change)
	if len(affected) == 0 {
		affected = peerIDs
	}
	if err := m.networkMapController.OnPeersUpdated(ctx, accountID, peerIDs, affected); err != nil {
		log.WithContext(ctx).Errorf("failed to update peers after a security key change in account %s: %v", accountID, err)
	}
}

// newPeerProofs turns verified proofs into rows, keeping the latest proof per key, and
// returns the keys proven.
func newPeerProofs(accountID, peerID string, proven []securitykeys.Proven) ([]*securitykeys.PeerProof, []string) {
	byKey := make(map[string]*securitykeys.PeerProof, len(proven))
	keyIDs := make([]string, 0, len(proven))
	for _, p := range proven {
		provenAt := p.ProvenAt.UTC()
		if existing, ok := byKey[p.KeyID]; ok {
			if provenAt.After(existing.ProvenAt) {
				existing.ProvenAt = provenAt
			}
			continue
		}
		byKey[p.KeyID] = &securitykeys.PeerProof{PeerID: peerID, KeyID: p.KeyID, AccountID: accountID, ProvenAt: provenAt}
		keyIDs = append(keyIDs, p.KeyID)
	}
	proofs := make([]*securitykeys.PeerProof, 0, len(keyIDs))
	for _, keyID := range keyIDs {
		proofs = append(proofs, byKey[keyID])
	}
	return proofs, keyIDs
}

// mergeProofs returns the rows a peer holds after proofs replaced stored.
func mergeProofs(stored, proofs []*securitykeys.PeerProof) []*securitykeys.PeerProof {
	previous := make(map[string]time.Time, len(stored))
	for _, proof := range stored {
		previous[proof.KeyID] = proof.ProvenAt
	}
	merged := make([]*securitykeys.PeerProof, 0, len(proofs))
	for _, proof := range proofs {
		next := *proof
		if t, ok := previous[proof.KeyID]; ok && t.After(next.ProvenAt) {
			next.ProvenAt = t
		}
		merged = append(merged, &next)
	}
	return merged
}

// passes reports whether any proof is a valid proof of an approved key.
func passes(proofs []*securitykeys.PeerProof, approved map[string]struct{}, now time.Time, ttl time.Duration) bool {
	for _, proof := range proofs {
		if _, ok := approved[proof.KeyID]; ok && proofValid(proof, now, ttl) {
			return true
		}
	}
	return false
}

// passedUnswept reports whether the peer's last published state can be passing: an approved
// key whose proof the expiry sweep has not handled yet, however old.
func passedUnswept(proofs []*securitykeys.PeerProof, approved map[string]struct{}) bool {
	for _, proof := range proofs {
		if _, ok := approved[proof.KeyID]; ok && !proof.Expired {
			return true
		}
	}
	return false
}

// proofPeerIDs returns the distinct peers of proofs.
func proofPeerIDs(proofs []*securitykeys.PeerProof) []string {
	seen := make(map[string]struct{}, len(proofs))
	peerIDs := make([]string, 0, len(proofs))
	for _, proof := range proofs {
		if _, ok := seen[proof.PeerID]; ok {
			continue
		}
		seen[proof.PeerID] = struct{}{}
		peerIDs = append(peerIDs, proof.PeerID)
	}
	return peerIDs
}

func proofValid(proof *securitykeys.PeerProof, now time.Time, ttl time.Duration) bool {
	return !proof.Expired && now.Sub(proof.ProvenAt) <= ttl
}

func keyEventMeta(key *securitykeys.UserSecurityKey) map[string]any {
	return map[string]any{"key_id": key.ID, "name": key.Name}
}
