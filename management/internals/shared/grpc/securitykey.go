package grpc

import (
	"bytes"
	"context"
	"slices"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/netbirdio/netbird/management/internals/modules/securitykeys"
	"github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/management/securitykey"
	"github.com/netbirdio/netbird/shared/management/securitykey/keyproof"
	internalStatus "github.com/netbirdio/netbird/shared/management/status"
)

const (
	securityKeyChallengeKeyDomain = "netbird-security-key-challenge-key"
	maxSecurityKeyProofs          = 16
)

// NewSecurityKeyVerifier derives the security key challenge secret the way newCertChallenger
// derives the certificate one, under its own domain.
func NewSecurityKeyVerifier(encryptionKey string, serverKey wgtypes.Key) *securitykey.Verifier {
	return securitykey.NewVerifier(deriveChallengeSecret(securityKeyChallengeKeyDomain, encryptionKey, serverKey))
}

// SetSecurityKeysManager sets the manager that records security key proofs. It must be
// called before the server starts serving.
func (s *Server) SetSecurityKeysManager(manager securitykeys.Manager) {
	s.securityKeysManager = manager
}

// GetSecurityKeyChallenge returns the nonce the peer signs with its security keys and the
// credentials it may sign with.
func (s *Server) GetSecurityKeyChallenge(ctx context.Context, req *proto.EncryptedMessage) (*proto.EncryptedMessage, error) {
	peerKey, err := s.parseRequest(ctx, req, &proto.SecurityKeyChallengeRequest{})
	if err != nil {
		return nil, err
	}
	accountID, peer, err := s.authenticateActiveExposePeer(ctx, peerKey)
	if err != nil {
		return nil, err
	}
	if s.securityKeysManager == nil {
		return nil, status.Errorf(codes.Unimplemented, "security keys are not supported")
	}
	keys, err := s.securityKeysManager.PeerCredentials(ctx, accountID, peer.ID)
	if err != nil {
		return nil, mapError(ctx, err)
	}

	resp := &proto.SecurityKeyChallengeResponse{Nonce: s.securityKeyVerifier.Nonce(peerKey[:], time.Now())}
	for _, key := range keys {
		resp.Credentials = append(resp.Credentials, &proto.SecurityKeyCredential{Id: key.CredentialID, RpId: key.RPID})
	}
	return s.encryptResponse(peerKey, resp)
}

// ProveSecurityKeys records the security keys the peer proved present and returns how long
// the proofs stay valid.
func (s *Server) ProveSecurityKeys(ctx context.Context, req *proto.EncryptedMessage) (*proto.EncryptedMessage, error) {
	proofReq := &proto.SecurityKeyProofRequest{}
	peerKey, err := s.parseRequest(ctx, req, proofReq)
	if err != nil {
		return nil, err
	}

	if err := s.recordSecurityKeyProofs(ctx, peerKey, proofReq.GetProofs(), time.Now()); err != nil {
		return nil, err
	}

	return s.encryptResponse(peerKey, &proto.SecurityKeyProofResponse{
		Ttl: durationpb.New(keyproof.ProofTTL()),
	})
}

// recordSecurityKeyProofs verifies the proofs against peerKey and records the keys proven.
// An invalid proof is dropped without the others; a request that had proofs but none valid
// is rejected without changing anything, so a broken proof never reads as a removed key.
func (s *Server) recordSecurityKeyProofs(ctx context.Context, peerKey wgtypes.Key, proofs []*proto.SecurityKeyProof, now time.Time) error {
	if len(proofs) > maxSecurityKeyProofs {
		return status.Errorf(codes.InvalidArgument, "at most %d security key proofs are accepted", maxSecurityKeyProofs)
	}
	if s.securityKeysManager == nil {
		return status.Errorf(codes.Unimplemented, "security keys are not supported")
	}

	accountID, peer, err := s.authenticateActiveExposePeer(ctx, peerKey)
	if err != nil {
		return err
	}

	proven, err := s.verifySecurityKeyProofs(ctx, accountID, peer.ID, peerKey, proofs, now)
	if err != nil {
		return err
	}
	if len(proofs) > 0 && len(proven) == 0 {
		return status.Errorf(codes.InvalidArgument, "no valid security key proof")
	}

	if err := s.securityKeysManager.RecordProofs(ctx, accountID, peer.ID, proven); err != nil {
		if e, ok := internalStatus.FromError(err); ok && e.Type() == internalStatus.InvalidArgument {
			return status.Error(codes.InvalidArgument, e.Message)
		}
		return mapError(ctx, err)
	}
	return nil
}

// verifySecurityKeyProofs returns the proofs made with an approved credential of the peer,
// dropping the others.
func (s *Server) verifySecurityKeyProofs(ctx context.Context, accountID, peerID string, peerKey wgtypes.Key, proofs []*proto.SecurityKeyProof, now time.Time) ([]securitykeys.Proven, error) {
	proven := make([]securitykeys.Proven, 0, len(proofs))
	if len(proofs) == 0 {
		return proven, nil
	}
	keys, err := s.securityKeysManager.PeerCredentials(ctx, accountID, peerID)
	if err != nil {
		return nil, mapError(ctx, err)
	}

	for _, p := range proofs {
		i := slices.IndexFunc(keys, func(key *securitykeys.UserSecurityKey) bool {
			return bytes.Equal(key.CredentialID, p.GetCredentialId())
		})
		if i < 0 {
			log.WithContext(ctx).Warnf("dropping a security key proof of peer %s: the credential is not approved for its user", peerKey)
			continue
		}
		key := keys[i]
		provenAt, signCount, err := s.securityKeyVerifier.Verify(securitykey.Proof{
			Nonce:             p.GetNonce(),
			CredentialID:      p.GetCredentialId(),
			AuthenticatorData: p.GetAuthenticatorData(),
			Signature:         p.GetSignature(),
		}, securitykey.Credential{ID: key.CredentialID, PublicKey: key.PublicKey, RPID: key.RPID, AAGUID: key.AAGUID}, peerKey[:], now)
		if err != nil {
			log.WithContext(ctx).Warnf("dropping a security key proof of peer %s: %v", peerKey, err)
			continue
		}
		proven = append(proven, securitykeys.Proven{KeyID: key.ID, ProvenAt: provenAt, SignCount: signCount})
	}
	return proven, nil
}
