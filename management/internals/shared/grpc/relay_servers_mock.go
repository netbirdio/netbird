package grpc

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/peerauth"
)

// envMockRelayServersFile names a JSON file with the relay groups sent to every peer that gets
// an auth token. Development only: it stands in for the account relay configuration until
// Management stores it.
//
// Example:
//
//	{
//	  "relay": {"servers": [
//	    {"id": "eu", "stunPort": 3478, "urls": [{"url": "rels://eu1.example.com:443", "priority": 1}]},
//	    {"id": "us", "urls": [{"url": "rels://us1.example.com:443"}]}
//	  ]},
//	  "signingKeyFiles": {"eu": "/keys/eu.pem"}
//	}
//
// relay is a RelayConfig in protojson form. A group listed in signingKeyFiles gets a token
// signed with that Ed25519 key (PEM PKCS#8, as Management's own), so a Relay started with only
// the matching public key accepts it; the public key is logged. A group with neither a key
// file nor a token gets the peer's auth token. The file is read on every config the peer
// receives, so edits apply at the next Login, Sync or token refresh.
const envMockRelayServersFile = "NB_MOCK_RELAY_SERVERS_FILE"

// mockGroupTokenTTL outlives the refresh interval of any local setup: Management resends the
// config, with fresh tokens, at 3/4 of the relay credentials TTL.
const mockGroupTokenTTL = 24 * time.Hour

type mockRelayServersFile struct {
	Relay           json.RawMessage   `json:"relay"`
	SigningKeyFiles map[string]string `json:"signingKeyFiles"`
}

func applyMockRelayServers(cfg *proto.NetbirdConfig, authToken []byte, keys PeerAuthKeys) {
	path := os.Getenv(envMockRelayServersFile)
	if path == "" {
		return
	}

	data, err := os.ReadFile(path)
	if err != nil {
		log.Warnf("read %s: %v", envMockRelayServersFile, err)
		return
	}
	var file mockRelayServersFile
	if err := json.Unmarshal(data, &file); err != nil {
		log.Warnf("parse %s: %v", envMockRelayServersFile, err)
		return
	}
	mock := &proto.RelayConfig{}
	if err := protojson.Unmarshal(file.Relay, mock); err != nil {
		log.Warnf("parse %s relay: %v", envMockRelayServersFile, err)
		return
	}

	for _, srv := range mock.GetServers() {
		srv.Token = mockGroupToken(srv, file.SigningKeyFiles[srv.GetId()], authToken, keys)
	}
	if cfg.Relay == nil {
		cfg.Relay = &proto.RelayConfig{}
	}
	cfg.Relay.Servers = mock.GetServers()
}

func mockGroupToken(srv *proto.RelayServer, keyFile string, authToken []byte, keys PeerAuthKeys) []byte {
	if keyFile == "" {
		if len(srv.GetToken()) > 0 {
			return srv.GetToken()
		}
		return authToken
	}

	signingKey, err := peerauth.LoadSigningKeyFile(keyFile)
	if err != nil {
		log.Warnf("relay group %q: %v", srv.GetId(), err)
		return nil
	}
	pub := signingKey.Public().(ed25519.PublicKey)
	log.Debugf("relay group %q signs with key id %d, public key %s",
		srv.GetId(), peerauth.Ed25519KeyID(pub), base64.StdEncoding.EncodeToString(pub))

	issuer := &peerAuthIssuer{signingKey: signingKey, ttl: mockGroupTokenTTL}
	token, err := issuer.issue(keys)
	if err != nil {
		log.Warnf("relay group %q: issue token: %v", srv.GetId(), err)
		return nil
	}
	return token
}
