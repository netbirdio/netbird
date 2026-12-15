package grpc

import (
	"os"

	log "github.com/sirupsen/logrus"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/netbirdio/netbird/shared/management/proto"
)

// envMockRelayServersFile names a JSON file holding a RelayConfig in protojson form, whose
// servers are sent to every peer that gets an auth token. Development only: it stands in for
// the account relay configuration until Management stores it.
//
// Example:
//
//	{"servers": [
//	  {"id": "eu", "stunPort": 3478, "urls": [{"url": "rels://eu1.example.com:443", "priority": 1}]},
//	  {"id": "us", "urls": [{"url": "rels://us1.example.com:443"}]}
//	]}
//
// A group without a token gets the peer's auth token. The file is read on every config the
// peer receives, so edits apply at the next Login, Sync or token refresh.
const envMockRelayServersFile = "NB_MOCK_RELAY_SERVERS_FILE"

func applyMockRelayServers(cfg *proto.NetbirdConfig, authToken []byte) {
	path := os.Getenv(envMockRelayServersFile)
	if path == "" {
		return
	}

	data, err := os.ReadFile(path)
	if err != nil {
		log.Warnf("read %s: %v", envMockRelayServersFile, err)
		return
	}
	mock := &proto.RelayConfig{}
	if err := protojson.Unmarshal(data, mock); err != nil {
		log.Warnf("parse %s: %v", envMockRelayServersFile, err)
		return
	}

	for _, srv := range mock.GetServers() {
		if len(srv.GetToken()) == 0 {
			srv.Token = authToken
		}
	}
	if cfg.Relay == nil {
		cfg.Relay = &proto.RelayConfig{}
	}
	cfg.Relay.Servers = mock.GetServers()
}
