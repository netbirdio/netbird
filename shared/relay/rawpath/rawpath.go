package rawpath

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	"github.com/netbirdio/netbird/shared/relay/messages"
)

const (
	ProbeInterval = 5 * time.Second
	PathTimeout   = 3 * ProbeInterval

	keySize       = 32
	exporterLabel = "EXPERIMENTAL netbird relay raw path"

	labelToRelay  = "to-relay"
	labelToClient = "to-client"
	labelProbe    = "probe"
)

type Key [keySize]byte

func ExportKey(state tls.ConnectionState) (Key, error) {
	if !state.HandshakeComplete {
		return Key{}, errors.New("handshake is not complete")
	}
	material, err := state.ExportKeyingMaterial(exporterLabel, nil, keySize)
	if err != nil {
		return Key{}, fmt.Errorf("export keying material: %w", err)
	}

	var key Key
	copy(key[:], material)
	return key, nil
}

func (k Key) ToRelay(peer messages.PeerID) messages.SessionPeerID {
	return messages.SessionPeerID(k.derive(labelToRelay, peer[:])[:messages.SessionPeerIDSize])
}

func (k Key) ToClient(peer messages.PeerID) messages.SessionPeerID {
	return messages.SessionPeerID(k.derive(labelToClient, peer[:])[:messages.SessionPeerIDSize])
}

func (k Key) ProbeID() messages.RawProbeID {
	return messages.RawProbeID(k.derive(labelProbe, nil)[:messages.RawProbeIDSize])
}

func (k Key) derive(label string, data []byte) []byte {
	mac := hmac.New(sha256.New, k[:])
	mac.Write([]byte(label))
	mac.Write(data)
	return mac.Sum(nil)
}
