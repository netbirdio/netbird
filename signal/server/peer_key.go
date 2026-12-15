package server

import (
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// peerKeyEncodedLen is the length of a 32-byte key in padded standard base64.
const peerKeyEncodedLen = 44

// legacyHealthCheckKey is the RemoteKey clients before v0.73.0 send from
// IsHealthy. They treat any error as a Signal disconnect, so it must keep
// succeeding.
const legacyHealthCheckKey = "dummy"

var errInvalidPeerKey = status.Error(codes.InvalidArgument, "invalid peer key")

// validatePeerKey accepts only the canonical standard base64 encoding of a
// 32-byte public key. Peer keys name dispatcher subjects, so they are checked
// before any publish or subscribe. The decoder skips CR and LF and tolerates
// non-zero trailing bits; requiring the key to re-encode to the same string
// refuses those, so one key has exactly one accepted spelling.
func validatePeerKey(key string) error {
	if len(key) != peerKeyEncodedLen {
		return errInvalidPeerKey
	}
	k, err := wgtypes.ParseKey(key)
	if err != nil || k.String() != key {
		return errInvalidPeerKey
	}
	return nil
}
