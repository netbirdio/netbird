package server

import (
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// peerKeyEncodedLen is the length of a 32-byte key in padded standard base64.
const peerKeyEncodedLen = 44

// peerKeyWhitespace holds characters base64.StdEncoding silently skips, so they
// must be refused before decoding to keep a key to a single accepted spelling.
const peerKeyWhitespace = " \t\r\n\v\f"

var errInvalidPeerKey = status.Error(codes.InvalidArgument, "invalid peer key")

// validatePeerKey refuses anything but a 44-character standard base64 encoding of
// a 32-byte public key. Peer keys name dispatcher subjects, so they are checked
// before any publish or subscribe.
func validatePeerKey(key string) error {
	if len(key) != peerKeyEncodedLen || strings.ContainsAny(key, peerKeyWhitespace) {
		return errInvalidPeerKey
	}
	if _, err := wgtypes.ParseKey(key); err != nil {
		return errInvalidPeerKey
	}
	return nil
}
