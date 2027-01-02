//go:build !linux && !darwin && !freebsd && !windows

package handoff

import (
	"errors"
	"io"
	"net"

	"github.com/netbirdio/netbird/client/internal/ipcauth"
)

const passesFiles = false

var errUnsupported = errors.New("file handoff is not supported on this platform")

func (*Sender) serveBatch(net.Conn, batchRequest) error {
	return errUnsupported
}

func (*session) readReply() (batchResult, error) {
	return batchResult{}, errUnsupported
}

func (*session) reader(int, int64) (io.ReadCloser, error) {
	return nil, errUnsupported
}

func listen() (net.Listener, string, func(), error) {
	return nil, "", nil, errUnsupported
}

func dial(ipcauth.Identity, string) (net.Conn, error) {
	return nil, errUnsupported
}

func peerIdentity(net.Conn) (ipcauth.Identity, error) {
	return ipcauth.Identity{}, errUnsupported
}
