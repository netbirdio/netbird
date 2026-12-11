//go:build !linux && !darwin && !freebsd

package server

import (
	"errors"

	"github.com/netbirdio/netbird/client/internal/filedrop"
	"github.com/netbirdio/netbird/client/internal/ipcauth"
)

func receiveFileDropHandoff(ipcauth.Identity, string) ([]filedrop.Payload, error) {
	return nil, errors.New("file handoff is not supported on this platform")
}
