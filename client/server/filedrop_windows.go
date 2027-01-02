package server

import (
	"errors"
	"os"
	"os/user"

	"github.com/netbirdio/netbird/client/internal/filedrop"
	"github.com/netbirdio/netbird/client/internal/ipcauth"
)

func checkDirOwnership(caller ipcauth.Identity, dir string, _ os.FileInfo) (string, error) {
	owner, err := filedrop.DestinationOwnerFor(dir, caller.SID, caller.IsPrivileged())
	if errors.Is(err, filedrop.ErrUntrustedDestination) {
		return "", errors.New("destination is not owned by the caller")
	}
	return owner, err
}

func destinationOwner(u *user.User) string {
	return u.Uid
}
