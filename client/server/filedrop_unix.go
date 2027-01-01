//go:build !windows

package server

import (
	"errors"
	"os"
	"os/user"
	"strconv"
	"syscall"

	"github.com/netbirdio/netbird/client/internal/ipcauth"
)

func checkDirOwnership(caller ipcauth.Identity, _ string, info os.FileInfo) (string, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("cannot determine destination ownership")
	}
	if caller.UID != 0 && stat.Uid != caller.UID {
		return "", errors.New("destination is not owned by the caller")
	}
	return strconv.FormatUint(uint64(stat.Uid), 10), nil
}

func destinationOwner(u *user.User) string {
	return u.Uid
}
