package server

import (
	"os"
	"os/user"

	"github.com/netbirdio/netbird/client/internal/ipcauth"
)

func checkDirOwnership(ipcauth.Identity, string, os.FileInfo) (string, error) {
	return "", nil
}

func destinationOwner(*user.User) string {
	return ""
}
