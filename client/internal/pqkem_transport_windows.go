//go:build windows

package internal

import (
	"errors"

	"golang.org/x/sys/windows"
)

// isAddrNotAvailable reports whether err is Windows' "address not available" error,
// returned while a freshly created interface address is not bindable yet.
func isAddrNotAvailable(err error) bool {
	return errors.Is(err, windows.WSAEADDRNOTAVAIL)
}
