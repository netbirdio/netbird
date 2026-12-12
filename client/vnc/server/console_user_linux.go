//go:build linux && !android

package server

import "context"

// interactiveUserError returns nil when a person is logged into the local
// graphical console. With nobody there is no one to show an approval prompt to,
// so callers can decline without waiting on the broker. Any error, including
// errNoConsoleUser, is treated as a decline.
func interactiveUserError() error {
	_, err := activeGraphicalSession(context.Background())
	return err
}
