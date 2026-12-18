//go:build !windows

package server

import "context"

// newConsoleObserver returns nil: session isolation is Windows-only for now.
func newConsoleObserver() consoleObserver {
	return nil
}

func newSessionNotifier(context.Context) <-chan struct{} {
	return nil
}
