//go:build !darwin || ios

package server

import "context"

// ServeMainThread waits for ctx to end. Only macOS has work that must run on
// the process's main thread.
func ServeMainThread(ctx context.Context) {
	<-ctx.Done()
}
