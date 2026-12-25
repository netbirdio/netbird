//go:build darwin && !ios

package cmd

import "runtime"

// Keep the main goroutine on the process's main thread, so the vnc-agent can
// serve the macOS calls that are only allowed there (see
// vncserver.ServeMainThread).
func init() {
	runtime.LockOSThread()
}
