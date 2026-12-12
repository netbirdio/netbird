//go:build freebsd

package internal

// vncNeedsServiceMode reports whether capture runs in a per-session agent.
// FreeBSD has no agent: the server captures in-process.
func vncNeedsServiceMode() bool {
	return false
}
