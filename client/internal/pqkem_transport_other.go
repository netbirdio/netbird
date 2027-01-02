//go:build !windows

package internal

// isAddrNotAvailable is Windows-specific; other platforms do not hit the transient
// bind race.
func isAddrNotAvailable(error) bool { return false }
