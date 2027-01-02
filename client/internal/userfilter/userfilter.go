// Package userfilter restricts traffic on the NetBird interface to the
// processes of one Windows account and the built-in service accounts.
//
// The Windows implementation uses WFP filters in a dynamic session, so the
// kernel drops them when the daemon exits. On other platforms New returns a
// manager whose Apply reports ErrUnsupported.
package userfilter

import "errors"

// ErrInterfaceNotFound is returned by Apply when the interface does not exist
// yet, so no traffic can use it.
var ErrInterfaceNotFound = errors.New("interface not found")

// ErrUnsupported is returned by Apply on platforms without a filter.
var ErrUnsupported = errors.New("per-account interface filter not supported on this platform")

// Manager installs and removes the per-account filter. Its methods are safe
// for concurrent use.
type Manager interface {
	// Apply allows traffic on the interface named ifaceName, in both
	// directions, only for processes running as ownerSID or as SYSTEM,
	// LocalService or NetworkService, and blocks it for every other account.
	// A call with the arguments already in force, on the same interface
	// instance, changes nothing. Otherwise the new filter is installed before
	// the old one is removed. On error the previous filter, if any, stays.
	Apply(ifaceName, ownerSID string) error
	// Remove drops the filter. It is a no-op when none is installed.
	Remove() error
}
