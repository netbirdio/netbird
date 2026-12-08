//go:build (linux && !android) || freebsd

package dns

// newDefaultHostManager returns the manager used when no system DNS manager
// matched: plain resolv.conf file management.
func newDefaultHostManager(string) (restoreHostManager, error) {
	return newFileConfigurator()
}
