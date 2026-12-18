//go:build !windows

package userfilter

type unsupportedManager struct{}

// New returns a manager that cannot filter on this platform.
func New() Manager {
	return unsupportedManager{}
}

func (unsupportedManager) Apply(string, string) error {
	return ErrUnsupported
}

func (unsupportedManager) Remove() error {
	return nil
}
