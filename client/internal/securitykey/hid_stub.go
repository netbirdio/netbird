//go:build (!linux && !windows && !darwin) || android || ios

package securitykey

func enumerate() ([]deviceInfo, error) {
	return nil, ErrUnsupported
}

func openDevice(string) (hidDevice, error) {
	return nil, ErrUnsupported
}
