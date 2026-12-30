//go:build !windows

package logonwatch

import "fmt"

func NewDetector() (detector, error) {
	return nil, fmt.Errorf("logon detection not supported on this platform")
}
