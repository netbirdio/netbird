//go:build !windows

package profilemanager

import "os"

// checkIdentityFile accepts every file: the machine tunnel runs on Windows only.
func checkIdentityFile(*os.File) error { return nil }
