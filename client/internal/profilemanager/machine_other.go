//go:build !windows

package profilemanager

import "os"

// checkMachineFile accepts every file: the machine tunnel runs on Windows only.
func checkMachineFile(*os.File) error { return nil }
