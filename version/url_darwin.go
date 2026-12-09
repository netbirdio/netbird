package version

import (
	"os"
	"path/filepath"
	"runtime"
)

const (
	urlMacIntel = "https://pkgs.netbird.io/macos/amd64"
	urlMacM1M2  = "https://pkgs.netbird.io/macos/arm64"
)

var brewPrefixes = []string{"/opt/homebrew", "/usr/local"}

// DownloadUrl return with the proper download link
func DownloadUrl() string {
	if installedWithBrew(brewPrefixes) {
		return downloadURL
	}

	switch runtime.GOARCH {
	case "amd64":
		return urlMacIntel
	case "arm64":
		return urlMacM1M2
	default:
		return downloadURL
	}
}

// installedWithBrew reports whether the netbird formula is in the Cellar of one
// of the Homebrew prefixes. The brew binary is not run: the UI's PATH does not
// include Homebrew.
func installedWithBrew(prefixes []string) bool {
	for _, prefix := range prefixes {
		if _, err := os.Stat(filepath.Join(prefix, "Cellar", "netbird")); err == nil {
			return true
		}
	}
	return false
}
