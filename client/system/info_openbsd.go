package system

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/system/detect_cloud"
	"github.com/netbirdio/netbird/client/system/detect_platform"
	"github.com/netbirdio/netbird/version"
)

// UpdateStaticInfoAsync is a no-op on OpenBSD as there is no static info to update
func UpdateStaticInfoAsync() {
	// do nothing
}

// GetInfo retrieves and parses the system information
func GetInfo(ctx context.Context) *Info {
	out := unameOutput()
	for strings.Contains(out, "broken pipe") {
		out = unameOutput()
		time.Sleep(500 * time.Millisecond)
	}
	osStr := strings.ReplaceAll(out, "\n", "")
	osStr = strings.ReplaceAll(osStr, "\r\n", "")
	osInfo := strings.Split(osStr, " ")

	env := Environment{
		Cloud:    detect_cloud.Detect(ctx),
		Platform: detect_platform.Detect(ctx),
	}

	systemHostname, _ := os.Hostname()

	addrs, err := networkAddresses()
	if err != nil {
		log.Warnf("failed to discover network addresses: %s", err)
	}

	kernelVersion := ""
	if len(osInfo) > 1 {
		kernelVersion = osInfo[1]
	}

	return &Info{
		GoOS:             runtime.GOOS,
		Kernel:           osInfo[0],
		Platform:         runtime.GOARCH,
		OS:               osInfo[0],
		OSVersion:        kernelVersion,
		Hostname:         extractDeviceName(ctx, systemHostname),
		CPUs:             runtime.NumCPU(),
		NetbirdVersion:   version.NetbirdVersion(),
		UIVersion:        extractUserAgent(ctx),
		KernelVersion:    kernelVersion,
		NetworkAddresses: addrs,
		Environment:      env,
	}
}

func unameOutput() string {
	// OpenBSD's uname has no -i flag; -sr yields "OpenBSD <release>"
	cmd := exec.Command("uname", "-sr")
	cmd.Stdin = strings.NewReader("some input")
	var out bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		log.Warnf("getInfo: %s", err)
	}

	return out.String()
}
