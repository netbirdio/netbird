//go:build linux && !android

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	// AgentAppID is the desktop application id the agent runs under. The
	// desktop portal reads it from the unit name and looks up the matching
	// <id>.desktop entry for the name it shows in consent dialogs.
	AgentAppID = "io.netbird.vncagent"

	unitStopTimeout = 5 * time.Second

	// staleAgentUnits matches every agent unit of a user. The manager runs one
	// agent at a time and stops its own before spawning, so any unit it matches
	// is one nothing serves anymore.
	staleAgentUnits = "app-" + AgentAppID + "@*.service"

	// systemctlUnitNotLoaded is the exit status systemctl reports when a named
	// unit is not loaded, which for a transient unit started with --collect
	// means it has already stopped and been garbage collected.
	systemctlUnitNotLoaded = 5
)

var (
	systemdRunPath = "/usr/bin/systemd-run"
	systemctlPath  = "/usr/bin/systemctl"

	unitCounter atomic.Uint64

	// userSystemctl runs systemctl against a user's manager,
	// userManagerRunning reports whether that manager runs, and
	// systemctlInstalled whether systemctl exists. Tests replace them.
	userSystemctl      = runUserSystemctl
	userManagerRunning = userManagerSocketExists
	systemctlInstalled = func() bool { return fileExists(systemctlPath) }
)

// agentUnitName returns a unit name in the app-<id>@<instance>.service form of
// the XDG systemd application naming convention. The instance keeps a
// replacement agent from colliding with a unit that is still being collected.
func agentUnitName() string {
	return fmt.Sprintf("app-%s@%d-%d.service", AgentAppID, os.Getpid(), unitCounter.Add(1))
}

// agentUnitArgs is the systemd-run command line that runs the agent in a
// transient user unit with stdin, stdout and stderr connected to the caller.
// The environment is set explicitly on the unit because the user manager's
// own does not necessarily carry the session's.
func agentUnitArgs(unit string, env []string, exe string, agentArgs []string) []string {
	args := []string{"--user", "--quiet", "--collect", "--pipe", "--unit=" + unit}
	for _, e := range env {
		args = append(args, "--setenv="+e)
	}
	args = append(args, "--", exe)
	return append(args, agentArgs...)
}

// systemdUserAvailable reports whether an agent can be started in a unit of
// the user's systemd manager: the tools exist and the manager runs.
func systemdUserAvailable(uid uint32) bool {
	return fileExists(systemdRunPath) && systemctlInstalled() && userManagerRunning(uid)
}

// userManagerSocketExists reports whether uid's systemd manager runs, by its
// private socket in the user's runtime dir. The runtime dir goes away when the
// user's last session ends, and the manager with it.
func userManagerSocketExists(uid uint32) bool {
	return fileExists(runtimeDirFor(uid) + "/systemd/private")
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// stopAgentUnit stops the units matching unit, a name or a glob pattern, as
// their user and waits up to unitStopTimeout for them to stop, so a successful
// stop leaves no portal session behind. systemd-run exiting does not stop a
// unit that outlives its client. A unit that is not loaded anymore has already
// stopped and counts as success.
func stopAgentUnit(unit string, cred *syscall.Credential, env []string) error {
	return stopAgentUnits(cred, env, unit)
}

// stopAgentUnits stops units, names or glob patterns, as stopAgentUnit does.
func stopAgentUnits(cred *syscall.Credential, env []string, units ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), unitStopTimeout)
	defer cancel()
	out, err := userSystemctl(ctx, cred, env, append([]string{"stop"}, units...)...)
	switch {
	case err == nil:
		return nil
	case unitNotLoaded(err):
		log.Debugf("VNC agent units %v already gone", units)
		return nil
	default:
		return fmt.Errorf("stop units %v: %w: %s", units, err, bytes.TrimSpace(out))
	}
}

// listAgentUnits returns the agent units the user's manager has loaded, in
// any state.
func listAgentUnits(cred *syscall.Credential, env []string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), unitStopTimeout)
	defer cancel()
	out, err := userSystemctl(ctx, cred, env, "list-units", "--all", "--plain", "--no-legend", "--full", staleAgentUnits)
	if err != nil {
		return nil, fmt.Errorf("list units: %w: %s", err, bytes.TrimSpace(out))
	}
	return parseAgentUnits(out), nil
}

// parseAgentUnits extracts the agent unit names from systemctl list-units
// output. Each line starts with the unit name, which some systemd versions
// precede with a status marker for a failed unit.
func parseAgentUnits(out []byte) []string {
	var units []string
	for _, line := range strings.Split(string(out), "\n") {
		for _, field := range strings.Fields(line) {
			if ok, _ := path.Match(staleAgentUnits, field); ok {
				units = append(units, field)
				break
			}
		}
	}
	return units
}

// runUserSystemctl runs systemctl --user with args as the user cred names,
// with env as its whole environment, and returns its combined output.
func runUserSystemctl(ctx context.Context, cred *syscall.Credential, env []string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, systemctlPath, append([]string{"--user"}, args...)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	cmd.Dir = "/"
	cmd.Env = env
	return cmd.CombinedOutput()
}

// unitNotLoaded reports whether err is systemctl exiting because the unit it
// was asked about is not loaded.
func unitNotLoaded(err error) bool {
	var exitErr *exec.ExitError
	return errors.As(err, &exitErr) && exitErr.ExitCode() == systemctlUnitNotLoaded
}
