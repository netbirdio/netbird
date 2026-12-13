//go:build linux && !android

package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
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

// systemdUserAvailable reports whether the user's systemd manager can be
// reached: the tools exist and its bus socket is in the user's runtime dir.
func systemdUserAvailable(uid uint32) bool {
	if _, err := os.Stat(systemdRunPath); err != nil {
		return false
	}
	if _, err := os.Stat(systemctlPath); err != nil {
		return false
	}
	_, err := os.Stat(runtimeDirFor(uid) + "/systemd/private")
	return err == nil
}

// stopAgentUnit stops the agent's unit as its user and waits up to
// unitStopTimeout for it to stop, so a successful stop leaves no portal
// session behind. systemd-run exiting does not stop a unit that outlives its
// client.
func stopAgentUnit(unit string, cred *syscall.Credential, env []string) {
	ctx, cancel := context.WithTimeout(context.Background(), unitStopTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, systemctlPath, "--user", "stop", unit)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	cmd.Dir = "/"
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	switch {
	case err == nil:
	case unitNotLoaded(err):
		log.Debugf("VNC agent unit %s already gone", unit)
	default:
		log.Warnf("failed to stop VNC agent unit %s: %v: %s", unit, err, out)
	}
}

// unitNotLoaded reports whether err is systemctl exiting because the unit it
// was asked about is not loaded.
func unitNotLoaded(err error) bool {
	var exitErr *exec.ExitError
	return errors.As(err, &exitErr) && exitErr.ExitCode() == systemctlUnitNotLoaded
}
