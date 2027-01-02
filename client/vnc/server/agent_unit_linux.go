//go:build linux && !android

package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/hashicorp/go-multierror"
	log "github.com/sirupsen/logrus"

	nberrors "github.com/netbirdio/netbird/client/errors"
)

const (
	// AgentAppID is the desktop application id the agent runs under. The
	// desktop portal reads it from the unit name and looks up the matching
	// <id>.desktop entry for the name it shows in consent dialogs.
	AgentAppID = "io.netbird.vncagent"

	// unitStopTimeout bounds stopping units, from the stop request until they
	// are gone, and unitStartTimeout starting one until it is active.
	unitStopTimeout  = 5 * time.Second
	unitStartTimeout = 5 * time.Second
	// unitKillTimeout is how long systemd waits for the agent to exit after
	// SIGTERM before it sends SIGKILL, kept inside unitStopTimeout so a stop
	// completes within it.
	unitKillTimeout = 3 * time.Second
	// unitPollInterval paces the polls for a unit's state.
	unitPollInterval = 50 * time.Millisecond

	// staleAgentUnits matches every agent unit of a user. The manager runs one
	// agent at a time and stops its own before spawning, so any unit it matches
	// is one nothing serves anymore.
	staleAgentUnits = "app-" + AgentAppID + "@*.service"
)

var (
	unitCounter atomic.Uint64

	// userManagerRunning reports whether a uid's systemd manager runs. Tests
	// replace it.
	userManagerRunning = userManagerSocketExists
)

// execCommand is one ExecStart entry, (sasb): the binary, its argv, and whether
// a failure is ignored.
type execCommand struct {
	Path          string
	Args          []string
	IgnoreFailure bool
}

// agentUnitName returns a unit name in the app-<id>@<instance>.service form of
// the XDG systemd application naming convention. The instance keeps a
// replacement agent from colliding with a unit that is still being collected.
func agentUnitName() string {
	return fmt.Sprintf("app-%s@%d-%d.service", AgentAppID, os.Getpid(), unitCounter.Add(1))
}

// agentUnitProperties are the properties of the transient unit that runs the
// agent: the ones systemd-run --pipe --collect sets, with stdin, stdout and
// stderr on the given descriptors, plus a working directory and a kill timeout
// that keeps a stop within unitStopTimeout. The environment is set explicitly
// because the user manager's own does not necessarily carry the session's.
func agentUnitProperties(argv, env []string, stdin, stdout, stderr *os.File) []unitProperty {
	prop := func(name string, value any) unitProperty {
		return unitProperty{Name: name, Value: dbus.MakeVariant(value)}
	}
	return []unitProperty{
		prop("Description", "NetBird VNC agent"),
		prop("ExecStart", []execCommand{{Path: argv[0], Args: argv}}),
		prop("Environment", env),
		prop("WorkingDirectory", "/"),
		prop("StandardInputFileDescriptor", dbus.UnixFD(stdin.Fd())),
		prop("StandardOutputFileDescriptor", dbus.UnixFD(stdout.Fd())),
		prop("StandardErrorFileDescriptor", dbus.UnixFD(stderr.Fd())),
		prop("CollectMode", "inactive-or-failed"),
		prop("TimeoutStopUSec", uint64(unitKillTimeout.Microseconds())),
	}
}

// startAgentUnit runs argv in the transient user unit named unit of uid's systemd
// manager, with env as its environment, token on its stdin and its stderr
// re-logged through this process. It returns once the unit is active. The
// returned channel closes once the agent's stderr reaches its end, which is
// when the agent and everything it started have exited.
func startAgentUnit(uid uint32, unit string, argv, env []string, token string) (chan struct{}, error) {
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("stdin pipe: %w", err)
	}
	defer stdinR.Close()
	// The token fits the pipe buffer, so it is written before the agent runs.
	_, err = stdinW.WriteString(token + "\n")
	if closeErr := stdinW.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return nil, fmt.Errorf("write token: %w", err)
	}
	stdout, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", os.DevNull, err)
	}
	defer stdout.Close()
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("stderr pipe: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), unitStartTimeout)
	defer cancel()
	mgr, err := dialUserManager(ctx, uid)
	if err != nil {
		_ = stderrR.Close()
		_ = stderrW.Close()
		return nil, err
	}
	defer closeUserManager(mgr)

	err = mgr.StartTransientUnit(ctx, unit, agentUnitProperties(argv, env, stdinR, stdout, stderrW))
	// The manager holds its own copies of the descriptors once the call
	// returned; this one must go, or stderr never reaches its end.
	_ = stderrW.Close()
	if err != nil {
		_ = stderrR.Close()
		return nil, err
	}
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		relogAgentStream(stderrR)
		_ = stderrR.Close()
	}()
	if err := waitUnitActive(ctx, mgr, unit); err != nil {
		// No exit handle is returned, so nothing waits for the relay: end it
		// here rather than leave it blocked on a unit that keeps stderr open.
		_ = stderrR.Close()
		return nil, err
	}
	return exited, nil
}

// waitUnitActive polls unit until it is active, and fails when it ends up
// inactive, failed or collected instead, or ctx is done.
func waitUnitActive(ctx context.Context, mgr userManager, unit string) error {
	for {
		state, err := mgr.ActiveState(ctx, unit)
		switch {
		case errors.Is(err, errNoSuchUnit):
			return fmt.Errorf("unit %s exited right after it started", unit)
		case err != nil:
			return err
		case state == "active":
			return nil
		case state == "inactive" || state == "failed":
			return fmt.Errorf("unit %s did not start: %s", unit, state)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("unit %s still %s: %w", unit, state, ctx.Err())
		case <-time.After(unitPollInterval):
		}
	}
}

// userManagerSocketExists reports whether uid's systemd manager runs, by its
// private socket in the user's runtime dir. The runtime dir goes away when the
// user's last session ends, and the manager with it.
func userManagerSocketExists(uid uint32) bool {
	_, err := os.Stat(userManagerSocket(uid))
	return err == nil
}

// stopAgentUnit stops the unit named unit of uid's user manager and waits up to
// unitStopTimeout for it to be gone, so a successful stop leaves no portal
// session behind. A unit that is not loaded anymore has already stopped and
// counts as success.
func stopAgentUnit(uid uint32, unit string) error {
	return stopAgentUnits(uid, unit)
}

// stopAgentUnits stops units as stopAgentUnit does, all within one
// unitStopTimeout.
func stopAgentUnits(uid uint32, units ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), unitStopTimeout)
	defer cancel()
	mgr, err := dialUserManager(ctx, uid)
	if err != nil {
		return err
	}
	defer closeUserManager(mgr)

	var merr *multierror.Error
	var stopping []string
	for _, unit := range units {
		err := mgr.StopUnit(ctx, unit)
		switch {
		case errors.Is(err, errNoSuchUnit):
			log.Debugf("VNC agent unit %s already gone", unit)
		case err != nil:
			merr = multierror.Append(merr, err)
		default:
			stopping = append(stopping, unit)
		}
	}
	for _, unit := range stopping {
		if err := waitUnitStopped(ctx, mgr, unit); err != nil {
			merr = multierror.Append(merr, err)
		}
	}
	return nberrors.FormatErrorOrNil(merr)
}

// waitUnitStopped polls unit until it is inactive, failed or collected, or
// ctx is done.
func waitUnitStopped(ctx context.Context, mgr userManager, unit string) error {
	for {
		state, err := mgr.ActiveState(ctx, unit)
		switch {
		case errors.Is(err, errNoSuchUnit):
			return nil
		case err != nil:
			return err
		case state == "inactive" || state == "failed":
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("unit %s still %s: %w", unit, state, ctx.Err())
		case <-time.After(unitPollInterval):
		}
	}
}

// stopStaleAgentUnits stops every agent unit of uid's user manager.
func stopStaleAgentUnits(uid uint32) error {
	units, err := listAgentUnits(uid)
	if err != nil {
		return err
	}
	if len(units) == 0 {
		return nil
	}
	return stopAgentUnits(uid, units...)
}

// listAgentUnits returns the agent units uid's user manager has loaded, in any
// state.
func listAgentUnits(uid uint32) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), unitStopTimeout)
	defer cancel()
	mgr, err := dialUserManager(ctx, uid)
	if err != nil {
		return nil, err
	}
	defer closeUserManager(mgr)
	return mgr.ListUnitsByPatterns(ctx, []string{staleAgentUnits})
}

func closeUserManager(mgr userManager) {
	if err := mgr.Close(); err != nil {
		log.Debugf("close user manager connection: %v", err)
	}
}
