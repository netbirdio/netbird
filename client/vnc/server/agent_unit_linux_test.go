//go:build linux && !android

package server

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeUserManager stands in for a user's systemd manager. Its units collect as
// soon as they stop, as CollectMode=inactive-or-failed makes them.
type fakeUserManager struct {
	mu        sync.Mutex
	reachable bool
	units     map[string]string
	calls     []string
	dialErr   error
	stopErr   error
	startErr  error
	// startState is the state a started unit reports, "active" when empty.
	startState string
	// stuck keeps stopped units active, as for an agent that will not exit.
	stuck bool
	// onStart sees the properties of each started unit while the call runs.
	onStart func(props []unitProperty)
}

func newFakeUserManager(reachable bool, units ...string) *fakeUserManager {
	f := &fakeUserManager{reachable: reachable, units: make(map[string]string)}
	for _, u := range units {
		f.units[u] = "active"
	}
	return f
}

func (f *fakeUserManager) install(t *testing.T) {
	t.Helper()
	prevDial, prevRunning := dialUserManager, userManagerRunning
	dialUserManager = func(context.Context, uint32) (userManager, error) {
		if f.dialErr != nil {
			return nil, f.dialErr
		}
		return f, nil
	}
	userManagerRunning = func(uint32) bool { return f.reachable }
	t.Cleanup(func() { dialUserManager, userManagerRunning = prevDial, prevRunning })
}

func (f *fakeUserManager) record(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fakeUserManager) StartTransientUnit(_ context.Context, name string, props []unitProperty) error {
	f.record("start " + name)
	if f.startErr != nil {
		return f.startErr
	}
	if f.onStart != nil {
		f.onStart(props)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	state := f.startState
	if state == "" {
		state = "active"
	}
	f.units[name] = state
	return nil
}

func (f *fakeUserManager) StopUnit(_ context.Context, name string) error {
	f.record("stop " + name)
	if f.stopErr != nil {
		return f.stopErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.units[name]; !ok {
		return errNoSuchUnit
	}
	if !f.stuck {
		delete(f.units, name)
	}
	return nil
}

func (f *fakeUserManager) ActiveState(_ context.Context, name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	state, ok := f.units[name]
	if !ok {
		return "", errNoSuchUnit
	}
	return state, nil
}

func (f *fakeUserManager) ListUnitsByPatterns(_ context.Context, patterns []string) ([]string, error) {
	f.record("list " + patterns[0])
	return f.matching(patterns[0]), nil
}

func (f *fakeUserManager) Close() error { return nil }

func (f *fakeUserManager) matching(pattern string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var names []string
	for name := range f.units {
		if ok, _ := path.Match(pattern, name); ok {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// changes returns the calls that list, start or stop units, in order.
func (f *fakeUserManager) changes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// loaded returns the units still loaded.
func (f *fakeUserManager) loaded() []string {
	return f.matching("*")
}

func TestAgentUnitNameFollowsTheAppNamingConvention(t *testing.T) {
	a, b := agentUnitName(), agentUnitName()
	assert.Regexp(t, `^app-io\.netbird\.vncagent@\d+-\d+\.service$`, a,
		"the portal derives the application id from app-<id>@<instance>.service")
	assert.NotEqual(t, a, b, "two agents must never share a unit name")

	matched, err := path.Match(staleAgentUnits, a)
	require.NoError(t, err)
	assert.True(t, matched, "the stale unit pattern %q must match agent unit %q", staleAgentUnits, a)
	matched, _ = path.Match(staleAgentUnits, "app-org.kde.dolphin@1.service")
	assert.False(t, matched, "the stale unit pattern must not match other applications")
}

// The properties must carry the D-Bus types systemd expects for each, or
// StartTransientUnit refuses the unit.
func TestAgentUnitPropertiesHaveSystemdTypes(t *testing.T) {
	f, err := os.Open(os.DevNull)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })

	props := agentUnitProperties([]string{"/usr/bin/netbird", "vnc-agent"}, []string{"A=1"}, f, f, f)
	got := make(map[string]string)
	for _, p := range props {
		got[p.Name] = p.Value.Signature().String()
	}
	assert.Equal(t, map[string]string{
		"Description":                  "s",
		"ExecStart":                    "a(sasb)",
		"Environment":                  "as",
		"WorkingDirectory":             "s",
		"StandardInputFileDescriptor":  "h",
		"StandardOutputFileDescriptor": "h",
		"StandardErrorFileDescriptor":  "h",
		"CollectMode":                  "s",
		"TimeoutStopUSec":              "t",
	}, got, "every property must have the type systemd declares for it")

	for _, p := range props {
		if p.Name == "ExecStart" {
			assert.Equal(t, []execCommand{{Path: "/usr/bin/netbird", Args: []string{"/usr/bin/netbird", "vnc-agent"}}},
				p.Value.Value(), "ExecStart runs argv with argv[0] as the binary")
		}
	}
}

// fdProp returns a duplicate of the descriptor the unit property name carries,
// as systemd receives its own copy.
func fdProp(t *testing.T, props []unitProperty, name string) *os.File {
	t.Helper()
	for _, p := range props {
		if p.Name != name {
			continue
		}
		fd, ok := p.Value.Value().(dbus.UnixFD)
		require.True(t, ok, "%s must be a descriptor", name)
		dup, err := syscall.Dup(int(fd))
		require.NoError(t, err)
		return os.NewFile(uintptr(dup), name)
	}
	t.Fatalf("no property %s", name)
	return nil
}

// The agent unit gets the token on stdin and a stderr that is re-logged here,
// and the returned channel reports the agent's exit once that stderr ends.
func TestStartAgentUnitWiresTheAgentsStreams(t *testing.T) {
	hook := logtest.NewGlobal()
	t.Cleanup(hook.Reset)

	f := newFakeUserManager(true)
	var stdin, stderr *os.File
	f.onStart = func(props []unitProperty) {
		stdin = fdProp(t, props, "StandardInputFileDescriptor")
		stderr = fdProp(t, props, "StandardErrorFileDescriptor")
	}
	f.install(t)

	exited, err := startAgentUnit(1000, "app-io.netbird.vncagent@1-1.service", []string{"/bin/agent"}, nil, "secret")
	require.NoError(t, err)
	require.NotNil(t, stdin)
	require.NotNil(t, stderr)

	token, err := io.ReadAll(stdin)
	require.NoError(t, err)
	assert.Equal(t, "secret\n", string(token), "the agent must read the token, then the end of stdin")
	_ = stdin.Close()

	select {
	case <-exited:
		t.Fatal("exit reported while the agent's stderr is still open")
	default:
	}
	_, err = stderr.WriteString("agent says goodbye\n")
	require.NoError(t, err)
	require.NoError(t, stderr.Close())
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the end of the agent's stderr must report its exit")
	}

	var relogged bool
	for _, e := range hook.AllEntries() {
		if e.Data["component"] == "vnc-agent" && e.Message == "agent says goodbye" {
			relogged = true
		}
	}
	assert.True(t, relogged, "the agent's stderr must be re-logged")
}

// A unit that fails right after it started is reported as a failed start.
func TestStartAgentUnitReportsAFailedUnit(t *testing.T) {
	f := newFakeUserManager(true)
	f.startState = "failed"
	f.install(t)

	_, err := startAgentUnit(1000, "app-io.netbird.vncagent@1-1.service", []string{"/bin/agent"}, nil, "secret")
	assert.ErrorContains(t, err, "did not start: failed")
}

// A unit that is not loaded has already stopped; any other failure to stop is
// reported.
func TestStopAgentUnitTreatsNotLoadedAsStopped(t *testing.T) {
	f := newFakeUserManager(true)
	f.install(t)
	assert.NoError(t, stopAgentUnit(1000, "app-io.netbird.vncagent@1-1.service"),
		"a unit that is not loaded has already stopped")

	f.units["app-io.netbird.vncagent@1-2.service"] = "active"
	f.stopErr = errors.New("access denied")
	assert.Error(t, stopAgentUnit(1000, "app-io.netbird.vncagent@1-2.service"),
		"any other failure to stop must be reported")
}

// A unit that does not stop within unitStopTimeout is reported, since its
// portal session may still be open.
func TestStopAgentUnitReportsAUnitThatStaysUp(t *testing.T) {
	if testing.Short() {
		t.Skip("waits out unitStopTimeout")
	}
	f := newFakeUserManager(true, "app-io.netbird.vncagent@1-1.service")
	f.stuck = true
	f.install(t)
	assert.ErrorContains(t, stopAgentUnit(1000, "app-io.netbird.vncagent@1-1.service"), "still active")
}

// The record of a spawned unit exists before the unit starts, so a daemon that
// crashes while the agent waits for the consent dialog still has it, and goes
// away once the unit is stopped.
func TestSpawnAgentUnitRecordsUntilStopped(t *testing.T) {
	f := newFakeUserManager(true, "app-io.netbird.vncagent@1-9.service")
	tr, last := recordingTracker()
	var recordedAtStart bool
	f.onStart = func([]unitProperty) {
		recordedAtStart = len(last().Units) == 1
	}
	f.install(t)

	agent, err := spawnAgentUnit(1000, []string{"/bin/agent"}, nil, "secret", tr)
	require.NoError(t, err)
	assert.True(t, recordedAtStart, "the unit must be recorded before it starts")
	assert.NotContains(t, f.loaded(), "app-io.netbird.vncagent@1-9.service", "a stale agent unit must be stopped first")
	require.Len(t, last().Units, 1, "the running unit must be recorded")

	agent.end()
	assert.True(t, last().Empty(), "a cleanly stopped unit must leave no record")
	assert.Empty(t, f.loaded(), "the agent unit must be stopped")
}

// A unit that could not be stopped keeps its record, so the next daemon start
// tries again.
func TestSpawnAgentUnitKeepsRecordWhenStopFails(t *testing.T) {
	f := newFakeUserManager(true)
	tr, last := recordingTracker()
	f.install(t)

	agent, err := spawnAgentUnit(1000, []string{"/bin/agent"}, nil, "secret", tr)
	require.NoError(t, err)
	f.stopErr = errors.New("access denied")
	agent.end()
	assert.Len(t, last().Units, 1, "a unit that failed to stop must stay recorded")
}
