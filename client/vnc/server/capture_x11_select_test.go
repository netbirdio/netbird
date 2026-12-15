//go:build (linux && !android) || freebsd

package server

import (
	"context"
	"errors"
	"os"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPickXorgCandidate covers which X server a service-mode capturer attaches
// to when several are running. Picking the wrong one shows a remote user
// another local user's screen and delivers their input to it, so the active VT
// wins whenever it is known and an unresolvable choice is refused outright.
func TestPickXorgCandidate(t *testing.T) {
	tests := []struct {
		name        string
		candidates  []xorgCandidate
		activeVT    int
		want        string
		wantOutcome x11Detection
	}{
		{
			name:        "no X server found",
			wantOutcome: x11NotFound,
		},
		{
			// The console is on tty2 and the only X server serves tty9, so it
			// belongs to another seat. Being the sole candidate does not make
			// it the right one to hand a remote user.
			name:        "a lone server on an inactive VT is refused",
			candidates:  []xorgCandidate{{display: ":3", vt: 9}},
			activeVT:    2,
			wantOutcome: x11Ambiguous,
		},
		{
			name:        "a lone VT-less server is used when the active VT matches nothing",
			candidates:  []xorgCandidate{{display: ":3", vt: -1}},
			activeVT:    2,
			want:        ":3",
			wantOutcome: x11Detected,
		},
		{
			// No active-VT signal at all, so a single server is the host's only
			// one and there is no other seat it could belong to.
			name:        "a lone server is used when the active VT is unknown",
			candidates:  []xorgCandidate{{display: ":3", vt: 9}},
			activeVT:    -1,
			want:        ":3",
			wantOutcome: x11Detected,
		},
		{
			name: "active VT wins over the lower display number",
			candidates: []xorgCandidate{
				{display: ":0", vt: 2},
				{display: ":1", vt: 7},
			},
			activeVT:    7,
			want:        ":1",
			wantOutcome: x11Detected,
		},
		{
			name: "several servers on other VTs are refused, not guessed at",
			candidates: []xorgCandidate{
				{display: ":0", vt: 2},
				{display: ":1", vt: 3},
			},
			activeVT:    7,
			wantOutcome: x11Ambiguous,
		},
		{
			name: "unknown active VT does not license a guess between seats",
			candidates: []xorgCandidate{
				{display: ":0", vt: 2},
				{display: ":1", vt: 3},
			},
			activeVT:    -1,
			wantOutcome: x11Ambiguous,
		},
		{
			name: "a VT-less server is preferred over one on an inactive VT",
			candidates: []xorgCandidate{
				{display: ":0", vt: 2},
				{display: ":99", vt: -1},
			},
			activeVT:    7,
			want:        ":99",
			wantOutcome: x11Detected,
		},
		{
			name: "display numbers compare numerically, not lexically",
			candidates: []xorgCandidate{
				{display: ":10", vt: -1},
				{display: ":2", vt: -1},
			},
			activeVT:    -1,
			want:        ":2",
			wantOutcome: x11Detected,
		},
		{
			name: "an unparseable display is only picked when it is alone",
			candidates: []xorgCandidate{
				{display: ":bogus", vt: -1},
				{display: ":4", vt: -1},
			},
			activeVT:    -1,
			want:        ":4",
			wantOutcome: x11Detected,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, outcome := pickXorgCandidate(tc.candidates, tc.activeVT)
			require.Equal(t, tc.wantOutcome, outcome)
			if tc.wantOutcome != x11Detected {
				assert.Empty(t, got.display, "a refused choice must not leak a display")
				return
			}
			assert.Equal(t, tc.want, got.display)
		})
	}
}

// TestParseXorgVT confirms the bare "vt7" token X servers carry in argv is the
// one read, and that nothing else in the command line is mistaken for it.
func TestParseXorgVT(t *testing.T) {
	assert.Equal(t, 7, parseXorgVT([]string{"/usr/lib/Xorg", ":0", "-auth", "/run/x.auth", "vt7", "-novtswitch"}))
	assert.Equal(t, -1, parseXorgVT([]string{"/usr/bin/Xvfb", ":99", "-screen", "0", "1920x1080x24"}))
	assert.Equal(t, -1, parseXorgVT([]string{"/usr/lib/Xorg", ":0", "vtconsole"}))
}

// TestDescribeActiveVT keeps "we could not read the active VT" legible in the
// log line, rather than printing a -1 that reads like a real terminal.
func TestDescribeActiveVT(t *testing.T) {
	assert.Equal(t, "unknown", describeActiveVT(-1))
	assert.Equal(t, "unknown", describeActiveVT(0))
	assert.Equal(t, "tty7", describeActiveVT(7))
}

// TestFindXorgAuth covers picking the -auth file of the X server for one
// display out of the process list. Another server's cookie fails the
// connection, so only a server for the requested display may supply it.
func TestFindXorgAuth(t *testing.T) {
	procs := []runningProcess{
		{pid: 1, args: []string{"/sbin/init", "splash"}},
		{pid: 2, args: []string{"/usr/lib/xorg/Xorg", ":0", "-auth", "/run/user/1000/gdm/Xauthority", "vt2"}},
		{pid: 3, args: []string{"/usr/bin/Xorg", "-nolisten", "tcp", "-auth", "/var/run/sddm/xauth_b", ":1", "vt7"}},
		{pid: 4, args: []string{"/usr/bin/Xvfb", ":99", "-screen", "0", "1280x800x24"}},
		{pid: 5, args: []string{"/usr/bin/bash", "-c", "echo :2 -auth /tmp/decoy"}},
		{pid: 6, args: []string{"/usr/bin/xterm", "-display", ":2", "-auth", "/tmp/decoy"}},
		{pid: 7, args: []string{"/usr/bin/Xorg", ":3", "-auth", "/home/jo doe/.serverauth 3", "vt3"}},
	}

	tests := []struct {
		name    string
		display string
		want    string
	}{
		{name: "server on :0", display: ":0", want: "/run/user/1000/gdm/Xauthority"},
		{name: "display after -auth", display: ":1", want: "/var/run/sddm/xauth_b"},
		{name: "server without -auth", display: ":99", want: ""},
		{name: "no server for the display, X clients do not count", display: ":2", want: ""},
		{name: "display prefix does not match", display: ":10", want: ""},
		{name: "auth path with spaces stays whole", display: ":3", want: "/home/jo doe/.serverauth 3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setProcessList(t, procs, nil)
			assert.Equal(t, tt.want, findXorgAuth(tt.display), "auth file for %s", tt.display)
		})
	}

	t.Run("listing error yields nothing", func(t *testing.T) {
		setProcessList(t, procs, errors.New("boom"))
		assert.Equal(t, "", findXorgAuth(":0"), "a failed scan must not guess")
	})

	t.Run("scan is bounded by a deadline", func(t *testing.T) {
		var hasDeadline bool
		orig := listProcesses
		t.Cleanup(func() { listProcesses = orig })
		listProcesses = func(ctx context.Context) ([]runningProcess, error) {
			_, hasDeadline = ctx.Deadline()
			return nil, nil
		}
		findXorgAuth(":0")
		assert.True(t, hasDeadline, "process scan context must carry a deadline")
	})
}

func setProcessList(t *testing.T, procs []runningProcess, err error) {
	t.Helper()
	orig := listProcesses
	t.Cleanup(func() { listProcesses = orig })
	listProcesses = func(context.Context) ([]runningProcess, error) {
		return procs, err
	}
}

// TestListProcessesWithArgs runs the real lister and expects to find the test
// binary itself.
func TestListProcessesWithArgs(t *testing.T) {
	procs, err := listProcessesWithArgs(context.Background())
	require.NoError(t, err)
	require.NotEmpty(t, procs, "at least this process is running")
	found := false
	for _, p := range procs {
		if int(p.pid) == os.Getpid() {
			found = true
			assert.NotEmpty(t, p.args, "own argv must be readable")
		}
	}
	assert.True(t, found, "own pid must be listed")
}

// TestDetectX11FromProcUsesProcessList checks that the Linux detection reads
// X servers from the process lister and exports the chosen display and its
// auth file, and that a failed listing finds nothing instead of guessing.
func TestDetectX11FromProcUsesProcessList(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the process-list detection only runs on Linux")
	}
	t.Setenv(envDisplay, "")
	t.Setenv(envXAuthority, "")

	setProcessList(t, []runningProcess{
		{pid: 10, args: []string{"/usr/bin/bash", "-c", "Xorg :0"}},
		{pid: 11, args: []string{"/usr/bin/Xvfb", ":7", "-auth", "/run/xvfb.auth"}},
	}, nil)
	require.Equal(t, x11Detected, detectX11FromProc(), "a lone X server must be found")
	assert.Equal(t, ":7", os.Getenv(envDisplay), "DISPLAY comes from the listed server")
	assert.Equal(t, "/run/xvfb.auth", os.Getenv(envXAuthority), "XAUTHORITY comes from its -auth argument")

	setProcessList(t, nil, errors.New("boom"))
	assert.Equal(t, x11NotFound, detectX11FromProc(), "a failed listing must not attach")
}
