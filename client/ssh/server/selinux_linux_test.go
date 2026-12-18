//go:build linux

package server

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestLookup builds a policy directory in the shape of /etc/selinux/targeted and a lookup
// whose kernel query is replaced by a fixed answer.
func newTestLookup(t *testing.T, seusers, defaultContexts string, userFiles map[string]string, reachable []string) *selinuxLookup {
	t.Helper()

	root := t.TempDir()
	policy := filepath.Join(root, "targeted")
	require.NoError(t, os.MkdirAll(filepath.Join(policy, "contexts", "users"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "config"), []byte("SELINUX=enforcing\nSELINUXTYPE=targeted\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(policy, "seusers"), []byte(seusers), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(policy, "contexts", "default_contexts"), []byte(defaultContexts), 0o644))
	for name, content := range userFiles {
		require.NoError(t, os.WriteFile(filepath.Join(policy, "contexts", "users", name), []byte(content), 0o644))
	}

	return &selinuxLookup{
		rootDir:       root,
		canTransition: transitionsTo(reachable),
	}
}

// transitionsTo is a policy that lets the sshd context change to the given contexts only,
// matched on role and type as the user and level come from the SELinux user mapping.
func transitionsTo(reachable []string) func(from, candidate string) (bool, error) {
	return func(from, candidate string) (bool, error) {
		for _, ctx := range reachable {
			if contextRoleType(ctx) == contextRoleType(candidate) {
				return true, nil
			}
		}
		return false, nil
	}
}

const testDefaultContexts = `system_r:local_login_t:s0	user_r:user_t:s0 staff_r:staff_t:s0 unconfined_r:unconfined_t:s0
system_r:sshd_t:s0		user_r:user_t:s0 staff_r:staff_t:s0 sysadm_r:sysadm_t:s0 unconfined_r:unconfined_t:s0
`

func TestDefaultContext(t *testing.T) {
	seusers := `# comment
root:unconfined_u:s0-s0:c0.c1023
selu:user_u:s0
%wheel:staff_u:s0-s0:c0.c1023
__default__:unconfined_u:s0-s0:c0.c1023
`

	tests := []struct {
		name      string
		username  string
		groups    []string
		userFiles map[string]string
		reachable []string
		want      string
		wantErr   bool
	}{
		{
			name:      "confined user gets the user domain, not an unconfined one",
			username:  "selu",
			reachable: []string{"user_u:user_r:oddjob_mkhomedir_t:s0", "user_u:user_r:user_t:s0"},
			want:      "user_u:user_r:user_t:s0",
		},
		{
			name:      "unknown user falls back to the default mapping",
			username:  "vma",
			reachable: []string{"unconfined_u:system_r:nx_server_t:s0-s0:c0.c1023", "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023"},
			want:      "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023",
		},
		{
			name:      "group mapping applies when there is no exact entry",
			username:  "alice",
			groups:    []string{"users", "wheel"},
			reachable: []string{"staff_u:staff_r:staff_t:s0-s0:c0.c1023", "staff_u:system_r:nx_server_t:s0-s0:c0.c1023"},
			want:      "staff_u:staff_r:staff_t:s0-s0:c0.c1023",
		},
		{
			name:      "per-user file preference wins over default contexts",
			username:  "selu",
			userFiles: map[string]string{"user_u": "system_r:sshd_t:s0\tuser_r:oddjob_mkhomedir_t:s0 user_r:user_t:s0\n"},
			reachable: []string{"user_u:user_r:user_t:s0", "user_u:user_r:oddjob_mkhomedir_t:s0"},
			want:      "user_u:user_r:oddjob_mkhomedir_t:s0",
		},
		{
			name:      "preferences the policy does not reach are skipped",
			username:  "root",
			reachable: []string{"unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023"},
			want:      "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023",
		},
		{
			name:      "reachable contexts nobody prefers are not chosen",
			username:  "selu",
			reachable: []string{"user_u:system_r:nx_server_t:s0", "user_u:user_r:container_t:s0"},
			wantErr:   true,
		},
		{
			name:      "nothing reachable denies",
			username:  "selu",
			reachable: nil,
			wantErr:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := newTestLookup(t, seusers, testDefaultContexts, tt.userFiles, tt.reachable)
			got, err := l.defaultContext(tt.username, tt.groups)
			if tt.wantErr {
				assert.Error(t, err, "an unresolvable context must refuse the session")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// A context that sshd may enter but the helper may not must not be chosen, or the session
// would fail when the helper starts the shell.
func TestDefaultContext_HelperMustReachCandidate(t *testing.T) {
	const (
		sshd   = "system_u:system_r:sshd_t:s0"
		helper = "system_u:system_r:netbird_ssh_t:s0"
	)
	seusers := "sysadm:sysadm_u:s0\nselu:user_u:s0\n"
	contexts := `system_r:sshd_t:s0	sysadm_r:sysadm_t:s0 user_r:user_t:s0
`

	l := newTestLookup(t, seusers, contexts, nil, nil)
	l.applier = helper
	l.canTransition = func(from, candidate string) (bool, error) {
		switch from {
		case sshd:
			// The kernel only accepts a role a SELinux user may hold.
			return strings.HasPrefix(candidate, "sysadm_u:sysadm_r:") || strings.HasPrefix(candidate, "user_u:user_r:"), nil
		case helper:
			return strings.HasPrefix(candidate, "user_u:"), nil
		}
		return false, nil
	}

	got, err := l.defaultContext("selu", nil)
	require.NoError(t, err)
	assert.Equal(t, "user_u:user_r:user_t:s0", got)

	_, err = l.defaultContext("sysadm", nil)
	assert.Error(t, err, "a context the helper cannot enter must refuse the session")

	l.applier = ""
	got, err = l.defaultContext("sysadm", nil)
	require.NoError(t, err)
	assert.Equal(t, "sysadm_u:sysadm_r:sysadm_t:s0", got, "without a helper domain only the sshd check applies")
}

func TestDefaultContext_MissingSEUsers(t *testing.T) {
	l := newTestLookup(t, "", testDefaultContexts, nil, []string{"user_u:user_r:user_t:s0"})
	_, err := l.defaultContext("nobody", nil)
	assert.Error(t, err, "no seusers entry and no default entry must deny")
}

func TestPolicyType(t *testing.T) {
	root := t.TempDir()
	got, err := policyType(root)
	require.NoError(t, err)
	assert.Equal(t, "targeted", got, "a missing config defaults to targeted")

	require.NoError(t, os.WriteFile(filepath.Join(root, "config"), []byte("SELINUX=enforcing\nSELINUXTYPE = mls\n"), 0o644))
	got, err = policyType(root)
	require.NoError(t, err)
	assert.Equal(t, "mls", got)
}

// A config that exists but cannot be read must not make the lookup guess the default policy
// name. On a host with another policy type the guessed directory does not exist, which would
// read as "no policy" and start the session without a context.
func TestPolicyType_UnreadableConfigIsNotAbsentPolicy(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "mls"), 0o755))
	// A directory opens but cannot be read, which stands in for EMFILE or EACCES on the file.
	require.NoError(t, os.Mkdir(filepath.Join(root, "config"), 0o755))
	l := &selinuxLookup{rootDir: root}

	assert.True(t, l.hasPolicy(), "an unreadable config must not read as a host without policy")
	_, err := l.resolveSessionContext("vma", nil, nil, true)
	assert.Error(t, err, "an enforcing host must refuse when the policy type cannot be determined")
}

// A per-user preference file that exists but cannot be read must not fall through to the
// default contexts, which may rank a less confined context first for the same SELinux user.
func TestDefaultContext_UnreadableUserFileDenies(t *testing.T) {
	l := newTestLookup(t, "alice:staff_u:s0\n", testDefaultContexts, nil,
		[]string{"staff_u:unconfined_r:unconfined_t:s0"})
	require.NoError(t, os.Mkdir(filepath.Join(l.rootDir, "targeted", "contexts", "users", "staff_u"), 0o755))

	got, err := l.defaultContext("alice", nil)
	assert.Error(t, err, "an unreadable per-user file must refuse, got context %q", got)
}

func TestParseAccessReply(t *testing.T) {
	const transition = uint32(1) << 5

	got, err := parseAccessReply([]byte("ffffffff fffffff0 0 ffffffff 12 0"), transition)
	require.NoError(t, err)
	assert.True(t, got, "a vector with the bit set allows the permission")

	got, err = parseAccessReply([]byte("1f ffffffff 0 ffffffff 12 0\n"), transition)
	require.NoError(t, err)
	assert.False(t, got, "a vector without the bit denies the permission")

	_, err = parseAccessReply([]byte("not a reply"), transition)
	assert.Error(t, err, "an unparseable reply must be an error, never an allow")

	_, err = parseAccessReply(nil, transition)
	assert.Error(t, err)
}

// The class and permission numbers are assigned by the policy, so they are read from the
// class directory of selinuxfs.
func TestTransitionPermission(t *testing.T) {
	root := t.TempDir()
	perms := filepath.Join(root, "class", "process", "perms")
	require.NoError(t, os.MkdirAll(perms, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "class", "process", "index"), []byte("2\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(perms, "transition"), []byte("6\n"), 0o644))

	class, bit, err := kernelPolicy{root: root}.transitionPermission()
	require.NoError(t, err)
	assert.Equal(t, uint16(2), class)
	assert.Equal(t, uint32(1)<<5, bit, "permission index 6 is bit 5")

	require.NoError(t, os.WriteFile(filepath.Join(perms, "transition"), []byte("0\n"), 0o644))
	_, _, err = kernelPolicy{root: root}.transitionPermission()
	assert.Error(t, err, "permission indexes start at 1")

	require.NoError(t, os.Remove(filepath.Join(perms, "transition")))
	_, _, err = kernelPolicy{root: root}.transitionPermission()
	assert.Error(t, err, "a missing interface must fail the lookup, not allow")
}

// A host whose kernel offers no selinuxfs interfaces cannot answer, which refuses the login
// rather than picking a context.
func TestCanTransition_MissingInterface(t *testing.T) {
	ok, err := kernelPolicy{root: t.TempDir()}.canTransition("system_u:system_r:sshd_t:s0", "user_u:user_r:user_t:s0")
	assert.Error(t, err)
	assert.False(t, ok)
}

func TestDefaultContext_TransitionErrorDenies(t *testing.T) {
	l := newTestLookup(t, "selu:user_u:s0\n", testDefaultContexts, nil, nil)
	l.canTransition = func(string, string) (bool, error) { return false, errors.New("selinuxfs unavailable") }

	_, err := l.defaultContext("selu", nil)
	assert.Error(t, err, "a failed policy query must not select a context")
}

func TestRoleType(t *testing.T) {
	assert.Equal(t, "user_r:user_t", roleType("user_r:user_t:s0"))
	assert.Equal(t, "user_r:user_t", roleType("user_r:user_t"))
}

// A full context has the SELinux user in front, with or without an MLS range after the type.
func TestContextRoleType(t *testing.T) {
	assert.Equal(t, "user_r:user_t", contextRoleType("user_u:user_r:user_t:s0-s0:c0.c1023"))
	assert.Equal(t, "user_r:user_t", contextRoleType("user_u:user_r:user_t:s0"))
	assert.Equal(t, "user_r:user_t", contextRoleType("user_u:user_r:user_t"), "context without an MLS range")
}

func TestDefaultContext_NoMLSContexts(t *testing.T) {
	l := &selinuxLookup{
		rootDir:       t.TempDir(),
		canTransition: transitionsTo([]string{"user_u:user_r:user_t"}),
	}
	policy := filepath.Join(l.rootDir, "targeted")
	require.NoError(t, os.MkdirAll(filepath.Join(policy, "contexts"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(policy, "seusers"), []byte("selu:user_u\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(policy, "contexts", "default_contexts"),
		[]byte("system_r:sshd_t user_r:user_t\n"), 0o644))

	got, err := l.defaultContext("selu", nil)
	require.NoError(t, err)
	assert.Equal(t, "user_u:user_r:user_t", got)
}

func TestWriteExecContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exec")
	require.NoError(t, os.WriteFile(path, nil, 0o644))

	require.NoError(t, writeExecContext(path, "user_u:user_r:user_t:s0"))
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "user_u:user_r:user_t:s0", string(got), "the context is written without a trailing newline")

	assert.Error(t, writeExecContext(filepath.Join(t.TempDir(), "missing"), "x"))
}

func TestIsConfined(t *testing.T) {
	seusers := "selu:user_u:s0\nroot:unconfined_u:s0-s0:c0.c1023\n%wheel:staff_u:s0\n__default__:unconfined_u:s0-s0:c0.c1023\n"
	l := newTestLookup(t, seusers, testDefaultContexts, nil, nil)

	assert.True(t, l.isConfined("selu", nil), "a user mapped to user_u is confined")
	assert.False(t, l.isConfined("root", nil), "a user mapped to unconfined_u is not")
	assert.False(t, l.isConfined("vma", nil), "an unlisted user takes the default mapping")
	assert.True(t, l.isConfined("alice", []string{"wheel"}), "a group mapping applies")

	empty := newTestLookup(t, "", testDefaultContexts, nil, nil)
	assert.True(t, empty.isConfined("vma", nil), "a user that cannot be mapped is treated as confined")
}

func TestReadEnforcing(t *testing.T) {
	dir := t.TempDir()
	write := func(content string) string {
		path := filepath.Join(dir, "enforce")
		require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
		return path
	}

	assert.True(t, readEnforcing(write("1")), "enforcing")
	assert.False(t, readEnforcing(write("0")), "permissive")
	assert.True(t, readEnforcing(filepath.Join(dir, "missing")), "an unreadable state counts as enforcing")
}

func TestHasPolicy(t *testing.T) {
	l := newTestLookup(t, "__default__:unconfined_u:s0\n", testDefaultContexts, nil, nil)
	assert.True(t, l.hasPolicy(), "policy installed")

	assert.False(t, (&selinuxLookup{rootDir: t.TempDir()}).hasPolicy(), "a host without a policy, such as a container, has none")
}

// An installed policy whose seusers file is gone is not an absent policy: the mapping lookup
// fails and an enforcing host refuses the session instead of starting it unconfined.
func TestHasPolicy_InstalledWithoutSEUsers(t *testing.T) {
	l := newTestLookup(t, "", testDefaultContexts, nil, []string{"unconfined_u:unconfined_r:unconfined_t:s0"})
	dir, err := l.policyDir()
	require.NoError(t, err)
	require.NoError(t, os.Remove(filepath.Join(dir, "seusers")))

	assert.True(t, l.hasPolicy(), "the policy directory is there")
	_, err = l.resolveSessionContext("vma", nil, nil, true)
	assert.Error(t, err, "an enforcing host must refuse when the mapping cannot be read")
}

func TestPathMayExist(t *testing.T) {
	dir := t.TempDir()
	assert.False(t, pathMayExist(filepath.Join(dir, "missing")), "a missing path is absent")
	assert.True(t, pathMayExist(dir), "an existing path is present")

	if os.Geteuid() == 0 {
		t.Skip("permission errors cannot be provoked as root")
	}
	locked := filepath.Join(dir, "locked")
	require.NoError(t, os.Mkdir(locked, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(locked, "file"), nil, 0o644))
	require.NoError(t, os.Chmod(locked, 0o000))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	assert.True(t, pathMayExist(filepath.Join(locked, "file")), "a path that cannot be examined may exist, so it is not skipped")
}

func TestResolveSessionContext_GroupsUnresolved(t *testing.T) {
	seusers := "root:unconfined_u:s0\n%wheel:staff_u:s0\n__default__:unconfined_u:s0\n"
	l := newTestLookup(t, seusers, testDefaultContexts, nil, []string{"unconfined_u:unconfined_r:unconfined_t:s0"})
	groupsErr := errors.New("nss unavailable")

	_, err := l.resolveSessionContext("alice", nil, groupsErr, true)
	assert.Error(t, err, "an enforcing host must not decide the mapping on an unresolved group list")

	got, err := l.resolveSessionContext("alice", nil, groupsErr, false)
	require.NoError(t, err)
	assert.Empty(t, got, "a permissive host continues without a context")

	got, err = l.resolveSessionContext("alice", nil, nil, true)
	require.NoError(t, err, "the same user with a resolved group list is mapped normally")
	assert.Equal(t, "unconfined_u:unconfined_r:unconfined_t:s0", got)
}

func TestNeedsContext_GroupsUnresolved(t *testing.T) {
	seusers := "root:unconfined_u:s0\n__default__:unconfined_u:s0\n"
	l := newTestLookup(t, seusers, testDefaultContexts, nil, nil)

	assert.False(t, l.needsContext("vma", nil, nil), "an unconfined mapping keeps su")
	assert.True(t, l.needsContext("vma", nil, errors.New("nss unavailable")),
		"an unresolved group list must not fall through to su")
}

func TestCheckLogin(t *testing.T) {
	seusers := "adm:sysadm_u:s0\nselu:user_u:s0\nroot:unconfined_u:s0\n__default__:unconfined_u:s0\n"
	// The kernel leaves sysadm_r out of what sshd can reach while ssh_sysadm_login is off.
	sysadmOff := []string{"sysadm_u:system_r:nx_server_t:s0"}
	sysadmOn := []string{"sysadm_u:sysadm_r:sysadm_t:s0", "sysadm_u:system_r:nx_server_t:s0"}

	tests := []struct {
		name      string
		username  string
		reachable []string
		groupsErr error
		enforcing bool
		wantErr   bool
	}{
		{name: "sysadm_u is refused while sshd cannot reach its role", username: "adm", reachable: sysadmOff, enforcing: true, wantErr: true},
		{name: "sysadm_u is allowed once ssh_sysadm_login lets sshd reach it", username: "adm", reachable: sysadmOn, enforcing: true},
		{name: "a permissive host lets the login continue as sshd does", username: "adm", reachable: sysadmOff, enforcing: false},
		{name: "a confined user with a reachable context is allowed", username: "selu", reachable: []string{"user_u:user_r:user_t:s0"}, enforcing: true},
		{name: "an unconfined user is allowed", username: "root", reachable: []string{"unconfined_u:unconfined_r:unconfined_t:s0"}, enforcing: true},
		{name: "an unresolved group list is refused on an enforcing host", username: "selu", reachable: []string{"user_u:user_r:user_t:s0"}, groupsErr: errors.New("nss unavailable"), enforcing: true, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := newTestLookup(t, seusers, testDefaultContexts, nil, tt.reachable)
			err := l.checkLogin(tt.username, nil, tt.groupsErr, tt.enforcing)
			if tt.wantErr {
				require.Error(t, err, "the session must be refused")
				assert.ErrorIs(t, err, errSessionContextRefused, "the refusal must be distinguishable from a missing login command")
				return
			}
			assert.NoError(t, err)
		})
	}
}
