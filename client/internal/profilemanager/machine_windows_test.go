package profilemanager

import (
	"context"
	"os"
	"testing"

	"github.com/Microsoft/go-winio"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"

	"github.com/netbirdio/netbird/client/mdm"
	"github.com/netbirdio/netbird/util"
)

// A user can create the files before NetBird is installed. Keeping access to the
// identity would hand them the private key of the machine peer, and shutting the
// daemon out of it would keep the tunnel down.
func TestMachineFilesOfOthersAreReplaced(t *testing.T) {
	plant := map[string]func(t *testing.T, path string){
		"readable by users":    func(t *testing.T, path string) { setDACL(t, path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)") },
		"closed to the daemon": func(t *testing.T, path string) { setDACL(t, path, "D:P(A;;FA;;;BU)(D;;FA;;;SY)(D;;FA;;;BA)") },
		"owned by users":       setUsersAsOwner,
		"read-only and not ours": func(t *testing.T, path string) {
			require.NoError(t, os.Chmod(path, 0o400))
			setDACL(t, path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)")
		},
	}
	for name, plant := range plant {
		t.Run(name, func(t *testing.T) {
			path := machineTestDir(t)
			first, err := LoadMachineConfig(mdm.NewPolicy(nil))
			require.NoError(t, err)
			kept, err := LoadMachineConfig(mdm.NewPolicy(nil))
			require.NoError(t, err)
			require.Equal(t, first.PrivateKey, kept.PrivateKey, "the daemon's own file is trusted")

			plant(t, path)
			replaced, err := LoadMachineConfig(mdm.NewPolicy(nil))
			require.NoError(t, err)
			assert.NotEqual(t, first.PrivateKey, replaced.PrivateKey)

			f, err := os.Open(path)
			require.NoError(t, err)
			defer func() { require.NoError(t, f.Close()) }()
			assert.NoError(t, checkMachineFile(f), "the new file does not take over the old access rights")
		})
	}
}

func TestForeignMachineStateIsDiscarded(t *testing.T) {
	machineTestDir(t)
	require.NoError(t, DiscardForeignMachineState(), "no state yet")

	require.NoError(t, util.WriteJsonWithRestrictedPermission(context.Background(), MachineStatePath(), map[string]any{}))
	require.NoError(t, DiscardForeignMachineState())
	require.FileExists(t, MachineStatePath(), "the daemon's own state is kept")

	setDACL(t, MachineStatePath(), "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)")
	require.NoError(t, DiscardForeignMachineState())
	assert.NoFileExists(t, MachineStatePath())
}

// setUsersAsOwner leaves the access rights alone, so only the owner is foreign.
func setUsersAsOwner(t *testing.T, path string) {
	t.Helper()
	users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	require.NoError(t, err)
	const restorePrivilege = "SeRestorePrivilege"
	err = winio.RunWithPrivilege(restorePrivilege, func() error {
		return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, users, nil, nil, nil)
	})
	if err != nil {
		t.Skipf("giving a file to another account needs %s: %v", restorePrivilege, err)
	}
}

func setDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	require.NoError(t, err)
	dacl, _, err := sd.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil))
}
