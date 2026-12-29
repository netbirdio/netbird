package profilemanager

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"

	"github.com/netbirdio/netbird/client/mdm"
)

// A user can create the file before NetBird is installed and keep access to it,
// which would hand them the private key of the machine peer.
func TestMachineConfigReplacesAnIdentityOthersCanAccess(t *testing.T) {
	path := machineTestDir(t)
	first, err := LoadMachineConfig(mdm.NewPolicy(nil))
	require.NoError(t, err)
	kept, err := LoadMachineConfig(mdm.NewPolicy(nil))
	require.NoError(t, err)
	require.Equal(t, first.PrivateKey, kept.PrivateKey, "the daemon's own file is trusted")

	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)")
	require.NoError(t, err)
	dacl, _, err := sd.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil))

	replaced, err := LoadMachineConfig(mdm.NewPolicy(nil))
	require.NoError(t, err)
	assert.NotEqual(t, first.PrivateKey, replaced.PrivateKey)

	f, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	assert.NoError(t, checkIdentityFile(f), "the new file does not take over the old access rights")
}
