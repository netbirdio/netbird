package cmd

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// upFlagsCopy returns a command carrying copies of the up flags, so setting one marks
// only the copy as Changed and leaves upCmd's shared flag set untouched.
func upFlagsCopy(t *testing.T) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{Use: "up-test"}
	for _, set := range []*cobra.Command{upCmd} {
		set.PersistentFlags().VisitAll(func(f *pflag.Flag) {
			c := *f
			c.Changed = false
			cmd.Flags().AddFlag(&c)
		})
	}
	return cmd
}

// The ML-KEM flags reach the daemon in all three requests up builds, and are left
// unset when not passed so the daemon keeps the saved value.
func TestUpPQMLKEMFlagsReachRequests(t *testing.T) {
	origEnabled, origStrict := pqMLKEMEnabled, pqMLKEMStrict
	t.Cleanup(func() { pqMLKEMEnabled, pqMLKEMStrict = origEnabled, origStrict })

	unset := upFlagsCopy(t)
	req := setupSetConfigReq(nil, unset, "profile", "user")
	require.NotNil(t, req)
	assert.Nil(t, req.PqMlkemEnabled, "an unset --%s must not reach SetConfig", enablePQMLKEMFlag)
	assert.Nil(t, req.PqMlkemStrict, "an unset --%s must not reach SetConfig", pqMLKEMStrictFlag)

	cmd := upFlagsCopy(t)
	require.NoError(t, cmd.Flags().Set(enablePQMLKEMFlag, "true"))
	require.NoError(t, cmd.Flags().Set(pqMLKEMStrictFlag, "false"))

	req = setupSetConfigReq(nil, cmd, "profile", "user")
	require.NotNil(t, req)
	require.NotNil(t, req.PqMlkemEnabled, "SetConfig must carry --%s", enablePQMLKEMFlag)
	require.NotNil(t, req.PqMlkemStrict, "SetConfig must carry --%s", pqMLKEMStrictFlag)
	assert.True(t, *req.PqMlkemEnabled, "SetConfig enable value")
	assert.False(t, *req.PqMlkemStrict, "SetConfig strict value")

	login, err := setupLoginRequest("", nil, cmd)
	require.NoError(t, err)
	require.NotNil(t, login.PqMlkemEnabled, "Login must carry --%s", enablePQMLKEMFlag)
	require.NotNil(t, login.PqMlkemStrict, "Login must carry --%s", pqMLKEMStrictFlag)
	assert.True(t, *login.PqMlkemEnabled, "Login enable value")
	assert.False(t, *login.PqMlkemStrict, "Login strict value")

	ic, err := setupConfig(nil, cmd, t.TempDir()+"/config.json")
	require.NoError(t, err)
	require.NotNil(t, ic.MLKEMEnabled, "foreground config must carry --%s", enablePQMLKEMFlag)
	require.NotNil(t, ic.MLKEMStrict, "foreground config must carry --%s", pqMLKEMStrictFlag)
	assert.True(t, *ic.MLKEMEnabled, "foreground enable value")
	assert.False(t, *ic.MLKEMStrict, "foreground strict value")
}
