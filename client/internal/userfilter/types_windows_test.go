package userfilter

import (
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// The WFP structs are passed to fwpuclnt.dll by pointer, so their Go layout
// must match the C layout the size constants were taken from.
func TestStructSizes(t *testing.T) {
	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"FWP_BYTE_BLOB", unsafe.Sizeof(wtFwpByteBlob{}), wtFwpByteBlob_Size},
		{"FWP_VALUE0", unsafe.Sizeof(wtFwpValue0{}), wtFwpValue0_Size},
		{"FWP_CONDITION_VALUE0", unsafe.Sizeof(wtFwpConditionValue0{}), wtFwpConditionValue0_Size},
		{"FWPM_ACTION0", unsafe.Sizeof(wtFwpmAction0{}), wtFwpmAction0_Size},
		{"FWPM_DISPLAY_DATA0", unsafe.Sizeof(wtFwpmDisplayData0{}), wtFwpmDisplayData0_Size},
		{"FWPM_FILTER_CONDITION0", unsafe.Sizeof(wtFwpmFilterCondition0{}), wtFwpmFilterCondition0_Size},
		{"FWPM_FILTER0", unsafe.Sizeof(wtFwpmFilter0{}), wtFwpmFilter0_Size},
		{"FWPM_SESSION0", unsafe.Sizeof(wtFwpmSession0{}), wtFwpmSession0_Size},
		{"FWPM_SUBLAYER0", unsafe.Sizeof(wtFwpmSublayer0{}), wtFwpmSublayer0_Size},
		{"FWPM_PROVIDER0", unsafe.Sizeof(wtFwpmProvider0{}), wtFwpProvider0_Size},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, tt.got, "size of %s", tt.name)
	}
}

func TestFilterFieldOffsets(t *testing.T) {
	var f wtFwpmFilter0
	assert.Equal(t, uintptr(wtFwpmFilter0_layerKey_Offset), unsafe.Offsetof(f.layerKey), "FWPM_FILTER0.layerKey")
	assert.Equal(t, uintptr(wtFwpmFilter0_weight_Offset), unsafe.Offsetof(f.weight), "FWPM_FILTER0.weight")
	assert.Equal(t, uintptr(wtFwpmFilter0_filterCondition_Offset), unsafe.Offsetof(f.filterCondition), "FWPM_FILTER0.filterCondition")
	assert.Equal(t, uintptr(wtFwpmFilter0_action_Offset), unsafe.Offsetof(f.action), "FWPM_FILTER0.action")
	assert.Equal(t, uintptr(wtFwpmFilter0_providerContextKey_Offset), unsafe.Offsetof(f.providerContextKey), "FWPM_FILTER0.providerContextKey")
	assert.Equal(t, uintptr(wtFwpmFilter0_reserved_Offset), unsafe.Offsetof(f.reserved), "FWPM_FILTER0.reserved")

	var c wtFwpmFilterCondition0
	assert.Equal(t, uintptr(wtFwpmFilterCondition0_conditionValue_Offset), unsafe.Offsetof(c.conditionValue), "FWPM_FILTER_CONDITION0.conditionValue")
}

func TestAccountsDescriptorRejectsNonSID(t *testing.T) {
	// The owner goes into SDDL; anything but a SID must be refused so it
	// cannot add ACEs of its own.
	// "WD", "BA" and "SY" are SDDL aliases StringToSid accepts; S-1-1-0 is
	// Everyone and S-1-5-32-545 is Users.
	for _, owner := range []string{"", "WD", "BA", "SY", "S-1-1-0", "S-1-5-32-545", "S-1-5-18", "S-1-5-21-1)(A;;0x1;;;WD", "nbuser"} {
		_, err := accountsDescriptor(owner)
		assert.Error(t, err, "owner %q must be rejected", owner)
	}

	for _, owner := range []string{
		"S-1-5-21-1004336348-1177238915-682003330-1001",
		// Microsoft Entra ID user.
		"S-1-12-1-1234567890-1234567890-1234567890-1234567890",
	} {
		sd, err := accountsDescriptor(owner)
		require.NoError(t, err, "user SID %s is accepted", owner)
		require.NotNil(t, sd, "descriptor for %s", owner)
		assert.Contains(t, sd.String(), owner, "the owner is granted access in the descriptor")
	}
}

func TestRequireLocalProfile(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	assert.NoError(t, requireLocalProfile(user.User.Sid.String()), "the running account has a profile")

	// Domain Users has the authority of a user account and no profile.
	assert.Error(t, requireLocalProfile("S-1-5-21-1004336348-1177238915-682003330-513"), "a group is refused")
}
