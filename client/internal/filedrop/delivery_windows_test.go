package filedrop

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An account that exists on no machine, so no folder is owned by it or names
// it in its access list.
const foreignSID = "S-1-5-21-9-9-9-9999"

func windowsSink(t *testing.T, dest, owner string) *destinationSink {
	t.Helper()

	policy := NewPolicyStore(testProfile)
	require.NoError(t, policy.Set(Policy{Mode: ModeAutoAccept, DestinationDir: dest, DestinationOwner: owner}))

	sink := newDestinationSink(policy, nil)
	t.Cleanup(func() {
		require.NoError(t, sink.Close())
	})
	return sink
}

func TestWindowsAcceptsADestinationTheAccountControls(t *testing.T) {
	dest := t.TempDir()
	sink := windowsSink(t, dest, processOwner())

	id := OfferID("offer-own")
	require.NoError(t, sink.Prepare(id))
	_, err := sink.Write(id, 0, "a.bin", 0, strings.NewReader("abc"), 3)
	require.NoError(t, err, "a folder the account can write to itself must be accepted")
	assert.FileExists(t, filepath.Join(dest, "a.bin"), "the file must land in the destination")
}

func TestWindowsRefusesADestinationOfAnotherAccount(t *testing.T) {
	dest := t.TempDir()
	sink := windowsSink(t, dest, foreignSID)

	id := OfferID("offer-foreign")
	require.NoError(t, sink.Prepare(id))
	_, err := sink.Write(id, 0, "a.bin", 0, strings.NewReader("abc"), 3)
	require.ErrorIs(t, err, ErrUntrustedDestination, "a folder the recorded account has no hold on must be refused")
	assert.Empty(t, dirNames(t, dest), "nothing may be written to a refused destination")
}

func TestWindowsRefusesADestinationNobodyVouchedFor(t *testing.T) {
	dest := t.TempDir()
	sink := windowsSink(t, dest, "")

	id := OfferID("offer-unvouched")
	require.NoError(t, sink.Prepare(id))
	_, err := sink.Write(id, 0, "a.bin", 0, strings.NewReader("abc"), 3)
	require.ErrorIs(t, err, ErrUntrustedDestination, "a destination with no recorded account must be refused")
	assert.Empty(t, dirNames(t, dest), "nothing may be written without a recorded account")
}

func TestWindowsRefusesADestinationSwappedForAJunction(t *testing.T) {
	system := os.Getenv("SystemRoot")
	if system == "" {
		t.Skip("no system folder to point a junction at")
	}

	// The account sets a folder of its own, then replaces it with a junction
	// to a folder it has no write access to.
	dest := filepath.Join(t.TempDir(), "inbox")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", dest, system).CombinedOutput(); err != nil {
		t.Skipf("junctions unavailable: %v: %s", err, out)
	}
	t.Cleanup(func() {
		require.NoError(t, os.Remove(dest))
	})

	sink := windowsSink(t, dest, processOwner())

	name := "netbird-junction-test.bin"
	id := OfferID("offer-junction")
	require.NoError(t, sink.Prepare(id))
	_, err := sink.Write(id, 0, name, 0, strings.NewReader("abc"), 3)
	require.ErrorIs(t, err, ErrUntrustedDestination, "the folder behind the junction is not the account's")

	assert.NoFileExists(t, filepath.Join(system, name), "nothing may be written where the junction points")
	leftovers, err := filepath.Glob(filepath.Join(system, name+".*"+partialSuffix))
	require.NoError(t, err)
	assert.Empty(t, leftovers, "not even a partial file may be written where the junction points")
}

func TestWindowsCreatesAMissingDestinationOnlyWhereTheAccountCould(t *testing.T) {
	base := t.TempDir()

	nested := filepath.Join(base, "Downloads", "NetBird")
	sink := windowsSink(t, nested, processOwner())
	id := OfferID("offer-nested")
	require.NoError(t, sink.Prepare(id))
	_, err := sink.Write(id, 0, "a.bin", 0, strings.NewReader("abc"), 3)
	require.NoError(t, err, "the missing part must be created below the account's own folder")
	assert.FileExists(t, filepath.Join(nested, "a.bin"), "the file must land in the created folder")

	foreign := filepath.Join(base, "elsewhere", "NetBird")
	refused := windowsSink(t, foreign, foreignSID)
	other := OfferID("offer-elsewhere")
	require.NoError(t, refused.Prepare(other))
	_, err = refused.Write(other, 0, "a.bin", 0, strings.NewReader("abc"), 3)
	require.ErrorIs(t, err, ErrUntrustedDestination, "a folder must not be created where the account could not create it")
	assert.NoDirExists(t, filepath.Dir(foreign), "the refused destination must not be left half created")
}

func TestDestinationOwnerForVouchesOnlyForWhatTheCallerControls(t *testing.T) {
	dest := t.TempDir()
	self := processOwner()
	require.NotEmpty(t, self, "the process account must be readable")

	owner, err := DestinationOwnerFor(dest, self, false)
	require.NoError(t, err, "a caller must get a folder it can write to itself")
	assert.Equal(t, self, owner, "an unprivileged caller is recorded as the account")

	_, err = DestinationOwnerFor(dest, foreignSID, false)
	require.ErrorIs(t, err, ErrUntrustedDestination, "a caller must not get a folder it has no hold on")

	_, err = DestinationOwnerFor(dest, "", false)
	require.ErrorIs(t, err, ErrUntrustedDestination, "a caller without an account must be refused")

	recorded, err := DestinationOwnerFor(dest, foreignSID, true)
	require.NoError(t, err, "a privileged caller may set any folder")
	assert.NotEmpty(t, recorded, "the folder's own owner is recorded for a privileged caller")

	// Whatever was recorded for the privileged caller must open at use time.
	sink := windowsSink(t, dest, recorded)
	id := OfferID("offer-admin")
	require.NoError(t, sink.Prepare(id))
	_, err = sink.Write(id, 0, "a.bin", 0, strings.NewReader("abc"), 3)
	require.NoError(t, err, "the destination a privileged caller set must be usable")
}
