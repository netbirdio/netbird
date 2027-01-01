//go:build !windows && !js

package filedrop

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testUserID = 1000

// rootSink returns a sink as a daemon running as root has it: the destination
// belongs to an ordinary user, and the policy remembers who that user is.
func rootSink(t *testing.T, owner string) (*destinationSink, *PolicyStore, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("the ownership checks only apply to a daemon running as root")
	}

	base := t.TempDir()
	require.NoError(t, os.Chmod(base, 0o755))
	dest := filepath.Join(base, "inbox")
	require.NoError(t, os.Mkdir(dest, 0o755))
	require.NoError(t, os.Chown(dest, testUserID, testUserID))

	policy := NewPolicyStore(testProfile)
	require.NoError(t, policy.Set(Policy{Mode: ModeAutoAccept, DestinationDir: dest, DestinationOwner: owner}))

	sink := newDestinationSink(policy, nil)
	t.Cleanup(func() {
		require.NoError(t, sink.Close())
	})
	return sink, policy, dest
}

func ownerOf(t *testing.T, path string) uint32 {
	t.Helper()

	info, err := os.Lstat(path)
	require.NoError(t, err)
	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok, "the platform must report file ownership")
	return stat.Uid
}

func TestRootDaemonHandsEveryEntryToTheDestinationOwner(t *testing.T) {
	sink, _, dest := rootSink(t, "1000")

	id := OfferID("offer-owned")
	require.NoError(t, sink.Prepare(id))

	_, err := sink.Write(id, 0, "big.bin", 0, strings.NewReader("ab"), 4)
	require.NoError(t, err)
	partial := filepath.Join(dest, partialName("big.bin", sink.get(id).tag))
	assert.Equal(t, uint32(testUserID), ownerOf(t, partial), "an unfinished file must already belong to the user")

	_, err = sink.Write(id, 0, "big.bin", 2, strings.NewReader("cd"), 4)
	require.NoError(t, err)
	_, err = sink.Write(id, 1, "album/sub/a.jpg", 0, strings.NewReader("aaa"), 3)
	require.NoError(t, err)

	_, err = sink.Deliver(Offer{ID: id})
	require.NoError(t, err)

	for _, name := range []string{"big.bin", "album", "album/sub", "album/sub/a.jpg"} {
		assert.Equalf(t, uint32(testUserID), ownerOf(t, filepath.Join(dest, name)), "%s must belong to the user", name)
	}
}

func TestRootDaemonRefusesADestinationSwappedForALink(t *testing.T) {
	sink, _, dest := rootSink(t, "1000")

	// The user replaces their folder with a link to one they do not own,
	// after the daemon accepted the path.
	target := filepath.Join(filepath.Dir(dest), "system")
	require.NoError(t, os.Mkdir(target, 0o755))
	require.NoError(t, os.Remove(dest))
	require.NoError(t, os.Symlink(target, dest))

	id := OfferID("offer-swapped")
	require.NoError(t, sink.Prepare(id))
	_, err := sink.Write(id, 0, "authorized_keys", 0, strings.NewReader("key"), 3)
	require.ErrorIs(t, err, ErrUntrustedDestination, "a folder that is not the user's must be refused")
	require.ErrorIs(t, err, ErrDelivery, "the sender must learn the file was not saved")

	assert.Empty(t, dirNames(t, target), "nothing may be written where the link points")
}

func TestRootDaemonRefusesADestinationNobodyVouchedFor(t *testing.T) {
	sink, _, dest := rootSink(t, "")

	id := OfferID("offer-unvouched")
	require.NoError(t, sink.Prepare(id))
	_, err := sink.Write(id, 0, "a.bin", 0, strings.NewReader("abc"), 3)
	require.ErrorIs(t, err, ErrUntrustedDestination, "a destination with no recorded owner must be refused")
	assert.Empty(t, dirNames(t, dest), "nothing may be written without a recorded owner")
}

func TestRootDaemonCreatesAMissingDestinationOnlyUnderTheOwner(t *testing.T) {
	sink, policy, dest := rootSink(t, "1000")

	// Below the user's own folder the missing part is created for them.
	nested := filepath.Join(dest, "Downloads", "NetBird")
	require.NoError(t, policy.SetDestination(nested, "1000"))

	id := OfferID("offer-nested")
	require.NoError(t, sink.Prepare(id))
	_, err := sink.Write(id, 0, "a.bin", 0, strings.NewReader("abc"), 3)
	require.NoError(t, err)
	assert.FileExists(t, filepath.Join(nested, "a.bin"), "the file must land in the created folder")
	for _, dir := range []string{filepath.Join(dest, "Downloads"), nested} {
		assert.Equalf(t, uint32(testUserID), ownerOf(t, dir), "%s must belong to the user", dir)
	}

	// Below a folder that is not theirs nothing is created.
	foreign := filepath.Join(filepath.Dir(dest), "elsewhere", "NetBird")
	require.NoError(t, policy.SetDestination(foreign, "1000"))

	other := OfferID("offer-foreign")
	require.NoError(t, sink.Prepare(other))
	_, err = sink.Write(other, 0, "a.bin", 0, strings.NewReader("abc"), 3)
	require.ErrorIs(t, err, ErrUntrustedDestination, "a folder must not be created where the user could not create it")
	assert.NoDirExists(t, filepath.Dir(foreign), "the refused destination must not be left half created")
}
