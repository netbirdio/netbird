package server

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/peer"

	"github.com/netbirdio/netbird/client/internal/filedrop"
	"github.com/netbirdio/netbird/client/internal/ipcauth"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/proto"
)

func fileDropTestServer(t *testing.T) *Server {
	t.Helper()

	dir := t.TempDir()

	prevOverride := profilemanager.ConfigDirOverride
	prevPathDir := profilemanager.DefaultConfigPathDir
	prevPath := profilemanager.DefaultConfigPath
	prevActive := profilemanager.ActiveProfileStatePath
	t.Cleanup(func() {
		profilemanager.ConfigDirOverride = prevOverride
		profilemanager.DefaultConfigPathDir = prevPathDir
		profilemanager.DefaultConfigPath = prevPath
		profilemanager.ActiveProfileStatePath = prevActive
	})

	profilemanager.ConfigDirOverride = dir
	profilemanager.DefaultConfigPathDir = dir
	profilemanager.DefaultConfigPath = filepath.Join(dir, "default.json")
	profilemanager.ActiveProfileStatePath = filepath.Join(dir, "active_profile.json")

	sm := profilemanager.NewServiceManager(profilemanager.DefaultConfigPath)
	require.NoError(t, sm.SetActiveProfileStateToDefault())

	return &Server{profileManager: sm}
}

func callerContext(t *testing.T) context.Context {
	t.Helper()

	id, err := ipcauth.CurrentProcessIdentity()
	require.NoError(t, err)

	return peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: ipcauth.AuthInfo{Identity: id},
	})
}

func TestFileDropSetSettingsKeepsTheModeWhenTheDestinationIsRefused(t *testing.T) {
	s := fileDropTestServer(t)
	ctx := callerContext(t)

	mgr, err := s.fileDropManager(ctx)
	require.NoError(t, err)
	require.NoError(t, mgr.Policy().Set(filedrop.Policy{Mode: filedrop.ModeOff}))

	bound := 0
	mgr.Policy().SetChangeHandler(func() { bound++ })

	// A path that is not a directory is refused by validateFileDropDestination
	// whatever the caller's privileges, so the refusal is the same everywhere.
	notADir := filepath.Join(t.TempDir(), "file.txt")
	require.NoError(t, os.WriteFile(notADir, []byte("x"), 0o600))

	_, err = s.FileDropSetSettings(ctx, &proto.FileDropSetSettingsRequest{
		Mode:           proto.FileDropMode(filedrop.ModeAutoAccept),
		DestinationDir: notADir,
	})
	require.Error(t, err, "a destination that is not a directory must be refused")

	assert.Equal(t, filedrop.ModeOff, mgr.Policy().Get().Mode,
		"the refused request must not leave the mode switched to auto-accept")
	assert.False(t, mgr.Policy().Receiving(), "the receiver must not have been turned on")
	assert.Zero(t, bound, "the change handler must not have fired")
}

func TestFileDropSetSettingsAppliesModeAndDestinationTogether(t *testing.T) {
	s := fileDropTestServer(t)
	ctx := callerContext(t)

	mgr, err := s.fileDropManager(ctx)
	require.NoError(t, err)
	require.NoError(t, mgr.Policy().Set(filedrop.Policy{Mode: filedrop.ModeOff}))

	dest := t.TempDir()
	_, err = s.FileDropSetSettings(ctx, &proto.FileDropSetSettingsRequest{
		Mode:           proto.FileDropMode(filedrop.ModeAsk),
		DestinationDir: dest,
	})
	require.NoError(t, err)

	assert.Equal(t, filedrop.ModeAsk, mgr.Policy().Get().Mode)
	assert.Equal(t, dest, mgr.Policy().DestinationDir())
}

func TestFileDropSetSettingsRecordsWhoOwnsTheDestination(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("folder ownership is not recorded on Windows")
	}
	s := fileDropTestServer(t)
	ctx := callerContext(t)

	mgr, err := s.fileDropManager(ctx)
	require.NoError(t, err)

	self := strconv.Itoa(os.Getuid())
	dest := t.TempDir()

	_, err = s.FileDropSetSettings(ctx, &proto.FileDropSetSettingsRequest{
		Mode:           proto.FileDropMode(filedrop.ModeAsk),
		DestinationDir: dest,
	})
	require.NoError(t, err)
	assert.Equal(t, self, mgr.Policy().Get().DestinationOwner, "a new destination must be stored with its owner")

	// A destination stored before owners were recorded is completed the next
	// time the settings are saved, even though the path did not change.
	require.NoError(t, mgr.Policy().Set(filedrop.Policy{Mode: filedrop.ModeAsk, DestinationDir: dest}))

	_, err = s.FileDropSetSettings(ctx, &proto.FileDropSetSettingsRequest{
		Mode:           proto.FileDropMode(filedrop.ModeAutoAccept),
		DestinationDir: dest,
	})
	require.NoError(t, err)
	assert.Equal(t, self, mgr.Policy().Get().DestinationOwner, "an unchanged destination must gain its owner")
	assert.Equal(t, filedrop.ModeAutoAccept, mgr.Policy().Get().Mode, "the rest of the request must still apply")
}

type fileDropTestResolver struct{}

func (fileDropTestResolver) ResolvePeer(netip.Addr) (filedrop.PeerKey, string, bool) {
	return "laptop-key", "laptop", true
}

func sendTestFile(t *testing.T, sender *filedrop.Manager, content string) filedrop.Transfer {
	t.Helper()

	id, err := sender.Send("nas-key", "nas", netip.AddrFrom4([4]byte{100, 64, 0, 9}), filedrop.Outgoing{
		Files: []filedrop.Payload{{
			Meta: filedrop.FileMeta{Path: "backup.tar", Size: int64(len(content))},
			Open: func(offset int64) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(content[offset:])), nil
			},
		}},
	})
	require.NoError(t, err)

	var settled filedrop.Transfer
	require.Eventually(t, func() bool {
		for _, tr := range sender.Transfers() {
			if tr.ID != id {
				continue
			}
			switch tr.State {
			case filedrop.StateCompleted, filedrop.StateFailed, filedrop.StateDeclined,
				filedrop.StateExpired, filedrop.StateCancelled:
				settled = tr
				return true
			}
		}
		return false
	}, 15*time.Second, 20*time.Millisecond, "the outgoing transfer must settle")
	return settled
}

// A headless daemon has nobody to take a default destination from: the profile
// names no user, and the caller is either absent (daemon start) or root.
func TestFileDropHeadlessReceiveWithoutADestination(t *testing.T) {
	t.Run("daemon start without a caller", func(t *testing.T) {
		headlessReceiveWithoutADestination(t, false)
	})
	t.Run("root caller", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("needs root")
		}
		headlessReceiveWithoutADestination(t, true)
	})
}

func headlessReceiveWithoutADestination(t *testing.T, withCaller bool) {
	t.Helper()

	s := fileDropTestServer(t)
	ctx := context.Background()
	if withCaller {
		ctx = callerContext(t)
	}

	receiver, err := s.fileDropManager(ctx)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := receiver.Close(); err != nil {
			t.Logf("close receiver: %v", err)
		}
	})

	// What "netbird drop settings --mode auto" sends when --dest is not given.
	_, err = s.FileDropSetSettings(ctx, &proto.FileDropSetSettingsRequest{
		Mode: proto.FileDropMode(filedrop.ModeAutoAccept),
	})
	require.NoError(t, err)
	require.Empty(t, receiver.DestinationDir(), "the headless profile must not get a default destination")

	loopback := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 0)
	require.NoError(t, receiver.StartReceiver(context.Background(), loopback, nil, fileDropTestResolver{}, nil))
	receiverAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(receiver.ReceiverPort())))

	sender := filedrop.NewManager(filedrop.ManagerConfig{Profile: "laptop"})
	t.Cleanup(func() {
		if err := sender.Close(); err != nil {
			t.Logf("close sender: %v", err)
		}
	})
	sender.SetTunnel(func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, receiverAddr)
	}, "laptop")

	content := strings.Repeat("backup ", 1000)

	refused := sendTestFile(t, sender, content)
	assert.Equal(t, filedrop.StateFailed, refused.State,
		"the sender must not be told the file arrived when the receiver cannot save it")
	assert.Contains(t, refused.Error, filedrop.ErrNoDestination.Error(), "the sender must be told why")
	assert.Zero(t, refused.Transferred, "nothing must be uploaded to a receiver that cannot save it")
	assert.Empty(t, receiver.Transfers(), "the refused offer must leave no transfer on the receiver")

	// Once a destination is set the same send goes through.
	dest := t.TempDir()
	require.NoError(t, receiver.SetDestination(dest, strconv.Itoa(os.Getuid())))

	delivered := sendTestFile(t, sender, content)
	require.Equal(t, filedrop.StateCompleted, delivered.State, "the send must succeed once a destination is set")

	got, err := os.ReadFile(filepath.Join(dest, "backup.tar"))
	require.NoError(t, err, "the file must be in the destination")
	assert.Equal(t, content, string(got), "the delivered file must match what was sent")
}
