package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/filedrop"
	"github.com/netbirdio/netbird/client/proto"
)

func TestResolveDropID(t *testing.T) {
	transfers := []*proto.FileDropTransfer{
		{Id: "3f2a9c10-0000-4000-8000-000000000001"},
		{Id: "3f2b0000-0000-4000-8000-000000000002"},
		{Id: "a1000000-0000-4000-8000-000000000003"},
	}

	id, err := resolveDropID(transfers, "a1")
	require.NoError(t, err)
	assert.Equal(t, "a1000000-0000-4000-8000-000000000003", id, "a unique prefix should resolve")

	id, err = resolveDropID(transfers, "3f2a9c10-0000-4000-8000-000000000001")
	require.NoError(t, err)
	assert.Equal(t, "3f2a9c10-0000-4000-8000-000000000001", id, "a full ID should resolve")

	_, err = resolveDropID(transfers, "3f2")
	assert.ErrorContains(t, err, "more than one", "an ambiguous prefix should be refused")

	_, err = resolveDropID(transfers, "ff")
	assert.ErrorContains(t, err, "no transfer", "an unknown prefix should be refused")

	_, err = resolveDropID(transfers, "")
	assert.Error(t, err, "an empty prefix should be refused")
}

func TestDropDecisionTargetsAllTakesPendingIncomingOnly(t *testing.T) {
	transfers := []*proto.FileDropTransfer{
		{Id: "in-pending", State: proto.FileDropState_FILE_DROP_STATE_PENDING},
		{Id: "out-pending", Outgoing: true, State: proto.FileDropState_FILE_DROP_STATE_PENDING},
		{Id: "in-done", State: proto.FileDropState_FILE_DROP_STATE_COMPLETED},
	}

	ids, err := dropDecisionTargets(transfers, nil, true)
	require.NoError(t, err)
	assert.Equal(t, []string{"in-pending"}, ids, "--all should only answer offers waiting on this side")
}

func TestMatchDropPeer(t *testing.T) {
	peers := []*proto.PeerState{
		{PubKey: "key-anna", IP: "100.64.0.2", Ipv6: "fd00::2", Fqdn: "laptop-anna.netbird.cloud."},
		{PubKey: "key-bob", IP: "100.64.0.3", Fqdn: "server.office.netbird.cloud"},
		{PubKey: "key-bob2", IP: "100.64.0.4", Fqdn: "server.home.netbird.cloud"},
	}

	tests := []struct {
		query string
		want  string
	}{
		{query: "key-anna", want: "key-anna"},
		{query: "laptop-anna", want: "key-anna"},
		{query: "Laptop-Anna.netbird.cloud", want: "key-anna"},
		{query: "laptop-anna.netbird.cloud.", want: "key-anna"},
		{query: "100.64.0.3", want: "key-bob"},
		{query: "fd00::2", want: "key-anna"},
		{query: "server.home.netbird.cloud", want: "key-bob2"},
	}
	for _, tc := range tests {
		t.Run(tc.query, func(t *testing.T) {
			peer, err := matchDropPeer(peers, tc.query)
			require.NoError(t, err)
			assert.Equal(t, tc.want, peer.GetPubKey(), "the query should pick its peer")
		})
	}

	_, err := matchDropPeer(peers, "server")
	assert.ErrorContains(t, err, "matches 2 peers", "a short name two peers share should be refused")

	_, err = matchDropPeer(peers, "printer")
	assert.ErrorContains(t, err, "no peer", "an unknown peer should be refused")
}

func TestExpandDropPaths(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.png", "b.png", "c.txt", "odd[1].txt"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644))
	}

	paths, err := expandDropPaths([]string{filepath.Join(dir, "*.png"), filepath.Join(dir, "c.txt")})
	require.NoError(t, err)
	assert.Equal(t, []string{filepath.Join(dir, "a.png"), filepath.Join(dir, "b.png"), filepath.Join(dir, "c.txt")}, paths, "a pattern should expand, a plain path should stay")

	paths, err = expandDropPaths([]string{filepath.Join(dir, "odd[1].txt")})
	require.NoError(t, err)
	assert.Equal(t, []string{filepath.Join(dir, "odd[1].txt")}, paths, "an existing name with pattern characters should be taken as is")

	_, err = expandDropPaths([]string{filepath.Join(dir, "*.pdf")})
	assert.ErrorContains(t, err, "matches nothing", "a pattern without a match should be an error")
}

func TestCheckDropSendArgs(t *testing.T) {
	tests := []struct {
		name      string
		text      bool
		paths     []string
		secret    bool
		recursive bool
		wantErr   bool
	}{
		{name: "files", paths: []string{"a"}},
		{name: "text", text: true},
		{name: "secret text", text: true, secret: true},
		{name: "folder", paths: []string{"dir"}, recursive: true},
		{name: "text with files", text: true, paths: []string{"a"}, wantErr: true},
		{name: "nothing", wantErr: true},
		{name: "secret files", paths: []string{"a"}, secret: true, wantErr: true},
		{name: "recursive text", text: true, recursive: true, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setDropSendFlags(t, tc.secret, tc.recursive)
			err := checkDropSendArgs(tc.text, tc.paths)
			if tc.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestReadDropText(t *testing.T) {
	text, err := readDropText("hello", strings.NewReader("ignored"))
	require.NoError(t, err)
	assert.Equal(t, "hello", text, "a given text should be sent as is")

	text, err = readDropText("-", strings.NewReader("from stdin\n"))
	require.NoError(t, err)
	assert.Equal(t, "from stdin\n", text, "- should read the text from stdin")

	_, err = readDropText("-", strings.NewReader(strings.Repeat("x", filedrop.MaxInlineTextSize+1)))
	assert.ErrorContains(t, err, "larger than", "an oversized text should be refused")

	_, err = readDropText("-", strings.NewReader(""))
	assert.ErrorContains(t, err, "empty", "an empty text should be refused")
}

func TestDropProgressWithoutTerminalPrintsStateChanges(t *testing.T) {
	var out bytes.Buffer
	p := &dropProgress{out: &out}
	pending := &proto.FileDropTransfer{Kind: proto.FileDropKind_FILE_DROP_KIND_FILE, Entries: []string{"a.pdf"}, EntryCount: 1, FileCount: 1, TotalSize: 2000}
	sending := &proto.FileDropTransfer{Kind: pending.Kind, Entries: pending.Entries, EntryCount: 1, FileCount: 1, TotalSize: 2000,
		State: proto.FileDropState_FILE_DROP_STATE_TRANSFERRING, Transferred: 500}
	done := &proto.FileDropTransfer{Kind: pending.Kind, Entries: pending.Entries, EntryCount: 1, FileCount: 1, TotalSize: 2000,
		State: proto.FileDropState_FILE_DROP_STATE_COMPLETED, Transferred: 2000}

	p.show(pending, "laptop")
	p.show(pending, "laptop")
	p.show(sending, "laptop")
	sending.Transferred = 1500
	p.show(sending, "laptop")
	p.show(done, "laptop")

	assert.Equal(t, "Waiting for laptop to accept...\nSending a.pdf, 2.0 kB to laptop...\nSent a.pdf, 2.0 kB to laptop.\n", out.String(),
		"without a terminal each state should be printed once")
}

func TestDropProgressOnTerminalRedrawsOneLine(t *testing.T) {
	var out bytes.Buffer
	p := &dropProgress{out: &out, tty: true}
	sending := &proto.FileDropTransfer{Kind: proto.FileDropKind_FILE_DROP_KIND_FILES, Entries: []string{"photos"}, EntryCount: 1, FileCount: 3,
		TotalSize: 120_000_000, Transferred: 45_000_000, State: proto.FileDropState_FILE_DROP_STATE_TRANSFERRING}

	p.show(sending, "laptop")
	first := "photos: 45.0 MB / 120.0 MB (37%)"
	assert.Equal(t, "\r"+first, out.String(), "the progress line should be drawn in place")

	out.Reset()
	p.finish("")
	assert.Equal(t, "\r"+strings.Repeat(" ", len(first))+"\r", out.String(), "finishing should clear the progress line")
}

func TestFormatDropBytes(t *testing.T) {
	assert.Equal(t, "999 B", formatDropBytes(999))
	assert.Equal(t, "1.5 kB", formatDropBytes(1500))
	assert.Equal(t, "120.0 MB", formatDropBytes(120_000_000))
	assert.Equal(t, "2.0 GB", formatDropBytes(2_000_000_000))
}

func setDropSendFlags(t *testing.T, secret, recursive bool) {
	t.Helper()
	oldSecret, oldRecursive := dropSecret, dropRecursive
	dropSecret, dropRecursive = secret, recursive
	t.Cleanup(func() {
		dropSecret, dropRecursive = oldSecret, oldRecursive
	})
}
