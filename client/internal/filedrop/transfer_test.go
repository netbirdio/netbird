package filedrop

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func treePayload(t *testing.T, path, content string) Payload {
	t.Helper()

	p := filePayload(t, filepath.Base(path), []byte(content))
	p.Meta.Path = path
	return p
}

func TestFilesOfferRecreatesTheTree(t *testing.T) {
	srv, client, _ := startTestServer(t, ModeAutoAccept, staticResolver{key: testPeer})

	out := Outgoing{
		Files: []Payload{
			treePayload(t, "notes.md", "notes"),
			treePayload(t, "photos/a.jpg", "aaa"),
			treePayload(t, "photos/empty.txt", ""),
			treePayload(t, "photos/sub/b.jpg", "bb"),
		},
	}

	id, err := client.Send(context.Background(), testAddr, out, nil)
	require.NoError(t, err)

	offer, ok := srv.Offers().Get(testPeer, id)
	require.True(t, ok)
	require.Equal(t, StateCompleted, offer.State, "every file must have arrived")
	assert.Equal(t, KindFiles, offer.Manifest.Kind)
	assert.Equal(t, "notes.md", offer.Manifest.Files.FirstEntry, "the first top-level item must be named")
	assert.Equal(t, 2, offer.Manifest.Files.EntryCount, "every top-level item must be counted")
	assert.Equal(t, 4, offer.Manifest.Files.FileCount)

	destDir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(destDir, "photos"), 0o755))

	delivered, err := srv.Spool().Deliver(offer, destDir)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{
		filepath.Join(destDir, "notes.md"),
		filepath.Join(destDir, "photos (1)"),
	}, delivered, "an existing top-level folder must not be merged into")

	for path, want := range map[string]string{
		"notes.md":             "notes",
		"photos (1)/a.jpg":     "aaa",
		"photos (1)/empty.txt": "",
		"photos (1)/sub/b.jpg": "bb",
	} {
		got, err := os.ReadFile(filepath.Join(destDir, filepath.FromSlash(path)))
		require.NoErrorf(t, err, "%s must be delivered", path)
		assert.Equalf(t, want, string(got), "content of %s", path)
	}
}

func TestSingleFileOfferIsAFileKind(t *testing.T) {
	m, err := Outgoing{Files: []Payload{treePayload(t, "report.pdf", "pdf")}}.Manifest()
	require.NoError(t, err)

	assert.Equal(t, KindFile, m.Kind)
	assert.Equal(t, "report.pdf", m.File.Name)
	assert.Equal(t, int64(3), m.File.Size)
	assert.Equal(t, FilesSummary{}, m.Files, "a file offer must not carry a files summary")
}

func TestFilesManifestNamesOnlyTheFirstEntry(t *testing.T) {
	var files []Payload
	for _, name := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		files = append(files, treePayload(t, name+"/x.txt", "x"), treePayload(t, name+"/y.txt", "yy"))
	}

	m, err := Outgoing{Files: files}.Manifest()
	require.NoError(t, err)

	assert.Equal(t, "a", m.Files.FirstEntry, "only the first entry is named")
	assert.Equal(t, 7, m.Files.EntryCount)
	assert.Equal(t, 14, m.Files.FileCount)
	assert.Equal(t, int64(21), m.Files.TotalSize)
}

func TestOutgoingRejectsWhatTheReceiverWould(t *testing.T) {
	tests := []struct {
		name string
		out  Outgoing
	}{
		{name: "nothing", out: Outgoing{}},
		{name: "text and files", out: Outgoing{Text: "x", Files: []Payload{treePayload(t, "a", "a")}}},
		{name: "secret without text", out: Outgoing{Secret: true, Files: []Payload{treePayload(t, "a", "a")}}},
		{name: "duplicate path", out: Outgoing{Files: []Payload{treePayload(t, "d/a", "a"), treePayload(t, "d/a", "a")}}},
		{name: "split entry", out: Outgoing{Files: []Payload{
			treePayload(t, "d/a", "a"), treePayload(t, "e", "e"), treePayload(t, "d/b", "b"),
		}}},
		{name: "escaping path", out: Outgoing{Files: []Payload{treePayload(t, "../a", "a"), treePayload(t, "b", "b")}}},
		{name: "oversized text", out: Outgoing{Text: strings.Repeat("a", MaxInlineTextSize+1)}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.out.Manifest()
			assert.ErrorIs(t, err, ErrInvalidOffer)
		})
	}
}

func TestManifestValidation(t *testing.T) {
	files := func(mutate func(*FilesSummary)) Manifest {
		s := FilesSummary{FirstEntry: "a", EntryCount: 2, FileCount: 3, TotalSize: 10}
		mutate(&s)
		return Manifest{Kind: KindFiles, Files: s}
	}

	invalid := map[string]Manifest{
		"unknown kind":             {Kind: "folder"},
		"empty text":               {Kind: KindText},
		"file with text":           {Kind: KindFile, File: FileSummary{Name: "a", Size: 1}, Text: TextContent{Content: "x"}},
		"file name with separator": fileManifest("a/b", 1),
		"dot-dot file name":        fileManifest("..", 1),
		"oversized file":           fileManifest("a", MaxFileSize+1),
		"no entries":               files(func(s *FilesSummary) { s.FirstEntry, s.EntryCount = "", 0 }),
		"fewer files than entries": files(func(s *FilesSummary) { s.FileCount = 1 }),
		"too many files":           files(func(s *FilesSummary) { s.FileCount = MaxOfferFiles + 1 }),
		"unnamed entry":            files(func(s *FilesSummary) { s.FirstEntry = "" }),
		"oversized total":          files(func(s *FilesSummary) { s.TotalSize = MaxOfferSize + 1 }),
		"escaping entry":           files(func(s *FilesSummary) { s.FirstEntry = ".." }),
	}
	for name, m := range invalid {
		assert.Errorf(t, m.validate(), "%s must be refused", name)
	}

	assert.NoError(t, files(func(*FilesSummary) {}).validate())
	assert.NoError(t, fileManifest("a", MaxFileSize).validate(), "a file exactly at the limit is allowed")
	assert.NoError(t, Manifest{Kind: KindText, Text: TextContent{Content: "x", Secret: true}}.validate())
}

func TestValidRelPath(t *testing.T) {
	for path, want := range map[string]bool{
		"a":         true,
		"a/b/c.txt": true,
		"":          false,
		".":         false,
		"../a":      false,
		"a/../b":    false,
		"/a":        false,
		"a//b":      false,
		"a/":        false,
		"a\\b":      false,
		"a\x00b":    false,
	} {
		assert.Equalf(t, want, validRelPath(path), "path %q", path)
	}
}

func TestReceiverRefusesUploadsOutsideTheManifest(t *testing.T) {
	spool, err := NewSpool(t.TempDir())
	require.NoError(t, err)

	store := NewOfferStore(time.Minute)
	r := &receiver{offers: store, policy: NewPolicyStore(testProfile), spool: spool}
	sender := senderIdentity{key: testPeer}

	manifest := Manifest{Kind: KindFiles, Files: FilesSummary{
		FirstEntry: "a", EntryCount: 1, FileCount: 2, TotalSize: 4,
	}}
	offer := store.Add(testPeer, "sender", manifest, DecisionAccepted)
	require.NoError(t, spool.Prepare(offer.ID))

	upload := func(index int, path, content string) error {
		req := uploadRequest{index: index, path: path, size: int64(len(content))}
		return r.upload(sender, offer.ID, req, strings.NewReader(content))
	}

	require.ErrorIs(t, upload(0, "b/x", "xx"), ErrInvalidOffer, "an entry the offer did not name must be refused")
	require.ErrorIs(t, upload(1, "a/x", "xx"), ErrInvalidOffer, "files must arrive in order")
	require.ErrorIs(t, upload(0, "a/x", "xxxxx"), ErrInvalidOffer, "a file past the announced total must be refused")

	require.NoError(t, upload(0, "a/x", "xx"))
	require.ErrorIs(t, upload(1, "c/y", "yy"), ErrInvalidOffer, "a second entry past the announced count must be refused")
	require.NoError(t, upload(1, "a/y", "yy"))

	current, ok := store.Get(testPeer, offer.ID)
	require.True(t, ok)
	assert.Equal(t, StateCompleted, current.State, "the offer completes once every announced file arrived")
}

func TestReceiverFailsAnOfferThatFallsShortOfItsTotal(t *testing.T) {
	spool, err := NewSpool(t.TempDir())
	require.NoError(t, err)

	store := NewOfferStore(time.Minute)
	notifier := &recordingNotifier{}
	r := &receiver{offers: store, policy: NewPolicyStore(testProfile), spool: spool, notifier: notifier}

	manifest := Manifest{Kind: KindFiles, Files: FilesSummary{
		FirstEntry: "a", EntryCount: 1, FileCount: 1, TotalSize: 10,
	}}
	offer := store.Add(testPeer, "sender", manifest, DecisionAccepted)
	require.NoError(t, spool.Prepare(offer.ID))

	req := uploadRequest{index: 0, path: "a/x", size: 2}
	err = r.upload(senderIdentity{key: testPeer}, offer.ID, req, strings.NewReader("xx"))
	require.ErrorIs(t, err, ErrInvalidOffer)

	_, completed, failed, _ := notifier.snapshot()
	assert.Empty(t, completed, "a short offer must not be delivered")
	assert.Len(t, failed, 1, "a short offer must fail")
}

func TestHeadReportsAFinishedFileAsComplete(t *testing.T) {
	srv, client, _ := startTestServer(t, ModeAutoAccept, staticResolver{key: testPeer})

	id, err := client.Send(context.Background(), testAddr, Outgoing{Files: []Payload{
		treePayload(t, "d/a", "aaa"), treePayload(t, "d/b", "bb"),
	}}, nil)
	require.NoError(t, err)

	srv.mu.RLock()
	base := "http://" + srv.listener.Addr().String()
	srv.mu.RUnlock()

	_, complete, err := client.confirmedOffset(context.Background(), base, id, 0)
	require.NoError(t, err)
	assert.True(t, complete, "a delivered file must probe as complete")
}

func TestSecretTextStaysOffTheDisk(t *testing.T) {
	store := newMemStore()

	history := LoadHistory(store)
	history.Upsert(Transfer{
		ID:       "secret",
		State:    StateCompleted,
		Manifest: Manifest{Kind: KindText, Text: TextContent{Content: "hunter2", Secret: true}},
	})
	history.Upsert(Transfer{
		ID:       "plain",
		State:    StateCompleted,
		Manifest: Manifest{Kind: KindText, Text: TextContent{Content: "hello"}},
	})

	live, ok := history.Get("secret")
	require.True(t, ok)
	assert.Equal(t, "hunter2", live.Manifest.Text.Content, "the running process keeps the secret")

	raw, ok := store.sections[namespaceHistory]
	require.True(t, ok)
	assert.NotContains(t, string(raw), "hunter2", "a secret must never be written to the store")

	reloaded := LoadHistory(store)
	secret, ok := reloaded.Get("secret")
	require.True(t, ok, "the entry itself survives a restart")
	assert.True(t, secret.Manifest.Text.Secret)
	assert.Empty(t, secret.Manifest.Text.Content, "the content is gone after a restart")

	plain, ok := reloaded.Get("plain")
	require.True(t, ok)
	assert.Equal(t, "hello", plain.Manifest.Text.Content, "a plain text is kept")
}

func TestUploadPathTravelsEscaped(t *testing.T) {
	srv, client, _ := startTestServer(t, ModeAutoAccept, staticResolver{key: testPeer})

	name := "név ü/ä%20b.txt"
	id, err := client.Send(context.Background(), testAddr, Outgoing{Files: []Payload{
		treePayload(t, name, "data"), treePayload(t, "z", "z"),
	}}, nil)
	require.NoError(t, err)

	f, err := os.Open(srv.FileSpool().Path(id, 0, name))
	require.NoError(t, err)
	defer func() {
		require.NoError(t, f.Close())
	}()
	got, err := io.ReadAll(f)
	require.NoError(t, err)
	assert.Equal(t, "data", string(got), "a non-ASCII path must arrive intact")
}
