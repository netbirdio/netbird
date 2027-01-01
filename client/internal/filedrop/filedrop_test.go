package filedrop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/profilemanager"
)

const (
	testPeer    = PeerKey("peer-pubkey")
	testProfile = profilemanager.ID("test-profile")
)

type staticResolver struct {
	key     PeerKey
	name    string
	unknown bool
}

func (r staticResolver) ResolvePeer(netip.Addr) (PeerKey, string, bool) {
	if r.unknown {
		return "", "", false
	}
	return r.key, r.name, true
}

type recordingNotifier struct {
	mu        sync.Mutex
	offers    []Offer
	completed []Offer
	failed    []Offer
	withdrawn []Offer
	progress  int
}

func (n *recordingNotifier) OnOffer(o Offer) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.offers = append(n.offers, o)
}

func (n *recordingNotifier) OnProgress(Offer) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.progress++
}

func (n *recordingNotifier) OnCompleted(o Offer) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.completed = append(n.completed, o)
	return nil
}

func (n *recordingNotifier) OnFailed(o Offer, _ error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.failed = append(n.failed, o)
}

func (n *recordingNotifier) OnWithdrawn(o Offer) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.withdrawn = append(n.withdrawn, o)
}

func (n *recordingNotifier) snapshot() (offers, completed, failed, withdrawn []Offer) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]Offer(nil), n.offers...), append([]Offer(nil), n.completed...),
		append([]Offer(nil), n.failed...), append([]Offer(nil), n.withdrawn...)
}

func startTestServer(t *testing.T, mode Mode, resolver PeerResolver) (*Server, *Client, *recordingNotifier) {
	t.Helper()

	policy := NewPolicyStore(testProfile)
	require.NoError(t, policy.Set(Policy{Mode: mode, DestinationDir: t.TempDir()}))

	notifier := &recordingNotifier{}
	srv, err := NewServer(ServerConfig{
		SpoolDir: t.TempDir(),
		Policy:   policy,
		Resolver: resolver,
		Notifier: notifier,
		OfferTTL: 5 * time.Second,
	})
	require.NoError(t, err, "server setup must succeed")

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	require.NoError(t, srv.Start(ctx, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 0)))
	t.Cleanup(func() {
		require.NoError(t, srv.Stop())
	})

	srv.mu.RLock()
	addr := srv.listener.Addr().String()
	srv.mu.RUnlock()

	client, err := NewClient(ClientConfig{
		SenderName:   "sender",
		PollTimeout:  2 * time.Second,
		OfferTimeout: 5 * time.Second,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	})
	require.NoError(t, err, "client setup must succeed")

	return srv, client, notifier
}

func filePayload(t *testing.T, name string, content []byte) Payload {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, content, 0o600))

	return Payload{
		Meta: FileMeta{Path: name, Size: int64(len(content)), ContentType: "application/octet-stream"},
		Open: func(offset int64) (io.ReadCloser, error) {
			f, err := os.Open(path)
			if err != nil {
				return nil, err
			}
			if _, err := f.Seek(offset, io.SeekStart); err != nil {
				_ = f.Close()
				return nil, err
			}
			return f, nil
		},
	}
}

var testAddr = netip.AddrPortFrom(netip.AddrFrom4([4]byte{100, 64, 0, 1}), Port)

func fileManifest(name string, size int64) Manifest {
	return Manifest{Kind: KindFile, File: FileSummary{Name: name, Size: size}}
}

func stagePartial(t *testing.T, store *OfferStore, spool Sink, id OfferID, path string, size int64, content string) {
	t.Helper()

	_, _, err := store.beginUpload(testPeer, id, uploadRequest{index: 0, path: path, size: size})
	require.NoError(t, err)
	written, err := spool.Write(id, 0, path, 0, strings.NewReader(content), size)
	require.NoError(t, err)
	_, _, ok := store.endUpload(id, written)
	require.True(t, ok)
}

func TestAutoAcceptTransfersPayload(t *testing.T) {
	srv, client, notifier := startTestServer(t, ModeAutoAccept, staticResolver{key: testPeer, name: "laptop"})

	content := []byte(strings.Repeat("netbird", 1000))
	payload := filePayload(t, "report.bin", content)

	var lastSent int64
	id, err := client.Send(context.Background(), testAddr, Outgoing{Files: []Payload{payload}}, func(sent int64) {
		lastSent = sent
	})
	require.NoError(t, err)
	require.NotEmpty(t, id, "receiver must return an offer id")

	assert.Equal(t, int64(len(content)), lastSent, "progress must reach the full payload size")

	staged, err := os.ReadFile(srv.FileSpool().Path(id, 0, "report.bin"))
	require.NoError(t, err)
	assert.Equal(t, content, staged, "staged bytes should match what was sent")

	offer, ok := srv.Offers().Get(testPeer, id)
	require.True(t, ok, "offer must still be tracked")
	assert.Equal(t, StateCompleted, offer.State, "offer should be completed")
	assert.Equal(t, "laptop", offer.SenderName, "sender name should come from the resolver")

	_, completed, _, _ := notifier.snapshot()
	require.Len(t, completed, 1, "one completion event expected")
	assert.Equal(t, id, completed[0].ID)
}

func TestAskModeAcceptReleasesUpload(t *testing.T) {
	srv, client, notifier := startTestServer(t, ModeAsk, staticResolver{key: testPeer})

	content := []byte("consent required")
	payload := filePayload(t, "note.txt", content)

	go func() {
		for {
			offers, _, _, _ := notifier.snapshot()
			if len(offers) > 0 {
				srv.Offers().Decide(offers[0].ID, DecisionAccepted)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()

	id, err := client.Send(context.Background(), testAddr, Outgoing{Files: []Payload{payload}}, nil)
	require.NoError(t, err)

	staged, err := os.ReadFile(srv.FileSpool().Path(id, 0, "note.txt"))
	require.NoError(t, err)
	assert.Equal(t, content, staged, "payload should arrive after acceptance")

	offers, _, _, _ := notifier.snapshot()
	require.Len(t, offers, 1, "the pending offer must be raised exactly once")
	assert.Equal(t, DecisionPending, offers[0].Decision, "the raised offer starts pending")
}

func TestAskModeDeclineKeepsPayloadOut(t *testing.T) {
	srv, client, notifier := startTestServer(t, ModeAsk, staticResolver{key: testPeer})

	go func() {
		for {
			offers, _, _, _ := notifier.snapshot()
			if len(offers) > 0 {
				srv.Offers().Decide(offers[0].ID, DecisionDeclined)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()

	id, err := client.Send(context.Background(), testAddr, Outgoing{Files: []Payload{filePayload(t, "x.bin", []byte("data"))}}, nil)
	require.ErrorIs(t, err, ErrDeclined, "sender must see the decline")

	_, statErr := os.Stat(srv.FileSpool().Path(id, 0, "x.bin"))
	assert.True(t, os.IsNotExist(statErr), "declined payload must never be staged")
}

func TestOffModeRefusesOffer(t *testing.T) {
	_, client, notifier := startTestServer(t, ModeOff, staticResolver{key: testPeer})

	_, err := client.Send(context.Background(), testAddr, Outgoing{Files: []Payload{filePayload(t, "x.bin", []byte("data"))}}, nil)
	require.ErrorIs(t, err, ErrRefused, "an off receiver must refuse the offer")

	offers, _, _, _ := notifier.snapshot()
	assert.Empty(t, offers, "a refused offer must not reach the user")
}

func TestUnknownSenderIsRefused(t *testing.T) {
	_, client, _ := startTestServer(t, ModeAutoAccept, staticResolver{unknown: true})

	_, err := client.Send(context.Background(), testAddr, Outgoing{Files: []Payload{filePayload(t, "x.bin", []byte("data"))}}, nil)
	require.ErrorIs(t, err, ErrRefused, "an unresolvable source address must be refused")
}

func TestUploadResumesFromConfirmedOffset(t *testing.T) {
	srv, client, _ := startTestServer(t, ModeAutoAccept, staticResolver{key: testPeer})

	content := []byte(strings.Repeat("resume", 500))
	payload := filePayload(t, "big.bin", content)

	offer := srv.Offers().Add(testPeer, "", fileManifest("big.bin", payload.Meta.Size), DecisionAccepted)
	require.NoError(t, srv.Spool().Prepare(offer.ID))

	half := int64(len(content) / 2)
	stagePartial(t, srv.Offers(), srv.Spool(), offer.ID, "big.bin", payload.Meta.Size, string(content[:half]))

	srv.mu.RLock()
	base := "http://" + srv.listener.Addr().String()
	srv.mu.RUnlock()

	confirmed, complete, err := client.confirmedOffset(context.Background(), base, offer.ID, 0)
	require.NoError(t, err)
	require.False(t, complete, "a half-staged file is not complete")
	require.Equal(t, half, confirmed, "receiver must report the staged prefix")

	require.NoError(t, client.putFile(context.Background(), base, offer.ID, 0, payload, confirmed, nil))

	staged, err := os.ReadFile(srv.FileSpool().Path(offer.ID, 0, "big.bin"))
	require.NoError(t, err)
	assert.Equal(t, content, staged, "resumed upload must reconstruct the full payload")
}

func TestUploadIsBoundedByAnnouncedSize(t *testing.T) {
	srv, _, _ := startTestServer(t, ModeAutoAccept, staticResolver{key: testPeer})

	// The request is issued raw: the stdlib client refuses to send a body that
	announced := int64(10)
	offer := srv.Offers().Add(testPeer, "", fileManifest("lie.bin", announced), DecisionAccepted)
	require.NoError(t, srv.Spool().Prepare(offer.ID))

	srv.mu.RLock()
	addr := srv.listener.Addr().String()
	srv.mu.RUnlock()

	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer func() {
		_ = conn.Close()
	}()

	oversized := strings.Repeat("A", 100)
	request := "PUT /v1/offers/" + string(offer.ID) + "/files/0?offset=0 HTTP/1.1\r\n" +
		"Host: filedrop\r\nNetbird-Path: lie.bin\r\nContent-Length: 100\r\nConnection: close\r\n\r\n" + oversized
	_, err = conn.Write([]byte(request))
	require.NoError(t, err)

	response, err := io.ReadAll(conn)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(response), "HTTP/1.1 400"), "an upload over the announced size must be refused")

	_, statErr := os.Stat(srv.FileSpool().Path(offer.ID, 0, "lie.bin"))
	assert.True(t, os.IsNotExist(statErr), "nothing of a refused upload may be staged")
}

func TestWithdrawIsRefusedOnceTheOfferCompleted(t *testing.T) {
	spool, err := NewSpool(t.TempDir())
	require.NoError(t, err)

	store := NewOfferStore(time.Minute)
	notifier := &recordingNotifier{}
	r := &receiver{offers: store, policy: NewPolicyStore(testProfile), spool: spool, notifier: notifier}

	content := "payload"
	offer := store.Add(testPeer, "sender", fileManifest("a.txt", int64(len(content))), DecisionAccepted)
	require.NoError(t, spool.Prepare(offer.ID))
	stagePartial(t, store, spool, offer.ID, "a.txt", int64(len(content)), content)

	_, ok := store.Complete(offer.ID)
	require.True(t, ok, "the offer completes once fully staged")

	err = r.withdraw(senderIdentity{key: testPeer}, offer.ID)
	require.ErrorIs(t, err, ErrNotAccepted, "a completed offer must not be withdrawn")

	staged, serr := spool.Received(offer.ID, 0, "a.txt")
	require.NoError(t, serr)
	assert.Equal(t, int64(len(content)), staged, "the staged payload must survive the withdrawal")
}

func TestOfferLockSerialisesTheSameOfferOnly(t *testing.T) {
	var locks offerLocks

	release := locks.lock(OfferID("a"))

	// A different offer must not be held up by it.
	other := make(chan struct{})
	go func() {
		locks.lock(OfferID("b"))()
		close(other)
	}()
	select {
	case <-other:
	case <-time.After(2 * time.Second):
		t.Fatal("a second offer must not block on another offer's lock")
	}

	// The same offer must wait until the holder releases.
	same := make(chan struct{})
	go func() {
		locks.lock(OfferID("a"))()
		close(same)
	}()
	select {
	case <-same:
		t.Fatal("the same offer must not be entered while it is held")
	case <-time.After(100 * time.Millisecond):
	}

	release()
	select {
	case <-same:
	case <-time.After(2 * time.Second):
		t.Fatal("releasing must let the waiter through")
	}

	locks.mu.Lock()
	held := len(locks.locks)
	locks.mu.Unlock()
	assert.Zero(t, held, "released offers must not be retained in the lock map")
}

func TestDeliverHoldsTheOfferLockAgainstRemove(t *testing.T) {
	spool, err := NewSpool(t.TempDir())
	require.NoError(t, err)

	store := NewOfferStore(time.Minute)
	content := strings.Repeat("Z", 8<<10)
	offer := store.Add(testPeer, "sender", fileManifest("a.bin", int64(len(content))), DecisionAccepted)
	require.NoError(t, spool.Prepare(offer.ID))
	_, err = spool.Write(offer.ID, 0, "a.bin", 0, strings.NewReader(content), int64(len(content)))
	require.NoError(t, err)

	full, ok := store.Get(testPeer, offer.ID)
	require.True(t, ok)

	// Hold the offer's lock the way a running Deliver does, then let a
	// withdrawal's Remove race it: the removal must wait rather than pull the
	// staged bytes out from under the copy.
	release := spool.lock(offer.ID)

	removed := make(chan struct{})
	go func() {
		spool.Remove(offer.ID)
		close(removed)
	}()

	select {
	case <-removed:
		t.Fatal("Remove must block while the offer lock is held")
	case <-time.After(100 * time.Millisecond):
	}
	release()

	delivered, derr := spool.Deliver(full, t.TempDir())
	require.NoError(t, derr)
	require.Len(t, delivered, 1)

	info, serr := os.Stat(delivered[0])
	require.NoError(t, serr)
	assert.Equal(t, int64(len(content)), info.Size(), "the delivered payload must be whole")

	<-removed
}

func TestCancelWithdrawsPendingOffer(t *testing.T) {
	srv, client, notifier := startTestServer(t, ModeAsk, staticResolver{key: testPeer})

	sendCtx, cancelSend := context.WithCancel(context.Background())
	defer cancelSend()

	go func() {
		_, _ = client.Send(sendCtx, testAddr, Outgoing{Files: []Payload{filePayload(t, "x.bin", []byte("data"))}}, nil)
	}()

	var id OfferID
	require.Eventually(t, func() bool {
		offers, _, _, _ := notifier.snapshot()
		if len(offers) == 0 {
			return false
		}
		id = offers[0].ID
		return true
	}, 3*time.Second, 10*time.Millisecond, "offer must reach the receiver")

	require.NoError(t, client.Cancel(context.Background(), testAddr, id))

	_, ok := srv.Offers().Get(testPeer, id)
	assert.False(t, ok, "a withdrawn offer must be dropped")

	_, _, _, withdrawn := notifier.snapshot()
	require.Len(t, withdrawn, 1, "the consent prompt must be withdrawn")
	assert.Equal(t, id, withdrawn[0].ID)
}

func TestTextPayloadStaysInline(t *testing.T) {
	srv, client, _ := startTestServer(t, ModeAutoAccept, staticResolver{key: testPeer})

	id, err := client.Send(context.Background(), testAddr, Outgoing{Text: "hello peer"}, nil)
	require.NoError(t, err)

	offer, ok := srv.Offers().Get(testPeer, id)
	require.True(t, ok)
	assert.Equal(t, KindText, offer.Manifest.Kind, "the offer must announce text")
	assert.Equal(t, "hello peer", offer.Manifest.Text.Content, "text must arrive in the offer itself")
	assert.Equal(t, StateCompleted, offer.State, "a text-only offer completes without an upload")

	entries, err := os.ReadDir(srv.FileSpool().OfferDir(id))
	require.NoError(t, err)
	assert.Empty(t, entries, "text must not be written to the spool")
}

func TestOfferExpiresWithoutDecision(t *testing.T) {
	policy := NewPolicyStore(testProfile)
	require.NoError(t, policy.SetMode(ModeAsk))

	srv, err := NewServer(ServerConfig{
		SpoolDir: t.TempDir(),
		Policy:   policy,
		Resolver: staticResolver{key: testPeer},
		OfferTTL: 100 * time.Millisecond,
	})
	require.NoError(t, err)

	offer := srv.Offers().Add(testPeer, "", fileManifest("x", 1), DecisionPending)

	awaited, err := srv.Offers().Await(context.Background(), testPeer, offer.ID)
	require.NoError(t, err)
	assert.Equal(t, DecisionExpired, awaited.Decision, "an unanswered offer must expire")
	assert.Equal(t, StateExpired, awaited.State)
}

func TestDecideIsFinal(t *testing.T) {
	store := NewOfferStore(time.Minute)
	offer := store.Add(testPeer, "", fileManifest("x", 1), DecisionPending)

	_, ok := store.Decide(offer.ID, DecisionDeclined)
	require.True(t, ok, "the first decision must be recorded")

	_, ok = store.Decide(offer.ID, DecisionAccepted)
	assert.False(t, ok, "a decided offer must not be revived")

	current, ok := store.Get(testPeer, offer.ID)
	require.True(t, ok)
	assert.Equal(t, DecisionDeclined, current.Decision, "the original decision must stand")
}

func TestOfferIsScopedToItsSender(t *testing.T) {
	store := NewOfferStore(time.Minute)
	offer := store.Add(testPeer, "", fileManifest("x", 1), DecisionAccepted)

	_, ok := store.Get("other-peer", offer.ID)
	assert.False(t, ok, "another peer must not see the offer")

	_, err := store.Await(context.Background(), "other-peer", offer.ID)
	assert.ErrorIs(t, err, ErrOfferNotFound, "another peer must not poll the offer")
}

func TestBlockingASenderStopsAnAcceptedUpload(t *testing.T) {
	policy := NewPolicyStore(testProfile)
	require.NoError(t, policy.Set(Policy{Mode: ModeAutoAccept}))

	spool, err := NewSpool(t.TempDir())
	require.NoError(t, err)

	store := NewOfferStore(time.Minute)
	r := &receiver{offers: store, policy: policy, spool: spool}

	content := strings.Repeat("x", 512<<10)
	offer := store.Add(testPeer, "sender", fileManifest("a.bin", int64(len(content))), DecisionAccepted)
	require.NoError(t, spool.Prepare(offer.ID))

	require.NoError(t, policy.SetSenderRule(testPeer, SenderRuleBlock))

	req := uploadRequest{index: 0, path: "a.bin", size: int64(len(content))}
	err = r.upload(senderIdentity{key: testPeer}, offer.ID, req, strings.NewReader(content))
	require.ErrorIs(t, err, ErrNotAccepted, "a blocked sender must not keep uploading")

	staged, serr := spool.Received(offer.ID, 0, "a.bin")
	require.NoError(t, serr)
	assert.Less(t, staged, int64(len(content)), "the copy must stop short of the announced size")
}

func TestBlockingASenderRevokesAnAcceptedOffer(t *testing.T) {
	mgr, err := NewManager(ManagerConfig{Profile: testProfile, DataDir: t.TempDir()})
	require.NoError(t, err)
	require.NoError(t, mgr.Policy().Set(Policy{Mode: ModeAutoAccept}))

	srv, err := NewServer(ServerConfig{
		SpoolDir: t.TempDir(),
		Policy:   mgr.Policy(),
		Resolver: staticResolver{key: testPeer},
		Notifier: mgr,
	})
	require.NoError(t, err)

	mgr.mu.Lock()
	mgr.server = srv
	mgr.mu.Unlock()

	offer := srv.Offers().Add(testPeer, "sender", fileManifest("a.bin", 10), DecisionAccepted)
	require.NoError(t, srv.Spool().Prepare(offer.ID))
	mgr.OnOffer(offer)

	require.NoError(t, mgr.SetSenderRule(testPeer, SenderRuleBlock))

	current, ok := srv.Offers().Get(testPeer, offer.ID)
	require.True(t, ok)
	assert.NotEqual(t, DecisionAccepted, current.Decision, "an accepted offer must lose its consent")

	transfer, ok := mgr.history.Get(offer.ID)
	require.True(t, ok)
	assert.True(t, transfer.terminal(), "the transfer must be settled, not left running")
}

func TestPolicyEvaluation(t *testing.T) {
	store := NewPolicyStore(testProfile)
	require.NoError(t, store.Set(Policy{Mode: ModeAsk}))

	assert.Equal(t, ModeAsk, store.Evaluate(testPeer), "unknown senders are asked about")

	require.NoError(t, store.SetSenderRule(testPeer, SenderRuleBlock))
	assert.Equal(t, ModeOff, store.Evaluate(testPeer), "a blocked sender is refused")

	require.NoError(t, store.SetSenderRule(testPeer, SenderRuleAlwaysAccept))
	assert.Equal(t, ModeAutoAccept, store.Evaluate(testPeer), "an always-accept sender skips the prompt")

	require.NoError(t, store.SetSenderRule(testPeer, SenderRuleDefault))
	assert.Equal(t, ModeAsk, store.Evaluate(testPeer), "clearing the rule restores the base mode")
}

func TestPolicyRejectsUnknownModeAndDeniesOnCorruptRule(t *testing.T) {
	store := NewPolicyStore(testProfile)

	require.Error(t, store.SetMode(Mode(200)), "an unknown mode must be rejected")
	assert.Equal(t, ModeAsk, store.Get().Mode, "the rejected mode must not be applied")

	require.NoError(t, store.SetSenderRule(testPeer, SenderRule(200)))
	assert.Equal(t, ModeOff, store.Evaluate(testPeer), "an unrecognized rule must deny")
}

type memStore struct {
	mu       sync.Mutex
	sections map[string][]byte
	loadErr  error
}

func newMemStore() *memStore {
	return &memStore{sections: map[string][]byte{}}
}

func (s *memStore) Get(namespace string, v any) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return false, s.loadErr
	}
	raw, ok := s.sections[namespace]
	if !ok {
		return false, nil
	}
	return true, json.Unmarshal(raw, v)
}

func (s *memStore) Put(namespace string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sections[namespace] = raw
	return nil
}

func TestPolicyIsScopedPerProfile(t *testing.T) {
	work, home := profilemanager.ID("work"), profilemanager.ID("home")
	workPrefs, homePrefs := newMemStore(), newMemStore()

	workStore := LoadPolicyStore(work, workPrefs)
	require.NoError(t, workStore.SetMode(ModeOff))
	require.NoError(t, workStore.SetSenderRule(testPeer, SenderRuleBlock))

	homeStore := LoadPolicyStore(home, homePrefs)
	assert.Equal(t, ModeAsk, homeStore.Get().Mode, "another profile keeps the default mode")
	assert.Equal(t, ModeAsk, homeStore.Evaluate(testPeer), "a block in one profile must not apply to another")

	reloaded := LoadPolicyStore(work, workPrefs)
	assert.Equal(t, ModeOff, reloaded.Get().Mode, "the profile's mode must survive a reload")
	assert.Equal(t, ModeOff, reloaded.Evaluate(testPeer), "the profile's sender rule must survive a reload")
}

func TestPolicyFallsBackToDefaultsOnLoadFailure(t *testing.T) {
	prefs := newMemStore()
	prefs.loadErr = errors.New("store unavailable")

	store := LoadPolicyStore(testProfile, prefs)

	assert.Equal(t, ModeAsk, store.Get().Mode, "an unreadable policy must not open the device up")
	assert.Equal(t, ModeAsk, store.Evaluate(testPeer), "the safe default applies to unknown senders")
}

func TestPolicyRejectsStoredInvalidModeOnLoad(t *testing.T) {
	prefs := newMemStore()
	require.NoError(t, prefs.Put(namespacePolicy, Policy{Mode: Mode(200)}))

	store := LoadPolicyStore(testProfile, prefs)

	assert.Equal(t, ModeAsk, store.Get().Mode, "a corrupted stored mode must fall back to the default")
}

func TestStoreKeepsPolicyAndHistoryApart(t *testing.T) {
	prefs := newMemStore()

	mgr, err := NewManager(ManagerConfig{Profile: testProfile, DataDir: t.TempDir(), Store: prefs})
	require.NoError(t, err)
	require.NoError(t, mgr.Policy().SetMode(ModeAutoAccept))
	require.NoError(t, mgr.SetDestinationDir("/tmp/received"))
	mgr.history.Upsert(Transfer{ID: "offer-1", PeerKey: testPeer, State: StateCompleted})
	require.NoError(t, mgr.Close())

	reloaded, err := NewManager(ManagerConfig{Profile: testProfile, DataDir: t.TempDir(), Store: prefs})
	require.NoError(t, err)
	defer func() { require.NoError(t, reloaded.Close()) }()

	assert.Equal(t, ModeAutoAccept, reloaded.Policy().Get().Mode, "the policy must survive a reload")
	assert.Equal(t, "/tmp/received", reloaded.DestinationDir(), "the destination must survive a reload")
	require.Len(t, reloaded.Transfers(), 1, "the history must survive a reload")
	assert.Equal(t, OfferID("offer-1"), reloaded.Transfers()[0].ID)
}

func TestHistoryDropsOldestTerminalEntriesOverCap(t *testing.T) {
	history := LoadHistory(newMemStore())

	for i := 0; i < historyCap+10; i++ {
		history.Upsert(Transfer{ID: OfferID(fmt.Sprintf("offer-%d", i)), State: StateCompleted})
	}

	entries := history.List()
	require.Len(t, entries, historyCap, "the log must stay bounded")
	assert.Equal(t, OfferID(fmt.Sprintf("offer-%d", historyCap+9)), entries[0].ID, "the newest entry stays")
}

func TestHistoryKeepsLiveTransfersOverCap(t *testing.T) {
	history := LoadHistory(newMemStore())

	history.Upsert(Transfer{ID: "live", State: StateTransferring})
	for i := 0; i < historyCap+5; i++ {
		history.Upsert(Transfer{ID: OfferID(fmt.Sprintf("done-%d", i)), State: StateCompleted})
	}

	_, ok := history.Get("live")
	assert.True(t, ok, "a transfer still running must not be pruned")
}

func TestHistorySettlesTransfersInterruptedByRestart(t *testing.T) {
	store := newMemStore()

	history := LoadHistory(store)
	history.Upsert(Transfer{ID: "pending", State: StatePending})
	history.Upsert(Transfer{ID: "moving", State: StateTransferring})
	history.Upsert(Transfer{ID: "done", State: StateCompleted})
	history.Upsert(Transfer{ID: "refused", State: StateDeclined})

	// A fresh load stands in for the next process: nothing survives to finish
	// whatever was still moving.
	reloaded := LoadHistory(store)

	for _, tc := range []struct {
		id     OfferID
		state  State
		reason FailureReason
	}{
		{"pending", StateFailed, ReasonInterrupted},
		{"moving", StateFailed, ReasonInterrupted},
		{"done", StateCompleted, ReasonNone},
		{"refused", StateDeclined, ReasonNone},
	} {
		entry, ok := reloaded.Get(tc.id)
		require.True(t, ok, "entry %s must survive the reload", tc.id)
		assert.Equal(t, tc.state, entry.State, "state of %s", tc.id)
		assert.Equal(t, tc.reason, entry.Reason, "reason of %s", tc.id)
	}

	// The settled states are written back, so a third start sees them as final
	// rather than settling them again.
	third := LoadHistory(store)
	entry, ok := third.Get("moving")
	require.True(t, ok)
	assert.Equal(t, StateFailed, entry.State)
}

func TestSpoolWriteTruncatesStaleTail(t *testing.T) {
	spool, err := NewSpool(t.TempDir())
	require.NoError(t, err)

	id := OfferID("offer")
	require.NoError(t, spool.Prepare(id))

	_, err = spool.Write(id, 0, "f.bin", 0, strings.NewReader("AAAAAAAAAA"), 10)
	require.NoError(t, err)

	total, err := spool.Write(id, 0, "f.bin", 2, strings.NewReader("BB"), 10)
	require.NoError(t, err)
	assert.Equal(t, int64(4), total, "staged size follows the resumed write")

	staged, err := os.ReadFile(spool.Path(id, 0, "f.bin"))
	require.NoError(t, err)
	assert.Equal(t, "AABB", string(staged), "stale bytes past the offset must be dropped")
}

func TestSpoolCleanupDropsStalePartials(t *testing.T) {
	spool, err := NewSpool(t.TempDir())
	require.NoError(t, err)

	stale, fresh := OfferID("stale"), OfferID("fresh")
	require.NoError(t, spool.Prepare(stale))
	require.NoError(t, spool.Prepare(fresh))

	old := time.Now().Add(-2 * time.Hour)
	require.NoError(t, os.Chtimes(spool.OfferDir(stale), old, old))

	spool.Cleanup(time.Hour, time.Now())

	_, err = os.Stat(spool.OfferDir(stale))
	assert.True(t, os.IsNotExist(err), "the stale offer dir must be removed")

	_, err = os.Stat(spool.OfferDir(fresh))
	assert.NoError(t, err, "a recent offer dir must survive")
}

func TestSanitizeFileNameStripsRenderingControls(t *testing.T) {
	// U+202E makes a file manager render the rest of the name reversed, so
	// "gpj.exe" reads as though it ended in ".jpg".
	got := sanitizeFileName("\u202egpj.exe", 0)
	assert.Equal(t, "gpj.exe", got, "a bidi override must not survive into the delivered name")
	assert.NotContains(t, got, "\u202e")

	assert.Equal(t, "report.pdf", sanitizeFileName("re\u200eport.pdf", 0),
		"a bidi mark must be dropped without eating the rest of the name")
	assert.Equal(t, "notes.txt", sanitizeFileName("no\x00tes.txt", 0),
		"a NUL must be dropped rather than refused by the filesystem")

	assert.Equal(t, "file-3", sanitizeFileName("\u202e\u2066", 3),
		"a name that is nothing but controls falls back to the index")
}

func TestSanitizeFileNameBoundsTheNameLength(t *testing.T) {
	long := strings.Repeat("a", 400) + ".txt"
	got := sanitizeFileName(long, 0)

	assert.LessOrEqual(t, len(got), maxDeliveredNameBytes, "the name must fit a filesystem entry")
	assert.True(t, strings.HasSuffix(got, ".txt"), "the extension must survive truncation")

	// A multibyte stem must not be cut through a rune.
	multi := strings.Repeat("é", 300) + ".txt"
	got = sanitizeFileName(multi, 0)
	assert.LessOrEqual(t, len(got), maxDeliveredNameBytes)
	assert.True(t, utf8.ValidString(got), "truncation must leave valid UTF-8")

	assert.Equal(t, "short.txt", sanitizeFileName("short.txt", 0), "a normal name is untouched")
}

func TestDeliverReportsWhatLandedWhenOneItemFails(t *testing.T) {
	spool, err := NewSpool(t.TempDir())
	require.NoError(t, err)
	destDir := t.TempDir()

	store := NewOfferStore(time.Minute)
	manifest := Manifest{Kind: KindFiles, Files: FilesSummary{
		FirstEntry: "first.txt", EntryCount: 3, FileCount: 3, TotalSize: 8,
	}}
	offer := store.Add(testPeer, "sender", manifest, DecisionAccepted)
	require.NoError(t, spool.Prepare(offer.ID))

	for i, name := range []string{"first.txt", "third.txt"} {
		_, err = spool.Write(offer.ID, i, name, 0, strings.NewReader("data"), 4)
		require.NoError(t, err)
	}

	// A staged entry that is not a regular file cannot be delivered; the spool
	// never holds one, so it stands in for an entry whose delivery breaks.
	if err := os.Symlink("first.txt", filepath.Join(spool.OfferDir(offer.ID), "second.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	full, ok := store.Get(testPeer, offer.ID)
	require.True(t, ok)

	delivered, derr := spool.Deliver(full, destDir)
	require.Error(t, derr, "the broken entry must be reported")
	assert.Contains(t, derr.Error(), "second.txt", "the error must name what failed")

	require.Len(t, delivered, 2, "the entries that landed must be reported, not discarded")
	for _, p := range delivered {
		_, serr := os.Stat(p)
		require.NoErrorf(t, serr, "a reported path must exist: %s", p)
	}

	names := map[string]bool{}
	entries, err := os.ReadDir(destDir)
	require.NoError(t, err)
	for _, e := range entries {
		names[e.Name()] = true
	}
	assert.True(t, names["first.txt"], "the entry before the failure must be delivered")
	assert.True(t, names["third.txt"], "the entry after the failure must still be attempted")
}

func TestParseOfferPath(t *testing.T) {
	tests := []struct {
		path     string
		id       OfferID
		index    int
		hasIndex bool
		wantErr  bool
	}{
		{path: "/v1/offers/abc", id: "abc"},
		{path: "/v1/offers/abc/files/3", id: "abc", index: 3, hasIndex: true},
		{path: "/v1/offers/", wantErr: true},
		{path: "/v1/offers/abc/files", wantErr: true},
		{path: "/v1/offers/abc/other/1", wantErr: true},
		{path: "/v1/offers/abc/files/-1", wantErr: true},
		{path: "/v1/offers/abc/files/x", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			id, index, hasIndex, err := parseOfferPath(tc.path)
			if tc.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.id, id)
			assert.Equal(t, tc.index, index)
			assert.Equal(t, tc.hasIndex, hasIndex)
		})
	}
}

func TestOfferStoreBoundsOffersPerSender(t *testing.T) {
	policy := NewPolicyStore(testProfile)
	require.NoError(t, policy.Set(Policy{Mode: ModeAsk}))

	spool, err := NewSpool(t.TempDir())
	require.NoError(t, err)

	r := &receiver{offers: NewOfferStore(time.Minute), policy: policy, spool: spool}
	req := OfferRequest{Manifest: fileManifest("a.bin", 10)}

	for i := range MaxSenderOffers {
		_, err := r.submitOffer(senderIdentity{key: testPeer}, req)
		require.NoErrorf(t, err, "offer %d must be accepted", i)
	}

	_, err = r.submitOffer(senderIdentity{key: testPeer}, req)
	require.ErrorIs(t, err, ErrRefused, "the sender must be capped once its offers are open")

	_, err = r.submitOffer(senderIdentity{key: PeerKey("other-peer")}, req)
	require.NoError(t, err, "the cap must be per sender, not global")

	// Settling one frees a slot: the cap counts open offers, not lifetime ones.
	open := r.offers.List()
	require.NotEmpty(t, open)
	_, ok := r.offers.Decide(open[0].ID, DecisionDeclined)
	require.True(t, ok)

	_, err = r.submitOffer(senderIdentity{key: testPeer}, req)
	require.NoError(t, err, "a settled offer must release its slot")
}

func TestStopIsIdempotent(t *testing.T) {
	srv, err := NewServer(ServerConfig{
		SpoolDir: t.TempDir(),
		Policy:   NewPolicyStore(testProfile),
		Resolver: staticResolver{key: testPeer},
	})
	require.NoError(t, err)

	require.NoError(t, srv.Stop(), "stopping a server that never started is a no-op")

	require.NoError(t, srv.Start(context.Background(), netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 0)))
	require.NoError(t, srv.Stop())
	require.NoError(t, srv.Stop(), "the second stop must also be a no-op")
}

func TestStartRejectsSecondStart(t *testing.T) {
	srv, err := NewServer(ServerConfig{
		SpoolDir: t.TempDir(),
		Policy:   NewPolicyStore(testProfile),
		Resolver: staticResolver{key: testPeer},
	})
	require.NoError(t, err)

	addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 0)
	require.NoError(t, srv.Start(context.Background(), addr))
	t.Cleanup(func() {
		require.NoError(t, srv.Stop())
	})

	err = srv.Start(context.Background(), addr)
	require.Error(t, err, "a running server must reject a second start")

	srv.mu.RLock()
	running := srv.httpServer != nil && srv.listener != nil
	srv.mu.RUnlock()
	assert.True(t, running, "the original listener must survive the rejected start")
}

func TestNewServerRequiresResolver(t *testing.T) {
	_, err := NewServer(ServerConfig{SpoolDir: t.TempDir(), Policy: NewPolicyStore(testProfile)})
	require.Error(t, err, "a server without peer resolution must not be constructed")
}

func TestNewServerRequiresPolicy(t *testing.T) {
	_, err := NewServer(ServerConfig{SpoolDir: t.TempDir(), Resolver: staticResolver{key: testPeer}})
	require.Error(t, err, "a server without a profile policy must not be constructed")
}

func TestNewClientRequiresDialer(t *testing.T) {
	_, err := NewClient(ClientConfig{})
	require.Error(t, err, "a client without a dialer must not be constructed")
}

func TestSendRejectsEmptyPayloadSet(t *testing.T) {
	_, client, _ := startTestServer(t, ModeAutoAccept, staticResolver{key: testPeer})

	_, err := client.Send(context.Background(), testAddr, Outgoing{}, nil)
	assert.True(t, errors.Is(err, ErrInvalidOffer), "sending nothing is an invalid offer")
}

func TestServerFallsBackWhenPortBusy(t *testing.T) {
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "blocker listener must bind")
	defer func() {
		require.NoError(t, blocker.Close())
	}()
	busyPort := uint16(blocker.Addr().(*net.TCPAddr).Port)

	srv, err := NewServer(ServerConfig{
		SpoolDir: t.TempDir(),
		Policy:   NewPolicyStore(testProfile),
		Resolver: staticResolver{key: testPeer},
	})
	require.NoError(t, err)

	addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), busyPort)
	require.NoError(t, srv.Start(context.Background(), addr), "start must fall back instead of failing")
	t.Cleanup(func() {
		require.NoError(t, srv.Stop())
	})

	bound := srv.BoundPort()
	assert.NotZero(t, bound, "fallback must report the bound port")
	assert.NotEqual(t, busyPort, bound, "fallback must pick a different port")
}

// senderManager builds a send-only manager whose dialer reaches the test server only
// on wantPort; any other port is refused.
func senderManager(t *testing.T, serverAddr string, wantPort uint16) *Manager {
	t.Helper()

	mgr, err := NewManager(ManagerConfig{Profile: testProfile, DataDir: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, mgr.Close())
	})

	mgr.SetTunnel(func(ctx context.Context, network, addr string) (net.Conn, error) {
		ap, err := netip.ParseAddrPort(addr)
		require.NoError(t, err, "dialer must receive a valid addr")
		if ap.Port() == wantPort {
			var d net.Dialer
			return d.DialContext(ctx, network, serverAddr)
		}
		return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("connection refused")}
	}, "sender")

	return mgr
}

func waitForState(t *testing.T, mgr *Manager, id OfferID, want State) {
	t.Helper()
	require.Eventually(t, func() bool {
		tr, ok := mgr.history.Get(id)
		return ok && tr.State == want
	}, 10*time.Second, 20*time.Millisecond, "transfer must reach state %s", want)
}

func TestSendUsesTheWellKnownPort(t *testing.T) {
	srv, _, _ := startTestServer(t, ModeAutoAccept, staticResolver{key: PeerKey("sender-key")})
	srv.mu.RLock()
	serverAddr := srv.listener.Addr().String()
	srv.mu.RUnlock()

	mgr := senderManager(t, serverAddr, Port)

	id, err := mgr.Send(testPeer, "receiver", netip.AddrFrom4([4]byte{100, 64, 0, 9}), Outgoing{Text: "hello"})
	require.NoError(t, err)

	waitForState(t, mgr, id, StateCompleted)
}

func TestSendFailsWhenNothingListensOnTheWellKnownPort(t *testing.T) {
	mgr := senderManager(t, "127.0.0.1:1", 1)

	id, err := mgr.Send(testPeer, "receiver", netip.AddrFrom4([4]byte{100, 64, 0, 9}), Outgoing{Text: "hello"})
	require.NoError(t, err)

	waitForState(t, mgr, id, StateFailed)
}

// receiverManager builds a manager with a running receiver on loopback and
// returns it with the address the receiver is bound to.
func receiverManager(t *testing.T, policy Policy) (*Manager, string) {
	t.Helper()

	mgr, err := NewManager(ManagerConfig{Profile: testProfile, DataDir: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, mgr.Close())
	})
	require.NoError(t, mgr.Policy().Set(policy))

	loopback := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 0)
	resolver := staticResolver{key: PeerKey("sender-key"), name: "sender"}
	require.NoError(t, mgr.StartReceiver(context.Background(), loopback, nil, resolver, nil))

	return mgr, net.JoinHostPort("127.0.0.1", strconv.Itoa(int(mgr.ReceiverPort())))
}

func TestFileOfferIsRefusedWithoutADestination(t *testing.T) {
	for _, mode := range []Mode{ModeAsk, ModeAutoAccept} {
		t.Run(mode.String(), func(t *testing.T) {
			policy := NewPolicyStore(testProfile)
			require.NoError(t, policy.Set(Policy{Mode: mode}))

			notifier := &recordingNotifier{}
			srv, err := NewServer(ServerConfig{
				SpoolDir: t.TempDir(),
				Policy:   policy,
				Resolver: staticResolver{key: testPeer},
				Notifier: notifier,
			})
			require.NoError(t, err)

			_, err = srv.recv.submitOffer(senderIdentity{key: testPeer}, OfferRequest{Manifest: fileManifest("a.bin", 10)})
			require.ErrorIs(t, err, ErrNoDestination, "a file nobody can save must be refused before it is uploaded")

			offers, _, _, _ := notifier.snapshot()
			assert.Empty(t, offers, "the user must not be asked about an offer that cannot be saved")
			assert.Empty(t, srv.Offers().List(), "a refused offer must not stay in the store")

			// A text is kept inline and needs no folder.
			_, err = srv.recv.submitOffer(senderIdentity{key: testPeer}, OfferRequest{
				Manifest: Manifest{Kind: KindText, Text: TextContent{Content: "hello"}},
			})
			assert.NoError(t, err, "a text offer must not depend on the destination")
		})
	}
}

func TestSenderLearnsTheReceiverHasNoDestination(t *testing.T) {
	receiver, addr := receiverManager(t, Policy{Mode: ModeAutoAccept})
	sender := senderManager(t, addr, Port)

	payload := filePayload(t, "backup.tar", []byte("backup"))
	id, err := sender.Send(testPeer, "receiver", netip.AddrFrom4([4]byte{100, 64, 0, 9}), Outgoing{Files: []Payload{payload}})
	require.NoError(t, err)

	waitForState(t, sender, id, StateFailed)

	sent, _ := sender.history.Get(id)
	assert.Contains(t, sent.Error, ErrNoDestination.Error(), "the sender must be told why the receiver refused")
	assert.Zero(t, sent.Transferred, "nothing must be uploaded to a receiver that cannot save it")
	assert.Empty(t, receiver.Transfers(), "the refused offer must leave no transfer on the receiver")
}

func TestSenderLearnsTheDeliveryFailed(t *testing.T) {
	// The destination sits below a regular file, so it passes as configured but
	// cannot be created when the payload is delivered.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))

	receiver, addr := receiverManager(t, Policy{Mode: ModeAutoAccept, DestinationDir: filepath.Join(blocker, "inbox")})
	sender := senderManager(t, addr, Port)

	payload := filePayload(t, "backup.tar", []byte("backup"))
	id, err := sender.Send(testPeer, "receiver", netip.AddrFrom4([4]byte{100, 64, 0, 9}), Outgoing{Files: []Payload{payload}})
	require.NoError(t, err)

	waitForState(t, sender, id, StateFailed)

	sent, _ := sender.history.Get(id)
	assert.Contains(t, sent.Error, ErrDelivery.Error(), "the sender must be told the files were not saved")

	received := receiver.Transfers()
	require.Len(t, received, 1, "the receiver must have recorded the transfer")
	assert.Equal(t, StateFailed, received[0].State, "the receiver must record the failed delivery")
}

func TestTextArrivesWithoutADestination(t *testing.T) {
	receiver, addr := receiverManager(t, Policy{Mode: ModeAutoAccept})
	sender := senderManager(t, addr, Port)

	id, err := sender.Send(testPeer, "receiver", netip.AddrFrom4([4]byte{100, 64, 0, 9}), Outgoing{Text: "hello"})
	require.NoError(t, err)

	waitForState(t, sender, id, StateCompleted)

	received := receiver.Transfers()
	require.Len(t, received, 1, "the receiver must have recorded the text")
	assert.Equal(t, StateCompleted, received[0].State, "a text must arrive without a destination folder")
}
