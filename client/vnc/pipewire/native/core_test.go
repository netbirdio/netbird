//go:build linux && !android && !(mips || mips64 || ppc64 || s390x)

package native

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// fakeServer plays the daemon side of a connection. It speaks through the
// same Conn code as the client, so framing is shared, while payloads are built
// and checked with the Builder/Reader the C marshal functions map to.
type fakeServer struct {
	t    *testing.T
	conn *Conn
}

func newPair(t *testing.T) (*net.UnixConn, *fakeServer) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Skipf("AF_UNIX not available: %v", err)
	}
	conv := func(fd int) *net.UnixConn {
		f := os.NewFile(uintptr(fd), "pair")
		c, err := net.FileConn(f)
		require.NoError(t, err)
		require.NoError(t, f.Close())
		t.Cleanup(func() { _ = c.Close() })
		return c.(*net.UnixConn)
	}
	return conv(fds[0]), &fakeServer{t: t, conn: NewConn(conv(fds[1]))}
}

func (s *fakeServer) recv() *Message {
	s.t.Helper()
	type result struct {
		m   *Message
		err error
	}
	ch := make(chan result, 1)
	go func() {
		m, err := s.conn.Recv()
		ch <- result{m, err}
	}()
	select {
	case r := <-ch:
		require.NoError(s.t, r.err)
		return r.m
	case <-time.After(5 * time.Second):
		s.t.Fatal("timed out waiting for a client message")
		return nil
	}
}

func (s *fakeServer) send(id uint32, opcode uint8, m *Msg) {
	s.t.Helper()
	require.NoError(s.t, m.Err())
	_, err := s.conn.Send(id, opcode, m.Bytes(), m.FDs())
	require.NoError(s.t, err)
}

func (s *fakeServer) sendDone(id uint32, seq int32) {
	var m Msg
	m.PushStruct()
	m.Int(int32(id))
	m.Int(seq)
	m.Pop()
	s.send(0, coreEventDone, &m)
}

// handshake consumes Hello and UpdateProperties and returns the properties
// the client announced.
func (s *fakeServer) handshake() Props {
	s.t.Helper()
	hello := s.recv()
	require.Equal(s.t, uint32(0), hello.ID)
	require.Equal(s.t, uint8(coreMethodHello), hello.Opcode)

	upd := s.recv()
	require.Equal(s.t, uint32(1), upd.ID, "client proxy id")
	require.Equal(s.t, uint8(clientMethodUpdateProperties), upd.Opcode)
	r, err := NewReader(upd.Payload)
	require.NoError(s.t, err)
	d, err := r.Struct()
	require.NoError(s.t, err)
	props, err := readProps(d)
	require.NoError(s.t, err)

	// The client syncs right after the handshake and ignores other proxies'
	// events until the answer.
	sync := s.recv()
	require.Equal(s.t, uint32(0), sync.ID)
	require.Equal(s.t, uint8(coreMethodSync), sync.Opcode)
	sr, err := NewReader(sync.Payload)
	require.NoError(s.t, err)
	id, err := sr.Int()
	require.NoError(s.t, err)
	seq, err := sr.Int()
	require.NoError(s.t, err)
	var done Msg
	done.PushStruct()
	done.Int(id)
	done.Int(seq)
	done.Pop()
	s.send(0, coreEventDone, &done)
	return props
}

func TestConnectSendsHelloThenUpdateProperties(t *testing.T) {
	uc, srv := newPair(t)
	props := Props{{"application.name", "netbird"}, {"media.category", "Capture"}}

	core, err := NewCore(uc, props)
	require.NoError(t, err)
	t.Cleanup(func() { _ = core.Close() })

	hello := srv.recv()
	assert.Equal(t, uint32(0), hello.ID)
	assert.Equal(t, uint8(1), hello.Opcode, "PW_CORE_METHOD_HELLO")
	assert.Equal(t, uint32(0), hello.Seq)
	// Struct(Int 4): PW_VERSION_CORE, as pw_core_hello sends it.
	assert.Equal(t, cat(le32(16, 14), le32(4, 4, 4, 0)), hello.Payload)

	upd := srv.recv()
	assert.Equal(t, uint32(1), upd.ID)
	assert.Equal(t, uint8(2), upd.Opcode, "PW_CLIENT_METHOD_UPDATE_PROPERTIES")
	assert.Equal(t, uint32(1), upd.Seq)

	var want Msg
	want.PushStruct()
	want.PushStruct()
	want.Int(2)
	want.String("application.name")
	want.String("netbird")
	want.String("media.category")
	want.String("Capture")
	want.Pop()
	want.Pop()
	assert.Equal(t, want.Bytes(), upd.Payload)
}

func TestSyncRoundTrip(t *testing.T) {
	uc, srv := newPair(t)
	core, err := NewCore(uc, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = core.Close() })
	srv.handshake()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- core.Sync(ctx) }()

	m := srv.recv()
	assert.Equal(t, uint32(0), m.ID)
	assert.Equal(t, uint8(2), m.Opcode, "PW_CORE_METHOD_SYNC")
	r, err := NewReader(m.Payload)
	require.NoError(t, err)
	id, err := r.Int()
	require.NoError(t, err)
	seq, err := r.Int()
	require.NoError(t, err)
	assert.Equal(t, int32(0), id, "sync on the core proxy")
	assert.Equal(t, int32(1<<30|int32(m.Seq)), seq,
		"the sync seq is SPA_RESULT_RETURN_ASYNC of the message seq")

	select {
	case err := <-errc:
		t.Fatalf("Sync returned before the server answered: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	srv.sendDone(0, seq)
	require.NoError(t, <-errc)
}

func TestSyncIgnoresDoneForOtherSeq(t *testing.T) {
	uc, srv := newPair(t)
	core, err := NewCore(uc, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = core.Close() })
	srv.handshake()

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- core.Sync(ctx) }()
	srv.recv()

	srv.sendDone(0, 12345)
	assert.ErrorIs(t, <-errc, context.DeadlineExceeded, "a Done for a different seq must not complete the sync")
}

func TestDoneWithInvalidIDIsIgnored(t *testing.T) {
	// core_event_demarshal_done drops Done events whose id is SPA_ID_INVALID.
	uc, srv := newPair(t)
	core, err := NewCore(uc, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = core.Close() })
	srv.handshake()

	var m Msg
	m.PushStruct()
	m.Int(-1)
	m.Int(0)
	m.Pop()
	srv.send(0, coreEventDone, &m)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- core.Sync(ctx) }()
	got := srv.recv()
	r, _ := NewReader(got.Payload)
	_, _ = r.Int()
	seq, _ := r.Int()
	srv.sendDone(0, seq)
	assert.NoError(t, <-errc)
}

func TestPingIsAnsweredWithPong(t *testing.T) {
	uc, srv := newPair(t)
	core, err := NewCore(uc, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = core.Close() })
	srv.handshake()

	var ping Msg
	ping.PushStruct()
	ping.Int(7)
	ping.Int(42)
	ping.Pop()
	srv.send(0, coreEventPing, &ping)

	pong := srv.recv()
	assert.Equal(t, uint32(0), pong.ID)
	assert.Equal(t, uint8(3), pong.Opcode, "PW_CORE_METHOD_PONG")
	var want Msg
	want.PushStruct()
	want.Int(7)
	want.Int(42)
	want.Pop()
	assert.Equal(t, want.Bytes(), pong.Payload, "id and seq are echoed unchanged")
}

func TestCoreInfoIsParsed(t *testing.T) {
	uc, srv := newPair(t)
	core, err := NewCore(uc, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = core.Close() })
	srv.handshake()

	var m Msg
	m.PushStruct()
	m.Int(0)
	m.Int(1234)
	m.String("user")
	m.String("host")
	m.String("1.6.2")
	m.String("pipewire-0")
	m.Long(0x1f)
	m.PushStruct()
	m.Int(1)
	m.String("core.name")
	m.String("pipewire-0")
	m.Pop()
	m.Pop()
	srv.send(0, coreEventInfo, &m)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	info, err := core.WaitInfo(ctx)
	require.NoError(t, err)
	assert.Equal(t, "1.6.2", info.Version)
	assert.Equal(t, "pipewire-0", info.Name)
	assert.Equal(t, "pipewire-0", info.Props.Get("core.name"))
}

func TestAddMemRegistersAFdBackedBlock(t *testing.T) {
	uc, srv := newPair(t)
	core, err := NewCore(uc, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = core.Close() })
	srv.handshake()

	f, err := os.CreateTemp(t.TempDir(), "mem")
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	require.NoError(t, f.Truncate(4096))

	var m Msg
	m.PushStruct()
	m.Int(5)
	m.ID(memTypeMemFd)
	m.Fd(m.AddFd(int(f.Fd())))
	m.Int(0)
	m.Pop()
	srv.send(0, coreEventAddMem, &m)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, core.Sync(ctx2(t, srv, ctx)))

	blk, ok := core.Mem(5)
	require.True(t, ok, "AddMem must register block 5")
	assert.Equal(t, uint32(memTypeMemFd), blk.Type)
}

// ctx2 answers the next Sync from the fake server so a test can use Sync as a
// barrier: once it returns, every earlier server message has been handled.
func ctx2(t *testing.T, srv *fakeServer, ctx context.Context) context.Context {
	go func() {
		m := srv.recv()
		r, err := NewReader(m.Payload)
		if err != nil {
			return
		}
		_, _ = r.Int()
		seq, _ := r.Int()
		srv.sendDone(0, seq)
	}()
	return ctx
}

func TestRemoveMemDropsTheBlock(t *testing.T) {
	uc, srv := newPair(t)
	core, err := NewCore(uc, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = core.Close() })
	srv.handshake()

	f, err := os.CreateTemp(t.TempDir(), "mem")
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	require.NoError(t, f.Truncate(4096))

	var add Msg
	add.PushStruct()
	add.Int(5)
	add.ID(memTypeMemFd)
	add.Fd(add.AddFd(int(f.Fd())))
	add.Int(0)
	add.Pop()
	srv.send(0, coreEventAddMem, &add)

	var rm Msg
	rm.PushStruct()
	rm.Int(5)
	rm.Pop()
	srv.send(0, coreEventRemoveMem, &rm)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, core.Sync(ctx2(t, srv, ctx)))
	_, ok := core.Mem(5)
	assert.False(t, ok)
}

func TestCreateObjectMessage(t *testing.T) {
	uc, srv := newPair(t)
	core, err := NewCore(uc, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = core.Close() })
	srv.handshake()

	id, err := core.CreateObject("client-node", TypeClientNode, VersionClientNode,
		Props{{"node.name", "nb"}}, nil)
	require.NoError(t, err)
	assert.Equal(t, uint32(2), id, "the first proxy after core (0) and client (1) is 2")

	m := srv.recv()
	assert.Equal(t, uint32(0), m.ID)
	assert.Equal(t, uint8(6), m.Opcode, "PW_CORE_METHOD_CREATE_OBJECT")

	var want Msg
	want.PushStruct()
	want.String("client-node")
	want.String("PipeWire:Interface:ClientNode")
	want.Int(6)
	want.PushStruct()
	want.Int(1)
	want.String("node.name")
	want.String("nb")
	want.Pop()
	want.Int(2)
	want.Pop()
	assert.Equal(t, want.Bytes(), m.Payload)
}

func TestProxyIDsAreAllocatedAndReused(t *testing.T) {
	uc, srv := newPair(t)
	core, err := NewCore(uc, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = core.Close() })
	srv.handshake()

	a, err := core.CreateObject("f", "t", 1, nil, nil)
	require.NoError(t, err)
	b, err := core.CreateObject("f", "t", 1, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, uint32(2), a)
	assert.Equal(t, uint32(3), b)

	// The server confirms a destroyed id with RemoveId; only then may the
	// number be handed out again, as pw_map does for proxies.
	var rm Msg
	rm.PushStruct()
	rm.Int(int32(a))
	rm.Pop()
	srv.send(0, coreEventRemoveID, &rm)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.recv()
	srv.recv()
	go func() {
		m := srv.recv()
		r, _ := NewReader(m.Payload)
		_, _ = r.Int()
		seq, _ := r.Int()
		srv.sendDone(0, seq)
	}()
	require.NoError(t, core.Sync(ctx))
	c, err := core.CreateObject("f", "t", 1, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, a, c)
}

func TestServerEOFEndsTheCore(t *testing.T) {
	uc, srv := newPair(t)
	core, err := NewCore(uc, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = core.Close() })
	srv.handshake()

	require.NoError(t, srv.conn.Close())
	select {
	case <-core.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("core did not notice the closed connection")
	}
	assert.Error(t, core.Err())

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	assert.Error(t, core.Sync(ctx), "Sync on a dead core fails instead of hanging")
}

// process_remote logs an event whose demarshaller fails and keeps reading, and
// drops messages for proxies it does not know. A client must survive both.
func TestMalformedEventAndUnknownProxyAreDropped(t *testing.T) {
	uc, srv := newPair(t)
	core, err := NewCore(uc, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = core.Close() })
	srv.handshake()

	var bad Msg
	bad.PushStruct()
	bad.String("not ints")
	bad.Pop()
	srv.send(0, coreEventPing, &bad)

	var ok Msg
	ok.PushStruct()
	ok.Int(1)
	ok.Pop()
	srv.send(99, 0, &ok)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, core.Sync(ctx2(t, srv, ctx)), "the core must still answer syncs")
	select {
	case <-core.Done():
		t.Fatal("core ended on a droppable message")
	default:
	}
}

// A socket the portal hands over can still hold events the daemon sent to the
// previous owner's proxies. One addressed to id 2 must not reach the proxy this
// client later creates with id 2.
func TestEventsBeforeTheHandshakeSyncAreDropped(t *testing.T) {
	uc, srv := newPair(t)
	core, err := NewCore(uc, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = core.Close() })

	require.Equal(t, uint8(coreMethodHello), srv.recv().Opcode)
	require.Equal(t, uint8(clientMethodUpdateProperties), srv.recv().Opcode)
	sync := srv.recv()
	require.Equal(t, uint8(coreMethodSync), sync.Opcode)
	sr, err := NewReader(sync.Payload)
	require.NoError(t, err)
	_, _ = sr.Int()
	seq, err := sr.Int()
	require.NoError(t, err)

	got := make(chan int32, 4)
	handler := func(m *Message) error {
		r, err := NewReader(m.Payload)
		if err != nil {
			return err
		}
		v, err := r.Int()
		if err != nil {
			return err
		}
		got <- v
		return nil
	}
	id, err := core.CreateObject("client-node", TypeClientNode, 4, nil, func(uint32) proxyHandler { return handler })
	require.NoError(t, err)
	require.Equal(t, uint32(2), id)
	srv.recv() // CreateObject

	event := func(v int32) {
		var m Msg
		m.PushStruct()
		m.Int(v)
		m.Pop()
		srv.send(2, 0, &m)
	}
	event(111) // queued for the previous owner, before the sync answer
	srv.sendDone(0, seq)
	event(222) // for this client's proxy

	select {
	case v := <-got:
		assert.Equal(t, int32(222), v, "only the event after the handshake sync reaches the proxy")
	case <-time.After(5 * time.Second):
		t.Fatal("no event reached the proxy")
	}
	select {
	case v := <-got:
		t.Fatalf("unexpected event %d", v)
	case <-time.After(100 * time.Millisecond):
	}
}

// RemoveId frees only an id that belongs to a live proxy, as
// core_event_remove_id does. A repeated RemoveId, or one for an id the client
// never allocated, must not put that number on the free list, or two live
// proxies would end up sharing it.
func TestRemoveIDOfUnknownProxyIsIgnored(t *testing.T) {
	uc, srv := newPair(t)
	core, err := NewCore(uc, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = core.Close() })
	srv.handshake()

	a, err := core.CreateObject("f", "t", 1, nil, nil)
	require.NoError(t, err)
	srv.recv() // CreateObject

	removeID := func(id int32) {
		var rm Msg
		rm.PushStruct()
		rm.Int(id)
		rm.Pop()
		srv.send(0, coreEventRemoveID, &rm)
	}
	removeID(int32(a))
	removeID(int32(a))
	removeID(9)
	removeID(-5)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, core.Sync(ctx2(t, srv, ctx)))

	seen := map[uint32]bool{}
	for range 5 {
		id, err := core.CreateObject("f", "t", 1, nil, nil)
		require.NoError(t, err)
		assert.False(t, seen[id], "id %d handed to two live proxies", id)
		seen[id] = true
	}
	assert.True(t, seen[a], "the id freed by the first RemoveId is reused")
	assert.False(t, seen[9], "an id the client never allocated is not handed out")
	assert.False(t, seen[uint32(0xfffffffb)], "a negative id is not handed out")
}

// A RemoveId queued for the socket's previous owner must not take down the proxy
// this client creates under the same number.
func TestRemoveIDBeforeTheHandshakeSyncIsDropped(t *testing.T) {
	uc, srv := newPair(t)
	core, err := NewCore(uc, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = core.Close() })

	require.Equal(t, uint8(coreMethodHello), srv.recv().Opcode)
	require.Equal(t, uint8(clientMethodUpdateProperties), srv.recv().Opcode)
	sync := srv.recv()
	require.Equal(t, uint8(coreMethodSync), sync.Opcode)
	sr, err := NewReader(sync.Payload)
	require.NoError(t, err)
	_, err = sr.Int()
	require.NoError(t, err)
	seq, err := sr.Int()
	require.NoError(t, err)

	got := make(chan struct{}, 1)
	handler := func(*Message) error {
		got <- struct{}{}
		return nil
	}
	id, err := core.CreateObject("f", "t", 1, nil, func(uint32) proxyHandler { return handler })
	require.NoError(t, err)
	srv.recv() // CreateObject

	var rm Msg
	rm.PushStruct()
	rm.Int(int32(id))
	rm.Pop()
	srv.send(0, coreEventRemoveID, &rm)
	srv.sendDone(0, seq)
	var ev Msg
	ev.PushStruct()
	ev.Pop()
	srv.send(id, 0, &ev)

	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("the proxy was removed by the early RemoveId")
	}
	next, err := core.CreateObject("f", "t", 1, nil, nil)
	require.NoError(t, err)
	assert.NotEqual(t, id, next, "a live proxy's id must not be handed out again")
}
