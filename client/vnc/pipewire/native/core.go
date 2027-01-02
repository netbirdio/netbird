//go:build linux && !android && !(mips || mips64 || ppc64 || s390x)

package native

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	log "github.com/sirupsen/logrus"
)

// Core protocol (src/pipewire/core.c, client.c and
// src/modules/module-protocol-native/protocol-native.c in PipeWire, MIT
// licensed). Opcodes are those of PW_CORE_METHOD_*, PW_CORE_EVENT_* and
// PW_CLIENT_METHOD_*.

const (
	coreMethodHello        = 1
	coreMethodSync         = 2
	coreMethodPong         = 3
	coreMethodError        = 4
	coreMethodGetRegistry  = 5
	coreMethodCreateObject = 6
	coreMethodDestroy      = 7

	coreEventInfo       = 0
	coreEventDone       = 1
	coreEventPing       = 2
	coreEventError      = 3
	coreEventRemoveID   = 4
	coreEventBoundID    = 5
	coreEventAddMem     = 6
	coreEventRemoveMem  = 7
	coreEventBoundProps = 8

	clientMethodUpdateProperties = 2

	// versionCore is PW_VERSION_CORE, the version pw_core_hello announces.
	versionCore = 4

	coreProxyID   = 0
	clientProxyID = 1

	// asyncBit is SPA_ASYNC_BIT.
	asyncBit = 1 << 30

	// maxDictItems is MAX_DICT in protocol-native.c.
	maxDictItems = 1024
)

// Interface type names and versions used when creating objects.
const (
	TypeClientNode    = "PipeWire:Interface:ClientNode"
	VersionClientNode = 6
)

// KV is one property.
type KV struct {
	Key   string
	Value string
}

// Props is an ordered property dictionary. The order is kept so that the bytes
// on the wire are deterministic.
type Props []KV

// Get returns the value for key, or "" when absent.
func (p Props) Get(key string) string {
	for _, kv := range p {
		if kv.Key == key {
			return kv.Value
		}
	}
	return ""
}

// writeProps writes a dict as Struct(Int n_items, (String key, String value)*).
func writeProps(b *Builder, props Props) {
	b.PushStruct()
	b.Int(int32(len(props)))
	for _, kv := range props {
		b.String(kv.Key)
		b.String(kv.Value)
	}
	b.Pop()
}

// readProps reads the body of a dict struct, as parse_dict does.
func readProps(r *Reader) (Props, error) {
	n, err := r.Int()
	if err != nil {
		return nil, err
	}
	if n < 0 || n > maxDictItems {
		return nil, fmt.Errorf("%w: %d dict items", ErrBadPod, n)
	}
	props := make(Props, 0, n)
	for i := int32(0); i < n; i++ {
		k, err := r.String()
		if err != nil {
			return nil, err
		}
		v, err := r.String()
		if err != nil {
			return nil, err
		}
		props = append(props, KV{k, v})
	}
	return props, nil
}

// CoreInfo is the content of the Core Info event.
type CoreInfo struct {
	ID         int32
	Cookie     int32
	UserName   string
	HostName   string
	Version    string
	Name       string
	ChangeMask int64
	Props      Props
}

// ErrClosed is returned for calls on a Core whose connection has ended.
var ErrClosed = errors.New("pipewire: connection closed")

// proxyHandler receives the events addressed to one proxy id. The handler owns
// any fd it claims with Message.TakeFD; the rest are closed after it returns.
type proxyHandler func(*Message) error

// Core is a client connection to a PipeWire daemon.
type Core struct {
	conn *Conn

	mu       sync.Mutex
	handlers map[uint32]proxyHandler
	// removed holds what to call when the server removes a proxy.
	removed map[uint32]func()
	nextID  uint32
	freeIDs []uint32
	syncs   map[int32]chan struct{}
	info    *CoreInfo
	infoCh  chan struct{}
	mem     map[uint32]*MemBlock
	recvSeq uint32

	// settled is closed when the server answers the Sync sent with the
	// handshake. A socket handed over by the portal can still hold events
	// the server sent to the previous owner's proxies; they arrive before
	// that answer and are dropped rather than given to a proxy that reuses
	// the id. stale counts them.
	settled chan struct{}
	stale   int

	done chan struct{}
	err  error
}

// NewCore performs the connection handshake on uc: Hello, then
// UpdateProperties with props. It takes ownership of uc.
func NewCore(uc *net.UnixConn, props Props) (*Core, error) {
	c := &Core{
		conn:     NewConn(uc),
		handlers: make(map[uint32]proxyHandler),
		removed:  make(map[uint32]func()),
		nextID:   clientProxyID + 1,
		syncs:    make(map[int32]chan struct{}),
		infoCh:   make(chan struct{}),
		mem:      make(map[uint32]*MemBlock),
		done:     make(chan struct{}),
		settled:  make(chan struct{}),
	}
	c.handlers[coreProxyID] = c.handleCore
	c.handlers[clientProxyID] = func(*Message) error { return nil }

	go c.readLoop()

	var hello Msg
	hello.PushStruct()
	hello.Int(versionCore)
	hello.Pop()
	if err := c.send(coreProxyID, coreMethodHello, &hello); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("send hello: %w", err)
	}

	var upd Msg
	upd.PushStruct()
	writeProps(&upd.Builder, props)
	upd.Pop()
	if err := c.send(clientProxyID, clientMethodUpdateProperties, &upd); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("send update properties: %w", err)
	}
	if _, err := c.sendSync(c.settled); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("send handshake sync: %w", err)
	}
	return c, nil
}

func (c *Core) send(id uint32, opcode uint8, m *Msg) error {
	if err := m.Err(); err != nil {
		return err
	}
	_, err := c.conn.Send(id, opcode, m.Bytes(), m.FDs())
	return err
}

// Done is closed when the connection has ended.
func (c *Core) Done() <-chan struct{} { return c.done }

// Err returns why the connection ended, or nil while it is alive.
func (c *Core) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Close ends the connection and releases the blocks the server shared.
func (c *Core) Close() error {
	err := c.conn.Close()
	<-c.done
	return err
}

func (c *Core) readLoop() {
	var err error
	defer func() {
		c.mu.Lock()
		if c.err == nil {
			c.err = fmt.Errorf("%w: %v", ErrClosed, err)
		}
		for _, b := range c.mem {
			b.closeFD()
		}
		clear(c.mem)
		c.mu.Unlock()
		close(c.done)
	}()
	for {
		var msg *Message
		msg, err = c.conn.Recv()
		if err != nil {
			return
		}
		c.dispatch(msg)
	}
}

func (c *Core) dispatch(msg *Message) {
	defer msg.closeUnclaimed()

	c.mu.Lock()
	h := c.handlers[msg.ID]
	c.recvSeq = msg.Seq
	if msg.ID != coreProxyID && !c.isSettled() {
		c.stale++
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	if h == nil {
		log.Debugf("pipewire: message op %d for unknown proxy %d dropped", msg.Opcode, msg.ID)
		return
	}
	if err := h(msg); err != nil {
		log.Debugf("pipewire: invalid message op %d for proxy %d: %v", msg.Opcode, msg.ID, err)
	}
}

func (c *Core) handleCore(msg *Message) error {
	r, err := NewReader(msg.Payload)
	if err != nil {
		return err
	}
	switch msg.Opcode {
	case coreEventInfo:
		return c.onInfo(r)
	case coreEventDone:
		return c.onDone(r)
	case coreEventPing:
		return c.onPing(r)
	case coreEventError:
		return c.onError(r)
	case coreEventRemoveID:
		return c.onRemoveID(r)
	case coreEventBoundID, coreEventBoundProps:
		return nil
	case coreEventAddMem:
		return c.onAddMem(msg, r)
	case coreEventRemoveMem:
		return c.onRemoveMem(r)
	}
	return fmt.Errorf("unknown core event %d", msg.Opcode)
}

func (c *Core) onInfo(r *Reader) error {
	var info CoreInfo
	var err error
	if info.ID, err = r.Int(); err != nil {
		return err
	}
	if info.Cookie, err = r.Int(); err != nil {
		return err
	}
	for _, dst := range []*string{&info.UserName, &info.HostName, &info.Version, &info.Name} {
		if *dst, err = r.String(); err != nil {
			return err
		}
	}
	if info.ChangeMask, err = r.Long(); err != nil {
		return err
	}
	d, err := r.Struct()
	if err != nil {
		return err
	}
	if info.Props, err = readProps(d); err != nil {
		return err
	}

	c.mu.Lock()
	first := c.info == nil
	c.info = &info
	c.mu.Unlock()
	if first {
		close(c.infoCh)
	}
	return nil
}

// WaitInfo waits for the first Core Info event and returns the latest one the
// server sent.
func (c *Core) WaitInfo(ctx context.Context) (CoreInfo, error) {
	select {
	case <-c.infoCh:
		c.mu.Lock()
		defer c.mu.Unlock()
		return *c.info, nil
	case <-c.done:
		return CoreInfo{}, c.Err()
	case <-ctx.Done():
		return CoreInfo{}, ctx.Err()
	}
}

func (c *Core) onDone(r *Reader) error {
	id, err := r.Int()
	if err != nil {
		return err
	}
	seq, err := r.Int()
	if err != nil {
		return err
	}
	if uint32(id) == spaIDInvalid {
		return nil
	}
	c.mu.Lock()
	ch, ok := c.syncs[seq]
	delete(c.syncs, seq)
	if ok {
		close(ch)
	}
	stale := c.stale
	c.mu.Unlock()
	if ok && ch == c.settled && stale > 0 {
		log.Debugf("pipewire: dropped %d events queued for proxies of the socket's previous owner", stale)
	}
	return nil
}

func (c *Core) onPing(r *Reader) error {
	id, err := r.Int()
	if err != nil {
		return err
	}
	seq, err := r.Int()
	if err != nil {
		return err
	}
	var m Msg
	m.PushStruct()
	m.Int(id)
	m.Int(seq)
	m.Pop()
	return c.send(coreProxyID, coreMethodPong, &m)
}

func (c *Core) onError(r *Reader) error {
	id, err := r.Int()
	if err != nil {
		return err
	}
	seq, err := r.Int()
	if err != nil {
		return err
	}
	res, err := r.Int()
	if err != nil {
		return err
	}
	text, err := r.String()
	if err != nil {
		return err
	}
	log.Warnf("pipewire: server error on proxy %d seq %d: %s (%d)", id, seq, text, res)
	if uint32(id) <= clientProxyID {
		return nil
	}
	// libpipewire moves a proxy that receives an error into its error state.
	// The proxies this client creates are what the connection exists for, so
	// an error on one ends the connection with the server's reason.
	c.mu.Lock()
	_, owned := c.handlers[uint32(id)]
	if owned && c.err == nil {
		c.err = fmt.Errorf("%w: server error on proxy %d: %s (%d)", ErrClosed, id, text, res)
	}
	c.mu.Unlock()
	if owned {
		// The read loop is the caller, so the connection is closed without
		// waiting for the loop to finish.
		if err := c.conn.Close(); err != nil {
			log.Debugf("pipewire: close connection after server error: %v", err)
		}
	}
	return nil
}

func (c *Core) onRemoveID(r *Reader) error {
	id, err := r.Int()
	if err != nil {
		return err
	}
	if uint32(id) <= clientProxyID {
		return fmt.Errorf("%w: remove of core proxy %d", ErrProtocol, id)
	}
	if removed := c.freeProxy(uint32(id)); removed != nil {
		removed()
	}
	return nil
}

// freeProxy drops a proxy the server removed and returns what to call for it.
func (c *Core) freeProxy(id uint32) func() {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Before the handshake Sync is answered a removal can only concern the
	// socket's previous owner.
	if !c.isSettled() {
		c.stale++
		return nil
	}
	// Only an id with a live proxy goes back on the free list: freeing an
	// unknown or already removed id would hand one number to two proxies.
	if _, ok := c.handlers[id]; !ok {
		log.Debugf("pipewire: server removed unknown proxy id %d", id)
		return nil
	}
	log.Debugf("pipewire: server removed proxy id %d", id)
	removed := c.removed[id]
	delete(c.removed, id)
	delete(c.handlers, id)
	c.freeIDs = append(c.freeIDs, id)
	return removed
}

// onProxyRemoved registers fn to be called, on the read loop, once the server
// removes the proxy id.
func (c *Core) onProxyRemoved(id uint32, fn func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.removed[id] = fn
}

// Sync sends a Sync request and waits for the matching Done, which proves the
// server handled every earlier message.
func (c *Core) Sync(ctx context.Context) error {
	select {
	case <-c.done:
		return c.Err()
	default:
	}

	ch := make(chan struct{})
	seq, err := c.sendSync(ch)
	if err != nil {
		return err
	}
	select {
	case <-ch:
		return nil
	case <-c.done:
		return c.Err()
	case <-ctx.Done():
		c.dropSync(seq)
		return ctx.Err()
	}
}

// sendSync sends a Sync whose Done closes ch, and returns its sequence number.
func (c *Core) sendSync(ch chan struct{}) (int32, error) {
	var seq int32
	_, err := c.conn.SendWith(coreProxyID, coreMethodSync, func(msgSeq uint32) ([]byte, []int, error) {
		seq = int32(asyncBit | msgSeq)
		c.mu.Lock()
		c.syncs[seq] = ch
		c.mu.Unlock()

		var m Msg
		m.PushStruct()
		m.Int(coreProxyID)
		m.Int(seq)
		m.Pop()
		return m.Bytes(), nil, m.Err()
	})
	if err != nil {
		c.dropSync(seq)
		return 0, err
	}
	return seq, nil
}

// isSettled reports whether the handshake Sync was answered. The caller holds mu.
func (c *Core) isSettled() bool {
	select {
	case <-c.settled:
		return true
	default:
		return false
	}
}

func (c *Core) dropSync(seq int32) {
	c.mu.Lock()
	delete(c.syncs, seq)
	c.mu.Unlock()
}

// allocID hands out a proxy id the way pw_map does: freed ids are reused
// before the map grows.
func (c *Core) allocID() uint32 {
	if n := len(c.freeIDs); n > 0 {
		id := c.freeIDs[n-1]
		c.freeIDs = c.freeIDs[:n-1]
		return id
	}
	id := c.nextID
	c.nextID++
	return id
}

// CreateObject asks the server to create an object from a factory and returns
// the proxy id allocated for it. bind is called with that id before the
// request is sent and before any event for the id can be dispatched; the
// handler it returns receives the events for the id. A nil bind, or a nil
// handler, drops them.
func (c *Core) CreateObject(factory, typ string, version int32, props Props, bind func(id uint32) proxyHandler) (uint32, error) {
	c.mu.Lock()
	id := c.allocID()
	c.mu.Unlock()

	var handler proxyHandler
	if bind != nil {
		handler = bind(id)
	}
	if handler == nil {
		handler = func(*Message) error { return nil }
	}
	c.mu.Lock()
	c.handlers[id] = handler
	c.mu.Unlock()

	var m Msg
	m.PushStruct()
	m.String(factory)
	m.String(typ)
	m.Int(version)
	writeProps(&m.Builder, props)
	m.Int(int32(id))
	m.Pop()
	if err := c.send(coreProxyID, coreMethodCreateObject, &m); err != nil {
		c.mu.Lock()
		delete(c.handlers, id)
		delete(c.removed, id)
		c.freeIDs = append(c.freeIDs, id)
		c.mu.Unlock()
		return 0, err
	}
	return id, nil
}

// SendOn sends a request on the proxy with the given id.
func (c *Core) SendOn(id uint32, opcode uint8, m *Msg) error { return c.send(id, opcode, m) }

// ProxyError reports a failed server request on a proxy, as pw_proxy_error
// does: a Core Error carrying the sequence number of the last message received.
func (c *Core) ProxyError(id uint32, res int32, text string) error {
	c.mu.Lock()
	seq := c.recvSeq
	c.mu.Unlock()

	var m Msg
	m.PushStruct()
	m.Int(int32(id))
	m.Int(int32(seq))
	m.Int(res)
	m.String(text)
	m.Pop()
	return c.send(coreProxyID, coreMethodError, &m)
}

// DestroyObject asks the server to destroy the object behind a proxy id.
func (c *Core) DestroyObject(id uint32) error {
	var m Msg
	m.PushStruct()
	m.Int(int32(id))
	m.Pop()
	return c.send(coreProxyID, coreMethodDestroy, &m)
}
