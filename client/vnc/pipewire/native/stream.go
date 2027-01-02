//go:build linux && !android && !(mips || mips64 || ppc64 || s390x)

package native

import (
	"errors"
	"fmt"
	"sync"
	"unsafe"

	log "github.com/sirupsen/logrus"
)

// A capture stream: the client side of the ClientNode protocol, translated
// from src/modules/module-client-node/remote-node.c and the input path of
// src/pipewire/stream.c and impl-node.c (PipeWire, MIT licensed). The stream
// exports one input port, accepts buffers the server allocates, and runs the
// node's side of the graph schedule: wake on an eventfd, take the buffer from
// the port's io area, then trigger the peer nodes.

// ClientNode method opcodes (PW_CLIENT_NODE_METHOD_*).
const (
	nodeMethodUpdate     = 2
	nodeMethodPortUpdate = 3
	nodeMethodSetActive  = 4
)

// ClientNode event opcodes (PW_CLIENT_NODE_EVENT_*).
const (
	nodeEvTransport      = 0
	nodeEvSetParam       = 1
	nodeEvSetIO          = 2
	nodeEvEvent          = 3
	nodeEvCommand        = 4
	nodeEvAddPort        = 5
	nodeEvRemovePort     = 6
	nodeEvPortSetParam   = 7
	nodeEvPortUseBuffers = 8
	nodeEvPortSetIO      = 9
	nodeEvSetActivation  = 10
	nodeEvPortSetMixInfo = 11
)

// Update change masks (PW_CLIENT_NODE_UPDATE_*, PW_CLIENT_NODE_PORT_UPDATE_*).
const (
	updateParams = 1 << 0
	updateInfo   = 1 << 1
)

// SPA node and port info change bits.
const (
	nodeChangeFlags  = 1 << 0
	nodeChangeProps  = 1 << 1
	nodeChangeParams = 1 << 2

	portChangeFlags  = 1 << 0
	portChangeRate   = 1 << 1
	portChangeProps  = 1 << 2
	portChangeParams = 1 << 3
)

// SPA param ids and info flags.
const (
	paramEnumFormat = 3
	paramFormat     = 4
	paramBuffers    = 5
	paramMeta       = 6
	paramIO         = 7

	paramInfoSerial = 1 << 0
	paramInfoRead   = 1 << 1
	paramInfoWrite  = 1 << 2
)

// SPA io types and node commands.
const (
	ioTypeBuffers  = 1
	ioTypeClock    = 3
	ioTypePosition = 7

	commandSuspend = 0
	commandPause   = 1
	commandStart   = 2

	nodeFlagRT = 1 << 0

	objectTypeCommandNode = 196610
	objectTypeParamIO     = 0x40006

	// Limits from protocol-native.c.
	maxBuffers = 64
	maxMetas   = 64
	maxDatas   = 256

	chunkSize = 16
)

// SPA buffer data types (enum spa_data_type).
const (
	dataMemPtr = 1
	dataMemFd  = 2
	dataMemID  = 4
)

// Meta is one metadata block attached to a buffer.
type Meta struct {
	Type uint32
	Data []byte
}

// MetaCursor is SPA_META_Cursor.
const MetaCursor = 5

// Frame is one captured buffer. Data and Metas are only valid during the
// OnFrame call.
type Frame struct {
	// Metas are the buffer's metadata blocks in the order the server declared.
	Metas []Meta
	// Data is the window of the buffer selected by its chunk.
	Data []byte
	// Stride is the row stride the producer reported, in bytes.
	Stride int32
	// Flags are the chunk flags.
	Flags int32
}

// Config describes a capture stream.
type Config struct {
	// Props are the node properties, sent when the node is created.
	Props Props
	// EnumFormats are the EnumFormat param pods the input port offers.
	EnumFormats [][]byte
	// BuffersParam returns the Buffers param pod to offer once the server has
	// set a format.
	BuffersParam func(format []byte) ([]byte, error)
	// MetaParams are Meta param pods the input port offers, asking the
	// producer for buffer metadata such as the cursor.
	MetaParams [][]byte
	// OnFormat is called with the Format pod the server selected. Returning
	// an error rejects it.
	OnFormat func(format []byte) error
	// OnFrame is called for every buffer that carries data, from the data
	// goroutine. The frame must not be retained after it returns.
	OnFrame func(Frame)
}

// Stream is an exported capture node.
type Stream struct {
	core *Core
	cfg  Config
	id   uint32

	// mu guards everything below and is held while a cycle is processed, so
	// a mapping cannot be torn down while a frame callback reads it.
	mu      sync.Mutex
	act     *Mapping
	readfd  int
	writefd int
	// loopStop is the stop eventfd of the data loop serving readfd, -1 when
	// none runs. A running loop owns readfd and its stop fd and closes both
	// when it exits; whoever retires it signals loopStop under mu.
	loopStop int
	loopWG   sync.WaitGroup
	maps     map[uint32]*Mapping
	targets  map[uint32]*target
	mixes    map[int32]*mix
	format   []byte
	closed   bool
	// prepared is rt.prepared in impl-node.c: the node is in the graph and
	// may be scheduled.
	prepared bool

	// nodeRemoved is set once the server removed the node on its own.
	nodeRemoved bool

	done     chan struct{}
	closeErr error
}

type target struct {
	id  uint32
	mem *Mapping
	fd  int
}

type mix struct {
	io      *Mapping
	buffers []*buffer
}

type buffer struct {
	meta   *Mapping
	metas  []Meta
	chunks []byte
	planes []*Mapping
}

var errNodeRemoved = errors.New("server removed the stream node")

// NewStream exports a capture node on core.
func NewStream(core *Core, cfg Config) (*Stream, error) {
	if cfg.OnFrame == nil || cfg.BuffersParam == nil || cfg.OnFormat == nil || len(cfg.EnumFormats) == 0 {
		return nil, errors.New("stream config incomplete")
	}
	s := &Stream{
		core:     core,
		cfg:      cfg,
		readfd:   -1,
		writefd:  -1,
		loopStop: -1,
		maps:     make(map[uint32]*Mapping),
		targets:  make(map[uint32]*target),
		mixes:    make(map[int32]*mix),
		done:     make(chan struct{}),
	}
	// s.id is set in bind, before the handler is registered, so an event the
	// server sends as soon as it sees the request already finds it.
	bind := func(id uint32) proxyHandler {
		s.id = id
		core.onProxyRemoved(id, s.removedByServer)
		return s.handle
	}
	if _, err := core.CreateObject("client-node", TypeClientNode, VersionClientNode, cfg.Props, bind); err != nil {
		return nil, fmt.Errorf("create client node: %w", err)
	}

	// From here the server may already have sent Transport, so a failure has
	// to release the fds and the data loop it brought.
	if err := s.sendNodeUpdate(); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("send node update: %w", err)
	}
	if err := s.sendPortUpdate(nil); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("send port update: %w", err)
	}
	go func() {
		<-core.Done()
		_ = s.Close()
	}()
	return s, nil
}

// Done is closed once the stream has ended.
func (s *Stream) Done() <-chan struct{} { return s.done }

// Err returns why the stream ended, or nil while it runs or after a Close.
func (s *Stream) Err() error {
	select {
	case <-s.done:
	default:
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closeErr != nil {
		return s.closeErr
	}
	return s.core.Err()
}

// Close stops the data loop, releases the memory and fds and destroys the node
// on the server. It is safe to call more than once and from several goroutines:
// every call returns once that cleanup has finished.
func (s *Stream) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		<-s.done
		return nil
	}
	s.closed = true
	s.retireLoopLocked()
	s.mu.Unlock()

	s.loopWG.Wait()

	s.mu.Lock()
	s.releaseTransport()
	// A removed node's id is free again and must not be destroyed.
	if s.core.Err() == nil && !s.nodeRemoved {
		if err := s.core.DestroyObject(s.id); err != nil {
			log.Debugf("pipewire: destroy node: %v", err)
		}
	}
	s.mu.Unlock()
	close(s.done)
	return nil
}

// removedByServer ends the stream whose node the server removed. A removal that
// follows Close only confirms it.
func (s *Stream) removedByServer() {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Recorded also while Close runs, which must not destroy the freed id.
	s.nodeRemoved = true
	if s.closed {
		return
	}
	if s.closeErr == nil {
		s.closeErr = errNodeRemoved
	}
	// Close waits for the data loop, which the read loop must not do.
	go func() { _ = s.Close() }()
}

func (s *Stream) props() Props { return s.cfg.Props }

// nodeParamInfos and portParamInfos list the params with their access flags.
func (s *Stream) portParamInfos() [][2]uint32 {
	infos := [][2]uint32{
		{paramEnumFormat, paramInfoSerial | paramInfoRead},
		{paramIO, paramInfoSerial | paramInfoRead},
	}
	if len(s.cfg.MetaParams) > 0 {
		infos = append(infos, [2]uint32{paramMeta, paramInfoSerial | paramInfoRead})
	}
	if s.format != nil {
		return append(infos,
			[2]uint32{paramFormat, paramInfoSerial | paramInfoRead | paramInfoWrite},
			[2]uint32{paramBuffers, paramInfoSerial | paramInfoRead})
	}
	return append(infos,
		[2]uint32{paramFormat, paramInfoWrite},
		[2]uint32{paramBuffers, 0})
}

func (s *Stream) sendNodeUpdate() error {
	var m Msg
	m.PushStruct()
	m.Int(updateParams | updateInfo)
	m.Int(int32(len(s.cfg.EnumFormats)))
	for _, p := range s.cfg.EnumFormats {
		m.Pod(p)
	}
	s.writeNodeInfo(&m.Builder, nodeChangeFlags|nodeChangeProps|nodeChangeParams)
	m.Pop()
	return s.core.SendOn(s.id, nodeMethodUpdate, &m)
}

func (s *Stream) sendNodeInfoUpdate() error {
	var m Msg
	m.PushStruct()
	m.Int(updateInfo)
	m.Int(0)
	s.writeNodeInfo(&m.Builder, nodeChangeFlags)
	m.Pop()
	return s.core.SendOn(s.id, nodeMethodUpdate, &m)
}

func (s *Stream) writeNodeInfo(b *Builder, changeMask int64) {
	var props Props
	if changeMask&nodeChangeProps != 0 {
		props = s.props()
	}
	b.PushStruct()
	b.Int(1) // max input ports
	b.Int(0) // max output ports
	b.Long(changeMask)
	b.Long(nodeFlagRT)
	b.Int(int32(len(props)))
	for _, kv := range props {
		b.String(kv.Key)
		b.String(kv.Value)
	}
	var infos [][2]uint32
	if changeMask&nodeChangeParams != 0 {
		infos = [][2]uint32{{paramEnumFormat, paramInfoSerial | paramInfoRead}}
	}
	b.Int(int32(len(infos)))
	for _, in := range infos {
		b.ID(in[0])
		b.Int(int32(in[1]))
	}
	b.Pop()
}

// sendPortUpdate reports the input port's params and info. extra are params
// appended after the EnumFormat pods.
func (s *Stream) sendPortUpdate(extra [][]byte) error {
	params := append([][]byte(nil), s.cfg.EnumFormats...)
	params = append(params, s.cfg.MetaParams...)
	params = append(params, extra...)
	params = append(params, ioBuffersParam())

	var m Msg
	m.PushStruct()
	m.Int(0) // input
	m.Int(0) // port 0
	m.Int(updateParams | updateInfo)
	m.Int(int32(len(params)))
	for _, p := range params {
		m.Pod(p)
	}
	m.PushStruct()
	m.Long(portChangeFlags | portChangeRate | portChangeProps | portChangeParams)
	m.Long(0)
	m.Int(0)
	m.Int(1)
	portProps := Props{
		{"port.group", "stream.0"},
		{"port.id", "0"},
		{"port.name", "input_0"},
		{"port.direction", "in"},
	}
	m.Int(int32(len(portProps)))
	for _, kv := range portProps {
		m.String(kv.Key)
		m.String(kv.Value)
	}
	infos := s.portParamInfos()
	m.Int(int32(len(infos)))
	for _, in := range infos {
		m.ID(in[0])
		m.Int(int32(in[1]))
	}
	m.Pop()
	m.Pop()
	return s.core.SendOn(s.id, nodeMethodPortUpdate, &m)
}

func ioBuffersParam() []byte {
	var b Builder
	b.PushObject(objectTypeParamIO, paramIO)
	b.Prop(1, 0)
	b.ID(ioTypeBuffers)
	b.Prop(2, 0)
	b.Int(int32(unsafe.Sizeof(IOBuffers{})))
	b.Pop()
	return b.Bytes()
}
