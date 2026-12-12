//go:build linux && !android && !(mips || mips64 || ppc64 || s390x)

package native

// Shared memory layouts, translated from spa/node/io.h and the activation
// record in src/pipewire/private.h (PipeWire, MIT licensed). The daemon and
// the client read and write these areas concurrently, so field order, sizes
// and padding must match the C structs exactly.

// Status values of IOBuffers.Status (SPA_STATUS_*).
const (
	StatusOK       int32 = 0
	StatusNeedData int32 = 1 << 0
	StatusHaveData int32 = 1 << 1
	StatusStopped  int32 = 1 << 2
	StatusDrained  int32 = 1 << 3
)

// Activation status values (PW_NODE_ACTIVATION_*).
const (
	ActivationNotTriggered uint32 = 0
	ActivationTriggered    uint32 = 1
	ActivationAwake        uint32 = 2
	ActivationFinished     uint32 = 3
	ActivationInactive     uint32 = 4

	// ActivationVersion is PW_VERSION_NODE_ACTIVATION.
	ActivationVersion uint32 = 1
)

// Activation flags (PW_NODE_ACTIVATION_FLAG_*).
const (
	ActivationFlagProfiler uint32 = 1 << 0
	ActivationFlagAsync    uint32 = 1 << 1
)

// IOBuffers is struct spa_io_buffers.
type IOBuffers struct {
	Status   int32
	BufferID uint32
}

// IOAsyncBuffers is struct spa_io_async_buffers.
type IOAsyncBuffers struct {
	Buffers [2]IOBuffers
}

// Fraction is struct spa_fraction.
type Fraction struct {
	Num   uint32
	Denom uint32
}

// IOClock is struct spa_io_clock.
type IOClock struct {
	Flags          uint32
	ID             uint32
	Name           [64]byte
	Nsec           uint64
	Rate           Fraction
	Position       uint64
	Duration       uint64
	Delay          int64
	RateDiff       float64
	NextNsec       uint64
	TargetRate     Fraction
	TargetDuration uint64
	TargetSeq      uint32
	Cycle          uint32
	Xrun           uint64
}

// IOVideoSize is struct spa_io_video_size.
type IOVideoSize struct {
	Flags     uint32
	Stride    uint32
	Size      [2]uint32
	Framerate Fraction
	Padding   [4]uint32
}

// IOSegmentBar is struct spa_io_segment_bar.
type IOSegmentBar struct {
	Flags          uint32
	Offset         uint32
	SignatureNum   float32
	SignatureDenom float32
	BPM            float64
	Beat           float64
	BarStartTick   float64
	TicksPerBeat   float64
	Padding        [4]uint32
}

// IOSegmentVideo is struct spa_io_segment_video.
type IOSegmentVideo struct {
	Flags      uint32
	Offset     uint32
	Framerate  Fraction
	Hours      uint32
	Minutes    uint32
	Seconds    uint32
	Frames     uint32
	FieldCount uint32
	Padding    [11]uint32
}

// IOSegment is struct spa_io_segment.
type IOSegment struct {
	Version  uint32
	Flags    uint32
	Start    uint64
	Duration uint64
	Rate     float64
	Position uint64
	Bar      IOSegmentBar
	Video    IOSegmentVideo
}

// ioPositionMaxSegments is SPA_IO_POSITION_MAX_SEGMENTS.
const ioPositionMaxSegments = 8

// IOPosition is struct spa_io_position.
type IOPosition struct {
	Clock     IOClock
	Video     IOVideoSize
	Offset    int64
	State     uint32
	NSegments uint32
	Segments  [ioPositionMaxSegments]IOSegment
}

// ActivationState is struct pw_node_activation_state.
type ActivationState struct {
	Status   int32
	Required int32
	Pending  int32
}

// Activation is struct pw_node_activation. Bits holds the version,
// pending_sync and pending_new_pos bit fields.
type Activation struct {
	Status          uint32
	Bits            uint32
	State           [2]ActivationState
	SignalTime      uint64
	AwakeTime       uint64
	FinishTime      uint64
	PrevSignalTime  uint64
	Reposition      IOSegment
	Segment         IOSegment
	SegmentOwner    [16]uint32
	PrevAwakeTime   uint64
	PrevFinishTime  uint64
	Padding         [7]uint32
	ClientVersion   uint32
	ServerVersion   uint32
	ActiveDriverID  uint32
	DriverID        uint32
	Flags           uint32
	Position        IOPosition
	SyncTimeout     uint64
	SyncLeft        uint64
	CPULoad         [3]float32
	XrunCount       uint32
	XrunTime        uint64
	XrunDelay       uint64
	MaxDelay        uint64
	Command         uint32
	RepositionOwner uint32
}
