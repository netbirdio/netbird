//go:build linux && !android && !(mips || mips64 || ppc64 || s390x)

package native

import (
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
)

// The activation record and the io areas live in memory shared with the
// PipeWire daemon, so the Go structs must match the C layout byte for byte.
// The offsets below are the C offsetof values for struct pw_node_activation
// (src/pipewire/private.h) and the structs in spa/node/io.h on 64 bit
// targets, taken from a C compile against the SPA headers.

func TestIOStructSizes(t *testing.T) {
	assert.Equal(t, uintptr(8), unsafe.Sizeof(IOBuffers{}), "spa_io_buffers")
	assert.Equal(t, uintptr(16), unsafe.Sizeof(IOAsyncBuffers{}), "spa_io_async_buffers")
	assert.Equal(t, uintptr(160), unsafe.Sizeof(IOClock{}), "spa_io_clock")
	assert.Equal(t, uintptr(40), unsafe.Sizeof(IOVideoSize{}), "spa_io_video_size")
	assert.Equal(t, uintptr(64), unsafe.Sizeof(IOSegmentBar{}), "spa_io_segment_bar")
	assert.Equal(t, uintptr(80), unsafe.Sizeof(IOSegmentVideo{}), "spa_io_segment_video")
	assert.Equal(t, uintptr(184), unsafe.Sizeof(IOSegment{}), "spa_io_segment")
	assert.Equal(t, uintptr(1688), unsafe.Sizeof(IOPosition{}), "spa_io_position")
	assert.Equal(t, uintptr(12), unsafe.Sizeof(ActivationState{}), "pw_node_activation_state")
	assert.Equal(t, uintptr(2312), unsafe.Sizeof(Activation{}), "pw_node_activation")
}

func TestIOBuffersOffsets(t *testing.T) {
	var b IOBuffers
	assert.Equal(t, uintptr(0), unsafe.Offsetof(b.Status))
	assert.Equal(t, uintptr(4), unsafe.Offsetof(b.BufferID))
}

func TestIOClockOffsets(t *testing.T) {
	var c IOClock
	assert.Equal(t, uintptr(0), unsafe.Offsetof(c.Flags))
	assert.Equal(t, uintptr(4), unsafe.Offsetof(c.ID))
	assert.Equal(t, uintptr(8), unsafe.Offsetof(c.Name))
	assert.Equal(t, uintptr(72), unsafe.Offsetof(c.Nsec))
	assert.Equal(t, uintptr(80), unsafe.Offsetof(c.Rate))
	assert.Equal(t, uintptr(88), unsafe.Offsetof(c.Position))
	assert.Equal(t, uintptr(96), unsafe.Offsetof(c.Duration))
	assert.Equal(t, uintptr(104), unsafe.Offsetof(c.Delay))
	assert.Equal(t, uintptr(112), unsafe.Offsetof(c.RateDiff))
	assert.Equal(t, uintptr(120), unsafe.Offsetof(c.NextNsec))
	assert.Equal(t, uintptr(128), unsafe.Offsetof(c.TargetRate))
	assert.Equal(t, uintptr(136), unsafe.Offsetof(c.TargetDuration))
	assert.Equal(t, uintptr(144), unsafe.Offsetof(c.TargetSeq))
	assert.Equal(t, uintptr(148), unsafe.Offsetof(c.Cycle))
	assert.Equal(t, uintptr(152), unsafe.Offsetof(c.Xrun))
}

func TestIOPositionOffsets(t *testing.T) {
	var p IOPosition
	assert.Equal(t, uintptr(0), unsafe.Offsetof(p.Clock))
	assert.Equal(t, uintptr(160), unsafe.Offsetof(p.Video))
	assert.Equal(t, uintptr(200), unsafe.Offsetof(p.Offset))
	assert.Equal(t, uintptr(208), unsafe.Offsetof(p.State))
	assert.Equal(t, uintptr(212), unsafe.Offsetof(p.NSegments))
	assert.Equal(t, uintptr(216), unsafe.Offsetof(p.Segments))
}

func TestIOSegmentOffsets(t *testing.T) {
	var s IOSegment
	assert.Equal(t, uintptr(0), unsafe.Offsetof(s.Version))
	assert.Equal(t, uintptr(4), unsafe.Offsetof(s.Flags))
	assert.Equal(t, uintptr(8), unsafe.Offsetof(s.Start))
	assert.Equal(t, uintptr(16), unsafe.Offsetof(s.Duration))
	assert.Equal(t, uintptr(24), unsafe.Offsetof(s.Rate))
	assert.Equal(t, uintptr(32), unsafe.Offsetof(s.Position))
	assert.Equal(t, uintptr(40), unsafe.Offsetof(s.Bar))
	assert.Equal(t, uintptr(104), unsafe.Offsetof(s.Video))
}

func TestActivationOffsets(t *testing.T) {
	var a Activation
	assert.Equal(t, uintptr(0), unsafe.Offsetof(a.Status))
	assert.Equal(t, uintptr(4), unsafe.Offsetof(a.Bits))
	assert.Equal(t, uintptr(8), unsafe.Offsetof(a.State))
	var s ActivationState
	assert.Equal(t, uintptr(0), unsafe.Offsetof(s.Status))
	assert.Equal(t, uintptr(4), unsafe.Offsetof(s.Required))
	assert.Equal(t, uintptr(8), unsafe.Offsetof(s.Pending))
	assert.Equal(t, uintptr(20), unsafe.Offsetof(a.State)+unsafe.Sizeof(s), "state[1]")
	assert.Equal(t, uintptr(32), unsafe.Offsetof(a.SignalTime))
	assert.Equal(t, uintptr(40), unsafe.Offsetof(a.AwakeTime))
	assert.Equal(t, uintptr(48), unsafe.Offsetof(a.FinishTime))
	assert.Equal(t, uintptr(56), unsafe.Offsetof(a.PrevSignalTime))
	assert.Equal(t, uintptr(64), unsafe.Offsetof(a.Reposition))
	assert.Equal(t, uintptr(248), unsafe.Offsetof(a.Segment))
	assert.Equal(t, uintptr(432), unsafe.Offsetof(a.SegmentOwner))
	assert.Equal(t, uintptr(496), unsafe.Offsetof(a.PrevAwakeTime))
	assert.Equal(t, uintptr(504), unsafe.Offsetof(a.PrevFinishTime))
	assert.Equal(t, uintptr(512), unsafe.Offsetof(a.Padding))
	assert.Equal(t, uintptr(540), unsafe.Offsetof(a.ClientVersion))
	assert.Equal(t, uintptr(544), unsafe.Offsetof(a.ServerVersion))
	assert.Equal(t, uintptr(548), unsafe.Offsetof(a.ActiveDriverID))
	assert.Equal(t, uintptr(552), unsafe.Offsetof(a.DriverID))
	assert.Equal(t, uintptr(556), unsafe.Offsetof(a.Flags))
	assert.Equal(t, uintptr(560), unsafe.Offsetof(a.Position))
	assert.Equal(t, uintptr(2248), unsafe.Offsetof(a.SyncTimeout))
	assert.Equal(t, uintptr(2256), unsafe.Offsetof(a.SyncLeft))
	assert.Equal(t, uintptr(2264), unsafe.Offsetof(a.CPULoad))
	assert.Equal(t, uintptr(2276), unsafe.Offsetof(a.XrunCount))
	assert.Equal(t, uintptr(2280), unsafe.Offsetof(a.XrunTime))
	assert.Equal(t, uintptr(2288), unsafe.Offsetof(a.XrunDelay))
	assert.Equal(t, uintptr(2296), unsafe.Offsetof(a.MaxDelay))
	assert.Equal(t, uintptr(2304), unsafe.Offsetof(a.Command))
	assert.Equal(t, uintptr(2308), unsafe.Offsetof(a.RepositionOwner))
}

func TestActivationConstants(t *testing.T) {
	assert.Equal(t, uint32(0), ActivationNotTriggered)
	assert.Equal(t, uint32(1), ActivationTriggered)
	assert.Equal(t, uint32(2), ActivationAwake)
	assert.Equal(t, uint32(3), ActivationFinished)
	assert.Equal(t, uint32(4), ActivationInactive)
	assert.Equal(t, uint32(1), ActivationVersion, "PW_VERSION_NODE_ACTIVATION")
	assert.Equal(t, int32(0), StatusOK)
	assert.Equal(t, int32(1), StatusNeedData)
	assert.Equal(t, int32(2), StatusHaveData)
}
