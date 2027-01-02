//go:build !(linux && !android) || mips || mips64 || ppc64 || s390x

package pipewire

import "os"

// Available reports whether this build can read PipeWire streams.
func Available() bool { return false }

// Stream is a running capture stream. Platforms without PipeWire never create one.
type Stream struct{}

// Open always fails on this platform with ErrUnavailable. fd is closed.
func Open(fd int, _ uint32, _ func(Frame)) (*Stream, error) {
	closeFD(fd)
	return nil, ErrUnavailable
}

// Done is closed once the stream has stopped.
func (s *Stream) Done() <-chan struct{} { return nil }

// Err returns why the stream stopped, or nil after a normal Close.
func (s *Stream) Err() error { return nil }

// Close stops the stream and waits for it to finish. Safe to call repeatedly.
func (s *Stream) Close() {}

// closeFD closes a descriptor Open was given and cannot use.
func closeFD(fd int) {
	if fd >= 0 {
		_ = os.NewFile(uintptr(fd), "pipewire-remote").Close()
	}
}
