//go:build !(pipewire && linux && !android && (amd64 || arm64))

package pipewire

// Available reports whether this build can load libpipewire.
func Available() bool { return false }

// Stream is a running capture stream. Builds without the pipewire tag never
// create one.
type Stream struct{}

// Open always fails in this build with ErrUnavailable. fd is closed.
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
