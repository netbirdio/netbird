package pipewire

import "os"

// closeFD closes a descriptor Open was given and failed to hand to libpipewire.
func closeFD(fd int) {
	if fd >= 0 {
		_ = os.NewFile(uintptr(fd), "pipewire-remote").Close()
	}
}
