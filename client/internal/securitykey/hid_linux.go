//go:build !android

package securitykey

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const hidrawClass = "/sys/class/hidraw"

// enumerate reads the report descriptors of the hidraw devices from sysfs.
func enumerate() ([]deviceInfo, error) {
	entries, err := os.ReadDir(hidrawClass)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var devices []deviceInfo
	for _, entry := range entries {
		dir := filepath.Join(hidrawClass, entry.Name(), "device")
		desc, err := os.ReadFile(filepath.Join(dir, "report_descriptor"))
		// A device can be unplugged while it is being listed.
		if err != nil || !isFIDODescriptor(desc) {
			continue
		}
		devices = append(devices, deviceInfo{path: "/dev/" + entry.Name(), product: productName(dir)})
	}
	return devices, nil
}

func productName(dir string) string {
	uevent, err := os.ReadFile(filepath.Join(dir, "uevent"))
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(uevent)) {
		if name, ok := strings.CutPrefix(line, "HID_NAME="); ok {
			return strings.TrimSpace(name)
		}
	}
	return ""
}

type hidrawDevice struct {
	fd int
}

func openDevice(path string) (hidDevice, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.EBUSY) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
		return nil, fmt.Errorf("open: %w: %w", ErrBusy, err)
	}
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	return &hidrawDevice{fd: fd}, nil
}

func (d *hidrawDevice) write(report []byte) error {
	// hidraw takes the report ID, zero for unnumbered reports, ahead of the report.
	_, err := unix.Write(d.fd, append([]byte{0}, report...))
	return err
}

func (d *hidrawDevice) read(timeout time.Duration) ([]byte, error) {
	fds := []unix.PollFd{{Fd: int32(d.fd), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, int(timeout.Milliseconds()))
	if errors.Is(err, unix.EINTR) || err == nil && n == 0 {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("poll: %w", err)
	}

	report := make([]byte, reportSize)
	n, err = unix.Read(d.fd, report)
	if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return report[:n], nil
}

func (d *hidrawDevice) close() {
	_ = unix.Close(d.fd)
}
