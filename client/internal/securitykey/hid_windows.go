package securitykey

import (
	"errors"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	hidDLL                 = windows.NewLazySystemDLL("hid.dll")
	procHidDGetHidGUID     = hidDLL.NewProc("HidD_GetHidGuid")
	procHidDGetPreparsed   = hidDLL.NewProc("HidD_GetPreparsedData")
	procHidDFreePreparsed  = hidDLL.NewProc("HidD_FreePreparsedData")
	procHidDGetProductName = hidDLL.NewProc("HidD_GetProductString")
	procHidPGetCaps        = hidDLL.NewProc("HidP_GetCaps")

	setupapiDLL              = windows.NewLazySystemDLL("setupapi.dll")
	procSetupDiGetClassDevs  = setupapiDLL.NewProc("SetupDiGetClassDevsW")
	procSetupDiEnumIfaces    = setupapiDLL.NewProc("SetupDiEnumDeviceInterfaces")
	procSetupDiIfaceDetail   = setupapiDLL.NewProc("SetupDiGetDeviceInterfaceDetailW")
	procSetupDiDestroyDevSet = setupapiDLL.NewProc("SetupDiDestroyDeviceInfoList")
)

const (
	digcfPresent         = 0x02
	digcfDeviceInterface = 0x10
	hidpStatusSuccess    = 0x00110000
	writeTimeout         = 3 * time.Second
)

// deviceInterfaceData mirrors SP_DEVICE_INTERFACE_DATA.
type deviceInterfaceData struct {
	size     uint32
	class    windows.GUID
	flags    uint32
	reserved uintptr
}

// hidCaps mirrors HIDP_CAPS.
type hidCaps struct {
	usage        uint16
	usagePage    uint16
	inputLength  uint16
	outputLength uint16
	_            [28]uint16
}

// enumerate lists the HID device interfaces whose top-level collection is FIDO's. The
// devices are opened without access rights, which reads their capabilities only.
func enumerate() ([]deviceInfo, error) {
	paths, err := hidInterfaces()
	if err != nil {
		return nil, err
	}
	var devices []deviceInfo
	for _, path := range paths {
		handle, err := createFile(path, 0, 0)
		if err != nil {
			continue
		}
		caps, err := capabilities(handle)
		if err == nil && caps.usagePage == fidoUsagePage && caps.usage == fidoUsage {
			devices = append(devices, deviceInfo{path: path, product: productName(handle)})
		}
		_ = windows.CloseHandle(handle)
	}
	return devices, nil
}

func hidInterfaces() ([]string, error) {
	var class windows.GUID
	_, _, _ = procHidDGetHidGUID.Call(uintptr(unsafe.Pointer(&class)))

	r, _, err := procSetupDiGetClassDevs.Call(uintptr(unsafe.Pointer(&class)), 0, 0, digcfPresent|digcfDeviceInterface)
	set := windows.Handle(r)
	if set == windows.InvalidHandle {
		return nil, fmt.Errorf("list HID devices: %w", err)
	}
	defer func() { _, _, _ = procSetupDiDestroyDevSet.Call(uintptr(set)) }()

	var paths []string
	for index := uintptr(0); ; index++ {
		data := deviceInterfaceData{size: uint32(unsafe.Sizeof(deviceInterfaceData{}))}
		r, _, err := procSetupDiEnumIfaces.Call(uintptr(set), 0, uintptr(unsafe.Pointer(&class)), index, uintptr(unsafe.Pointer(&data)))
		if r == 0 {
			if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
				return paths, nil
			}
			return nil, fmt.Errorf("list HID interfaces: %w", err)
		}
		if path, ok := interfacePath(set, &data); ok {
			paths = append(paths, path)
		}
	}
}

// interfacePath reads SP_DEVICE_INTERFACE_DETAIL_DATA_W, a DWORD size followed by the path.
func interfacePath(set windows.Handle, data *deviceInterfaceData) (string, bool) {
	var size uint32
	_, _, _ = procSetupDiIfaceDetail.Call(uintptr(set), uintptr(unsafe.Pointer(data)), 0, 0, uintptr(unsafe.Pointer(&size)), 0)
	if size <= 4 {
		return "", false
	}
	detail := make([]uint32, (size+3)/4)
	// The size field states the size of the fixed part of the structure, not of the buffer.
	detail[0] = 6
	if unsafe.Sizeof(uintptr(0)) == 8 {
		detail[0] = 8
	}
	r, _, _ := procSetupDiIfaceDetail.Call(uintptr(set), uintptr(unsafe.Pointer(data)), uintptr(unsafe.Pointer(&detail[0])), uintptr(size), 0, 0)
	if r == 0 {
		return "", false
	}
	return windows.UTF16PtrToString((*uint16)(unsafe.Pointer(&detail[1]))), true
}

func createFile(path string, access, flags uint32) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateFile(name, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, flags, 0)
}

func capabilities(handle windows.Handle) (hidCaps, error) {
	var caps hidCaps
	var preparsed uintptr
	r, _, err := procHidDGetPreparsed.Call(uintptr(handle), uintptr(unsafe.Pointer(&preparsed)))
	if r&0xff == 0 {
		return caps, fmt.Errorf("get preparsed data: %w", err)
	}
	defer func() { _, _, _ = procHidDFreePreparsed.Call(preparsed) }()

	status, _, _ := procHidPGetCaps.Call(preparsed, uintptr(unsafe.Pointer(&caps)))
	if uint32(status) != hidpStatusSuccess {
		return caps, fmt.Errorf("get capabilities: status 0x%08x", uint32(status))
	}
	return caps, nil
}

func productName(handle windows.Handle) string {
	var name [127]uint16
	r, _, _ := procHidDGetProductName.Call(uintptr(handle), uintptr(unsafe.Pointer(&name[0])), unsafe.Sizeof(name))
	if r&0xff == 0 {
		return ""
	}
	return windows.UTF16ToString(name[:])
}

// overlappedIO is one direction of overlapped transfers, its buffer kept while pending.
type overlappedIO struct {
	overlapped windows.Overlapped
	buf        []byte
	pending    bool
}

type winDevice struct {
	handle windows.Handle
	in     overlappedIO
	out    overlappedIO
}

func openDevice(path string) (hidDevice, error) {
	handle, err := createFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_FLAG_OVERLAPPED)
	if errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return nil, fmt.Errorf("open: %w: %w", ErrBusy, err)
	}
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}

	d := &winDevice{handle: handle}
	caps, err := capabilities(handle)
	if err != nil {
		d.close()
		return nil, err
	}
	// The report lengths include the report ID byte.
	d.in.buf = make([]byte, max(int(caps.inputLength), reportSize+1))
	d.out.buf = make([]byte, max(int(caps.outputLength), reportSize+1))
	for _, io := range []*overlappedIO{&d.in, &d.out} {
		if io.overlapped.HEvent, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
			d.close()
			return nil, fmt.Errorf("create event: %w", err)
		}
	}
	return d, nil
}

func (d *winDevice) write(report []byte) error {
	clear(d.out.buf)
	copy(d.out.buf[1:], report)
	err := windows.WriteFile(d.handle, d.out.buf, nil, &d.out.overlapped)
	if err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) {
		return err
	}
	d.out.pending = true
	_, done, err := d.wait(&d.out, writeTimeout)
	if err != nil {
		return err
	}
	if !done {
		d.abort(&d.out)
		return errors.New("write timed out")
	}
	return nil
}

func (d *winDevice) read(timeout time.Duration) ([]byte, error) {
	if !d.in.pending {
		err := windows.ReadFile(d.handle, d.in.buf, nil, &d.in.overlapped)
		if err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) {
			return nil, err
		}
		d.in.pending = true
	}
	n, done, err := d.wait(&d.in, timeout)
	if err != nil || !done || n <= 1 {
		return nil, err
	}
	return append([]byte(nil), d.in.buf[1:n]...), nil
}

// wait reports whether the pending transfer finished within timeout and how many bytes it
// moved.
func (d *winDevice) wait(io *overlappedIO, timeout time.Duration) (uint32, bool, error) {
	event, err := windows.WaitForSingleObject(io.overlapped.HEvent, uint32(timeout.Milliseconds()))
	if err != nil {
		return 0, false, fmt.Errorf("wait for transfer: %w", err)
	}
	if event == uint32(windows.WAIT_TIMEOUT) {
		return 0, false, nil
	}
	io.pending = false
	var n uint32
	if err := windows.GetOverlappedResult(d.handle, &io.overlapped, &n, false); err != nil {
		return 0, false, err
	}
	return n, true, nil
}

// abort cancels a pending transfer and waits until the system no longer uses its buffer.
func (d *winDevice) abort(io *overlappedIO) {
	if !io.pending {
		return
	}
	_ = windows.CancelIoEx(d.handle, &io.overlapped)
	var n uint32
	_ = windows.GetOverlappedResult(d.handle, &io.overlapped, &n, true)
	io.pending = false
}

func (d *winDevice) close() {
	for _, io := range []*overlappedIO{&d.in, &d.out} {
		d.abort(io)
		if io.overlapped.HEvent != 0 {
			_ = windows.CloseHandle(io.overlapped.HEvent)
		}
	}
	_ = windows.CloseHandle(d.handle)
}
