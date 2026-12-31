//go:build !ios

package securitykey

import (
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"sync"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
)

const (
	coreFoundationPath = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
	ioKitPath          = "/System/Library/Frameworks/IOKit.framework/IOKit"

	cfStringEncodingUTF8 = 0x08000100
	cfNumberSInt32Type   = 3
	ioHIDReportOutput    = 1

	ioReturnNotPrivileged   = 0xe00002c1
	ioReturnExclusiveAccess = 0xe00002c5
	ioReturnNotPermitted    = 0xe00002e2
)

type ioKit struct {
	cfRelease          func(ref uintptr)
	cfStringCreate     func(alloc uintptr, str string, encoding uint32) uintptr
	cfStringGetCString func(str uintptr, buf *byte, size int, encoding uint32) bool
	cfGetTypeID        func(ref uintptr) uintptr
	cfStringGetTypeID  func() uintptr
	cfNumberCreate     func(alloc uintptr, numberType int, value *int32) uintptr
	cfDictionaryCreate func(alloc uintptr, capacity int, keyCallbacks, valueCallbacks uintptr) uintptr
	cfDictionarySet    func(dict, key, value uintptr)
	cfSetGetCount      func(set uintptr) int
	cfSetGetValues     func(set uintptr, values *uintptr)
	cfRunLoopCurrent   func() uintptr
	cfRunLoopRun       func(mode uintptr, seconds float64, returnAfterSourceHandled bool) int32

	managerCreate      func(alloc uintptr, options uint32) uintptr
	managerSetMatching func(manager, matching uintptr)
	managerCopyDevices func(manager uintptr) uintptr
	deviceCreate       func(alloc uintptr, service uint32) uintptr
	deviceOpen         func(device uintptr, options uint32) int32
	deviceClose        func(device uintptr, options uint32) int32
	deviceProperty     func(device, key uintptr) uintptr
	deviceService      func(device uintptr) uint32
	deviceSchedule     func(device, runLoop, mode uintptr)
	deviceUnschedule   func(device, runLoop, mode uintptr)
	deviceRegister     func(device uintptr, report *byte, length int, callback, context uintptr)
	deviceSetReport    func(device uintptr, reportType int32, reportID int, report *byte, length int) int32
	entryID            func(entry uint32, id *uint64) int32
	entryIDMatching    func(id uint64) uintptr
	matchingService    func(mainPort uint32, matching uintptr) uint32
	objectRelease      func(object uint32) int32

	keyCallbacks   uintptr
	valueCallbacks uintptr
	// runLoopMode names the default run loop mode, which run loops match by value.
	runLoopMode   uintptr
	inputCallback uintptr
}

var loadIOKit = sync.OnceValues(func() (*ioKit, error) {
	cf, err := purego.Dlopen(coreFoundationPath, purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return nil, fmt.Errorf("open CoreFoundation: %w", err)
	}
	iokit, err := purego.Dlopen(ioKitPath, purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return nil, fmt.Errorf("open IOKit: %w", err)
	}

	lib := &ioKit{}
	for _, fn := range []struct {
		handle uintptr
		ptr    any
		name   string
	}{
		{cf, &lib.cfRelease, "CFRelease"},
		{cf, &lib.cfStringCreate, "CFStringCreateWithCString"},
		{cf, &lib.cfStringGetCString, "CFStringGetCString"},
		{cf, &lib.cfGetTypeID, "CFGetTypeID"},
		{cf, &lib.cfStringGetTypeID, "CFStringGetTypeID"},
		{cf, &lib.cfNumberCreate, "CFNumberCreate"},
		{cf, &lib.cfDictionaryCreate, "CFDictionaryCreateMutable"},
		{cf, &lib.cfDictionarySet, "CFDictionarySetValue"},
		{cf, &lib.cfSetGetCount, "CFSetGetCount"},
		{cf, &lib.cfSetGetValues, "CFSetGetValues"},
		{cf, &lib.cfRunLoopCurrent, "CFRunLoopGetCurrent"},
		{cf, &lib.cfRunLoopRun, "CFRunLoopRunInMode"},
		{iokit, &lib.managerCreate, "IOHIDManagerCreate"},
		{iokit, &lib.managerSetMatching, "IOHIDManagerSetDeviceMatching"},
		{iokit, &lib.managerCopyDevices, "IOHIDManagerCopyDevices"},
		{iokit, &lib.deviceCreate, "IOHIDDeviceCreate"},
		{iokit, &lib.deviceOpen, "IOHIDDeviceOpen"},
		{iokit, &lib.deviceClose, "IOHIDDeviceClose"},
		{iokit, &lib.deviceProperty, "IOHIDDeviceGetProperty"},
		{iokit, &lib.deviceService, "IOHIDDeviceGetService"},
		{iokit, &lib.deviceSchedule, "IOHIDDeviceScheduleWithRunLoop"},
		{iokit, &lib.deviceUnschedule, "IOHIDDeviceUnscheduleFromRunLoop"},
		{iokit, &lib.deviceRegister, "IOHIDDeviceRegisterInputReportCallback"},
		{iokit, &lib.deviceSetReport, "IOHIDDeviceSetReport"},
		{iokit, &lib.entryID, "IORegistryEntryGetRegistryEntryID"},
		{iokit, &lib.entryIDMatching, "IORegistryEntryIDMatching"},
		{iokit, &lib.matchingService, "IOServiceGetMatchingService"},
		{iokit, &lib.objectRelease, "IOObjectRelease"},
	} {
		sym, err := purego.Dlsym(fn.handle, fn.name)
		if err != nil {
			return nil, fmt.Errorf("look up %s: %w", fn.name, err)
		}
		purego.RegisterFunc(fn.ptr, sym)
	}

	if lib.keyCallbacks, err = purego.Dlsym(cf, "kCFTypeDictionaryKeyCallBacks"); err != nil {
		return nil, fmt.Errorf("look up dictionary key callbacks: %w", err)
	}
	if lib.valueCallbacks, err = purego.Dlsym(cf, "kCFTypeDictionaryValueCallBacks"); err != nil {
		return nil, fmt.Errorf("look up dictionary value callbacks: %w", err)
	}
	lib.runLoopMode = lib.cfStringCreate(0, "kCFRunLoopDefaultMode", cfStringEncodingUTF8)
	// purego callbacks are never freed, so one serves every device.
	lib.inputCallback = purego.NewCallback(inputReport)
	return lib, nil
})

// openDevices maps the IOHIDDeviceRef of every open device to its *macDevice.
var openDevices sync.Map

// inputReport is the IOHIDReportCallback, its context the device it was registered for.
func inputReport(device uintptr, _ int32, _ uintptr, _ int32, _ uint32, report *byte, length int) {
	if d, ok := openDevices.Load(device); ok && length > 0 {
		d.(*macDevice).queue = append(d.(*macDevice).queue, append([]byte(nil), unsafe.Slice(report, length)...))
	}
}

func enumerate() ([]deviceInfo, error) {
	lib, err := loadIOKit()
	if err != nil {
		return nil, err
	}
	manager := lib.managerCreate(0, 0)
	if manager == 0 {
		return nil, errors.New("create HID manager")
	}
	defer lib.cfRelease(manager)

	matching := lib.cfDictionaryCreate(0, 0, lib.keyCallbacks, lib.valueCallbacks)
	defer lib.cfRelease(matching)
	lib.setNumber(matching, "DeviceUsagePage", fidoUsagePage)
	lib.setNumber(matching, "DeviceUsage", fidoUsage)
	lib.managerSetMatching(manager, matching)

	set := lib.managerCopyDevices(manager)
	if set == 0 {
		return nil, nil
	}
	defer lib.cfRelease(set)
	count := lib.cfSetGetCount(set)
	if count == 0 {
		return nil, nil
	}
	refs := make([]uintptr, count)
	lib.cfSetGetValues(set, &refs[0])

	var devices []deviceInfo
	for _, ref := range refs {
		var id uint64
		if lib.entryID(lib.deviceService(ref), &id) != 0 {
			continue
		}
		devices = append(devices, deviceInfo{path: strconv.FormatUint(id, 10), product: lib.stringProperty(ref, "Product")})
	}
	return devices, nil
}

func (lib *ioKit) setNumber(dict uintptr, key string, value int32) {
	k := lib.cfStringCreate(0, key, cfStringEncodingUTF8)
	v := lib.cfNumberCreate(0, cfNumberSInt32Type, &value)
	lib.cfDictionarySet(dict, k, v)
	lib.cfRelease(k)
	lib.cfRelease(v)
}

func (lib *ioKit) stringProperty(device uintptr, key string) string {
	k := lib.cfStringCreate(0, key, cfStringEncodingUTF8)
	defer lib.cfRelease(k)
	value := lib.deviceProperty(device, k)
	if value == 0 || lib.cfGetTypeID(value) != lib.cfStringGetTypeID() {
		return ""
	}
	var buf [256]byte
	if !lib.cfStringGetCString(value, &buf[0], len(buf), cfStringEncodingUTF8) {
		return ""
	}
	return unsafe.String(&buf[0], cStringLength(buf[:]))
}

func cStringLength(buf []byte) int {
	for i, b := range buf {
		if b == 0 {
			return i
		}
	}
	return len(buf)
}

// macDevice is bound to the thread that opened it, whose run loop delivers its reports.
type macDevice struct {
	lib     *ioKit
	ref     uintptr
	runLoop uintptr
	buf     [reportSize]byte
	queue   [][]byte
}

// openDevice locks the calling goroutine to its thread until the device is closed.
func openDevice(path string) (hidDevice, error) {
	lib, err := loadIOKit()
	if err != nil {
		return nil, err
	}
	id, err := strconv.ParseUint(path, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("parse device path: %w", err)
	}
	service := lib.matchingService(0, lib.entryIDMatching(id))
	if service == 0 {
		return nil, errors.New("the security key is gone")
	}
	defer lib.objectRelease(service)
	ref := lib.deviceCreate(0, service)
	if ref == 0 {
		return nil, errors.New("create HID device")
	}
	if status := uint32(lib.deviceOpen(ref, 0)); status != 0 {
		lib.cfRelease(ref)
		switch status {
		case ioReturnNotPrivileged, ioReturnExclusiveAccess, ioReturnNotPermitted:
			return nil, fmt.Errorf("open: %w: IOReturn 0x%08x", ErrBusy, status)
		default:
			return nil, fmt.Errorf("open: IOReturn 0x%08x", status)
		}
	}

	runtime.LockOSThread()
	d := &macDevice{lib: lib, ref: ref, runLoop: lib.cfRunLoopCurrent()}
	openDevices.Store(ref, d)
	lib.deviceRegister(ref, &d.buf[0], len(d.buf), lib.inputCallback, ref)
	lib.deviceSchedule(ref, d.runLoop, lib.runLoopMode)
	return d, nil
}

func (d *macDevice) write(report []byte) error {
	if status := uint32(d.lib.deviceSetReport(d.ref, ioHIDReportOutput, 0, &report[0], len(report))); status != 0 {
		return fmt.Errorf("set report: IOReturn 0x%08x", status)
	}
	return nil
}

func (d *macDevice) read(timeout time.Duration) ([]byte, error) {
	if len(d.queue) == 0 {
		d.lib.cfRunLoopRun(d.lib.runLoopMode, timeout.Seconds(), true)
	}
	if len(d.queue) == 0 {
		return nil, nil
	}
	report := d.queue[0]
	d.queue = d.queue[1:]
	return report, nil
}

func (d *macDevice) close() {
	d.lib.deviceUnschedule(d.ref, d.runLoop, d.lib.runLoopMode)
	openDevices.Delete(d.ref)
	d.lib.deviceClose(d.ref, 0)
	d.lib.cfRelease(d.ref)
	runtime.KeepAlive(d)
	runtime.UnlockOSThread()
}
