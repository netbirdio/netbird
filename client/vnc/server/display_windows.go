//go:build windows

package server

import (
	"errors"
	"fmt"
	"image"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/kirides/go-d3d"
	"github.com/kirides/go-d3d/d3d11"
	"github.com/kirides/go-d3d/dxgi"
	"golang.org/x/sys/windows"
)

var (
	procEnumDisplayMonitors = user32.NewProc("EnumDisplayMonitors")
	procGetMonitorInfoW     = user32.NewProc("GetMonitorInfoW")

	procD3D11CreateDevice = windows.NewLazySystemDLL("d3d11.dll").NewProc("D3D11CreateDevice")
)

const (
	monitorInfoFPrimary = 0x1

	d3dDriverTypeUnknown = 0
	d3d11SDKVersion      = 7
)

// monitorInfoExW mirrors MONITORINFOEXW.
type monitorInfoExW struct {
	CbSize    uint32
	RcMonitor dxgi.RECT
	RcWork    dxgi.RECT
	DwFlags   uint32
	SzDevice  [32]uint16
}

// gdiMonitor is one monitor as EnumDisplayMonitors reports it.
type gdiMonitor struct {
	device  string
	rect    image.Rectangle
	primary bool
}

var (
	// monitorEnumMu serialises EnumDisplayMonitors calls, which share
	// monitorEnumOut through the one callback created for them.
	monitorEnumMu  sync.Mutex
	monitorEnumOut []gdiMonitor
	// monitorEnumCallback is created once: Windows callbacks made with
	// windows.NewCallback are never freed and their number is capped.
	monitorEnumCallback = sync.OnceValue(func() uintptr {
		return windows.NewCallback(func(hMonitor, _, _, _ uintptr) uintptr {
			mi := monitorInfoExW{CbSize: uint32(unsafe.Sizeof(monitorInfoExW{}))}
			if r, _, _ := procGetMonitorInfoW.Call(hMonitor, uintptr(unsafe.Pointer(&mi))); r == 0 {
				return 1
			}
			rc := mi.RcMonitor
			monitorEnumOut = append(monitorEnumOut, gdiMonitor{
				device:  windows.UTF16ToString(mi.SzDevice[:]),
				rect:    image.Rect(int(rc.Left), int(rc.Top), int(rc.Right), int(rc.Bottom)),
				primary: mi.DwFlags&monitorInfoFPrimary != 0,
			})
			return 1
		})
	})
)

// enumGDIMonitors lists the monitors of the calling thread's desktop in
// virtual-screen coordinates.
func enumGDIMonitors() ([]gdiMonitor, error) {
	cb := monitorEnumCallback()
	monitorEnumMu.Lock()
	defer monitorEnumMu.Unlock()
	monitorEnumOut = nil
	r, _, err := procEnumDisplayMonitors.Call(0, 0, cb, 0)
	out := monitorEnumOut
	monitorEnumOut = nil
	if r == 0 {
		return nil, fmt.Errorf("EnumDisplayMonitors: %w", err)
	}
	return out, nil
}

// windowsMonitors returns the display list and the GDI device name of each
// display, keyed by display ID.
func windowsMonitors() ([]Display, map[DisplayID]string, error) {
	mons, err := enumGDIMonitors()
	if err != nil {
		return nil, nil, err
	}
	infos := make([]monitorInfo, 0, len(mons))
	devices := make(map[DisplayID]string, len(mons))
	for i, m := range mons {
		id, name := windowsMonitorID(m.device, i)
		infos = append(infos, monitorInfo{id: id, name: name, rect: m.rect, primary: m.primary})
		if _, taken := devices[id]; !taken {
			devices[id] = m.device
		}
	}
	return monitorDisplays(infos), devices, nil
}

// findDXGIOutput locates the DXGI output driving the GDI display device
// and returns its adapter, which the caller must release, and the output's
// index on that adapter.
func findDXGIOutput(device string) (*dxgi.IDXGIAdapter1, uint, error) {
	var factory *dxgi.IDXGIFactory1
	if err := dxgi.CreateDXGIFactory1(&factory); err != nil {
		return nil, 0, fmt.Errorf("create DXGI factory: %w", err)
	}
	defer factory.Release()

	for ai := uint32(0); ; ai++ {
		var adapter *dxgi.IDXGIAdapter1
		if hr := d3d.HRESULT(factory.EnumAdapters1(ai, &adapter)); hr.Failed() {
			break
		}
		if idx, ok := adapterOutputIndex(adapter, device); ok {
			return adapter, idx, nil
		}
		adapter.Release()
	}
	return nil, 0, fmt.Errorf("no DXGI output for %s", device)
}

// adapterOutputIndex reports the index of the adapter output whose device
// name matches device.
func adapterOutputIndex(adapter *dxgi.IDXGIAdapter1, device string) (uint, bool) {
	for oi := uint32(0); ; oi++ {
		var output *dxgi.IDXGIOutput
		if hr := d3d.HRESULT(adapter.EnumOutputs(oi, &output)); hr.Failed() {
			return 0, false
		}
		name, err := dxgiOutputDeviceName(output)
		output.Release()
		if err == nil && strings.EqualFold(name, device) {
			return uint(oi), true
		}
	}
}

func dxgiOutputDeviceName(output *dxgi.IDXGIOutput) (string, error) {
	var output5 *dxgi.IDXGIOutput5
	if hr := d3d.HRESULT(output.QueryInterface(dxgi.IID_IDXGIOutput5, &output5)); hr.Failed() {
		return "", fmt.Errorf("query IDXGIOutput5: %w", hr)
	}
	defer output5.Release()
	var desc dxgi.DXGI_OUTPUT_DESC
	if hr := d3d.HRESULT(output5.GetDesc(&desc)); hr.Failed() {
		return "", fmt.Errorf("get output desc: %w", hr)
	}
	return windows.UTF16ToString(desc.DeviceName[:]), nil
}

// newD3D11DeviceOn creates a D3D11 device on the given adapter. Desktop
// duplication only works for outputs of the adapter the device runs on.
func newD3D11DeviceOn(adapter *dxgi.IDXGIAdapter1) (*d3d11.ID3D11Device, *d3d11.ID3D11DeviceContext, error) {
	levels := [...]uint32{0xc100, 0xc000, 0xb100, 0xb000, 0xa100, 0xa000}
	var device *d3d11.ID3D11Device
	var deviceCtx *d3d11.ID3D11DeviceContext
	var level uint32
	ret, _, _ := syscall.SyscallN(
		procD3D11CreateDevice.Addr(),
		uintptr(unsafe.Pointer(adapter)),
		d3dDriverTypeUnknown,
		0,
		0,
		uintptr(unsafe.Pointer(&levels[0])),
		uintptr(len(levels)),
		d3d11SDKVersion,
		uintptr(unsafe.Pointer(&device)),
		uintptr(unsafe.Pointer(&level)),
		uintptr(unsafe.Pointer(&deviceCtx)),
	)
	if hr := d3d.HRESULT(ret); hr.Failed() {
		return nil, nil, fmt.Errorf("D3D11CreateDevice: %w", hr)
	}
	if device == nil || deviceCtx == nil {
		if device != nil {
			device.Release()
		}
		if deviceCtx != nil {
			deviceCtx.Release()
		}
		return nil, nil, errors.New("D3D11CreateDevice returned no device")
	}
	return device, deviceCtx, nil
}
