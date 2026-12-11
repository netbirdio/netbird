//go:build linux || darwin || freebsd || openbsd

package wgbackend

import "github.com/amnezia-vpn/amneziawg-go/v3/ipc"

var (
	UAPIListen = ipc.UAPIListen
	UAPIOpen   = ipc.UAPIOpen
)
