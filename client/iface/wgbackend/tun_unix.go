//go:build linux || darwin || freebsd || openbsd

package wgbackend

import "github.com/amnezia-vpn/amneziawg-go/v3/tun"

var (
	CreateTUN         = tun.CreateTUN
	CreateTUNFromFile = tun.CreateTUNFromFile
)
