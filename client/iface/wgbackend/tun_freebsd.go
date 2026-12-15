//go:build freebsd

package wgbackend

import "github.com/netbirdio/wireguard-go/tun"

// CreatePersistentTUN opens an existing persistent TUN interface or creates
// a non-transient one that survives Close.
var CreatePersistentTUN = tun.CreatePersistentTUN
