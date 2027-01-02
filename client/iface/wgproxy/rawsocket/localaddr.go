//go:build linux && !android

package rawsocket

import (
	"errors"
	"fmt"
	"net"
	"strconv"

	"golang.org/x/sys/unix"

	nbnet "github.com/netbirdio/netbird/client/net"
)

// LocalIPv6For returns the IPv6 address the kernel would use as the source of a packet
// to remote. The lookup socket carries the same fwmark as the WireGuard socket, so it
// follows the same policy routing. A loopback or unspecified result is an error.
func LocalIPv6For(remote *net.UDPAddr) (net.IP, error) {
	remoteIP := remote.IP.To16()
	if remoteIP == nil || remote.IP.To4() != nil {
		return nil, errors.New("remote is not an IPv6 address")
	}

	sa := &unix.SockaddrInet6{Port: remote.Port}
	copy(sa.Addr[:], remoteIP)
	zoneID, err := zoneIndex(remote.Zone)
	if err != nil {
		return nil, err
	}
	sa.ZoneId = zoneID

	conn, err := net.ListenUDP("udp6", &net.UDPAddr{})
	if err != nil {
		return nil, fmt.Errorf("open probe socket: %w", err)
	}
	defer func() {
		_ = conn.Close()
	}()

	if err := nbnet.SetSocketMark(conn); err != nil {
		return nil, fmt.Errorf("mark probe socket: %w", err)
	}

	rc, err := conn.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("probe socket: %w", err)
	}

	var local unix.Sockaddr
	var opErr error
	if err := rc.Control(func(fd uintptr) {
		if opErr = unix.Connect(int(fd), sa); opErr != nil {
			return
		}
		local, opErr = unix.Getsockname(int(fd))
	}); err != nil {
		return nil, fmt.Errorf("probe socket: %w", err)
	}
	if opErr != nil {
		return nil, fmt.Errorf("route lookup: %w", opErr)
	}

	local6, ok := local.(*unix.SockaddrInet6)
	if !ok {
		return nil, errors.New("unexpected probe socket address family")
	}
	ip := net.IP(local6.Addr[:])
	if ip.IsUnspecified() || ip.IsLoopback() {
		return nil, errors.New("no usable source address")
	}
	return ip, nil
}

func zoneIndex(zone string) (uint32, error) {
	if zone == "" {
		return 0, nil
	}

	ifi, err := net.InterfaceByName(zone)
	if err == nil {
		return uint32(ifi.Index), nil
	}

	idx, parseErr := strconv.ParseUint(zone, 10, 32)
	if parseErr != nil {
		return 0, fmt.Errorf("resolve zone: %w", err)
	}
	return uint32(idx), nil
}
