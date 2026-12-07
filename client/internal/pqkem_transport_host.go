//go:build !ios

package internal

import (
	"net"
	"net/netip"
)

// listenHostUDP binds the transport socket on the host network stack.
func listenHostUDP(overlayIP netip.Addr, port uint16, _ string) (net.PacketConn, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IP(overlayIP.AsSlice()), Port: int(port)})
	if err != nil {
		return nil, err
	}
	return conn, nil
}
