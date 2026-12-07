//go:build ios

package internal

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"syscall"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

// listenHostUDP binds the transport socket on the host network stack, scoped to the
// NetBird interface. iOS does not route the tunnel provider's own sockets into its
// tunnel, so an unscoped send to a peer's overlay IP fails with EADDRNOTAVAIL.
func listenHostUDP(overlayIP netip.Addr, port uint16, ifaceName string) (net.PacketConn, error) {
	addr := net.JoinHostPort(overlayIP.String(), strconv.Itoa(int(port)))

	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		// Unscoped still serves the Signal bootstrap, only in-tunnel rotations fail.
		log.Warnf("pqkem: lookup interface %q, binding unscoped: %v", ifaceName, err)
		return net.ListenPacket("udp4", addr)
	}

	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	conn, err := lc.ListenPacket(context.Background(), "udp4", addr)
	if err != nil {
		return nil, err
	}
	log.Infof("pqkem: transport bound to interface %s (index %d)", iface.Name, iface.Index)
	return conn, nil
}
