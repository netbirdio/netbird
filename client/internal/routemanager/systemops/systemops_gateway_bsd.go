//go:build (darwin && !ios) || dragonfly || freebsd || netbsd

package systemops

import (
	"net"

	"golang.org/x/net/route"
)

// interfaceGateway returns the gateway sockaddr for a route bound to intf; a
// link-level address suffices here.
func interfaceGateway(intf *net.Interface, _ bool) (route.Addr, error) {
	return &route.LinkAddr{Index: intf.Index, Name: intf.Name}, nil
}
