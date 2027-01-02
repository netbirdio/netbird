//go:build freebsd

package server

import "net"

// serviceAcceptLoop is not supported on FreeBSD.
func (s *Server) serviceAcceptLoop(ln net.Listener) {
	s.log.Warn("service mode not supported on FreeBSD, falling back to direct mode")
	s.acceptLoop(ln)
}
