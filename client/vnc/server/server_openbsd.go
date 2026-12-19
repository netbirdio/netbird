package server

import "net"

func (s *Server) platformInit() {
	// no-op on OpenBSD
}

func (s *Server) platformShutdown() {
	// no-op on OpenBSD
}

func (s *Server) platformSessionManager() virtualSessionManager {
	return nil
}

// serviceAcceptLoop is not supported on OpenBSD.
func (s *Server) serviceAcceptLoop(ln net.Listener) {
	s.log.Warn("service mode not supported on OpenBSD, falling back to direct mode")
	s.acceptLoop(ln)
}
