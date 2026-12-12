//go:build (linux && !android) || freebsd

package server

func (s *Server) platformInit() {
	// no-op on X11
}

func (s *Server) platformSessionManager() virtualSessionManager {
	return newSessionManager(s.log, s.onVirtualProcesses)
}

func (s *Server) platformShutdown() {
	// no-op on this platform
}
