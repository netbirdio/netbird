//go:build windows || (darwin && !ios) || (linux && !android)

package server

import (
	"net"

	log "github.com/sirupsen/logrus"
)

// serviceAcceptLoop proxies each VNC connection to the per-user agent that the
// platform's agent manager spawns inside the user's session.
// handleServiceConnection checks the source and runs the Noise_IK handshake
// before anything reaches the agent.
func (s *Server) serviceAcceptLoop(ln net.Listener) {
	if ln == nil {
		return
	}

	mgr := s.serviceAgent()
	if mgr == nil {
		s.log.Error("service mode: no agent manager available")
		return
	}

	log.Info("service mode, proxying connections to the per-user agent")

	for {
		conn, err := ln.Accept()
		if err != nil {
			if !s.retryAccept(ln, err) {
				return
			}
			continue
		}

		// Track before any early-reject path so a concurrent Stop's
		// closeActiveSessions snapshot can never miss a just-accepted
		// socket and let it survive shutdown.
		s.trackConn(conn)
		if !s.tryAcquireConnSlot() {
			s.untrackConn(conn)
			s.log.Warnf("rejecting VNC connection from %s: %d concurrent connections in flight", conn.RemoteAddr(), maxConcurrentVNCConns)
			_ = conn.Close()
			continue
		}
		enableTCPKeepAlive(conn, s.log)
		metered := newProxyMetricsConn(conn, s.sessionRecorder)
		s.retrackConn(conn, metered)
		if !s.beginHandler() {
			s.releaseConnSlot()
			s.untrackConn(metered)
			// The wrapper, not the raw conn: newMetricsConn has already
			// started a sampling goroutine that only its own Close stops.
			_ = metered.Close()
			continue
		}
		go func(c net.Conn) {
			defer s.endHandler()
			defer s.releaseConnSlot()
			defer s.untrackConn(c)
			s.handleServiceConnection(c, mgr)
		}(metered)
	}
}
