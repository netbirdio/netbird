//go:build linux && !android

package server

import (
	"context"
	"errors"
	"net"
	"os"
	"time"
)

// consoleProbeTimeout bounds the logind lookup made for each connection.
const consoleProbeTimeout = 2 * time.Second

// newServiceAgentManager starts the manager that owns the per-session agent.
// Called once per server via Server.serviceAgent.
func (s *Server) newServiceAgentManager() (sessionAgent, func()) {
	mgr := newLinuxAgentManager(s.ctx, s.onAgentState)
	return mgr, mgr.stop
}

// serveThroughWaylandAgent proxies conn to the per-session agent when the
// console session is Wayland, and reports whether it did. The caller still
// owns the connection slot; the tracked conn is untracked here.
func (s *Server) serveThroughWaylandAgent(conn net.Conn) bool {
	mgr := s.waylandConsoleAgent()
	if mgr == nil {
		return false
	}
	metered := newProxyMetricsConn(conn, s.sessionRecorder)
	s.retrackConn(conn, metered)
	defer s.untrackConn(metered)
	s.handleServiceConnection(metered, mgr)
	return true
}

// waylandConsoleAgent returns the per-session agent manager when this server
// captures in process but the console session is Wayland, which only an
// agent inside that session can capture. It returns nil otherwise, and in an
// agent, which must never hand a connection on to another agent.
func (s *Server) waylandConsoleAgent() sessionAgent {
	if len(s.agentToken) > 0 {
		return nil
	}
	if os.Geteuid() != 0 {
		// A daemon that is not root cannot start an agent as another user, and
		// captures its own session in process.
		s.log.Debugf("not running as root, serving the connection in process")
		return nil
	}
	ctx, cancel := context.WithTimeout(s.ctx, consoleProbeTimeout)
	defer cancel()
	sess, err := activeGraphicalSession(ctx)
	if err != nil {
		if !errors.Is(err, errNoConsoleUser) {
			s.log.Debugf("console session probe failed, capturing in process: %v", err)
		}
		return nil
	}
	if sess.Type != "wayland" {
		return nil
	}
	mgr := s.serviceAgent()
	if mgr != nil {
		s.log.Debugf("console session %s is Wayland, serving the connection through the per-session agent", sess.ID)
	}
	return mgr
}
