//go:build linux && !android

package server

// newServiceAgentManager starts the manager that owns the per-session agent.
// Called once per server via Server.serviceAgent.
func (s *Server) newServiceAgentManager() (sessionAgent, func()) {
	mgr := newLinuxAgentManager(s.ctx)
	return mgr, mgr.stop
}
