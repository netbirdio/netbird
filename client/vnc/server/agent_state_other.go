//go:build (!linux && !darwin) || android || ios

package server

// Cleanup has nothing to stop on these platforms. Windows ties its agents to
// the service with a kill-on-close job object, so they die with the service,
// and the other platforms run no per-session agent.
func (s *AgentState) Cleanup() error {
	return nil
}
