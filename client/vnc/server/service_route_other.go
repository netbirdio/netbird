//go:build !linux && !js && !ios

package server

import "net"

// serveThroughWaylandAgent never takes a connection: only Linux has Wayland
// sessions that in-process capture cannot reach.
func (s *Server) serveThroughWaylandAgent(net.Conn) bool { return false }
