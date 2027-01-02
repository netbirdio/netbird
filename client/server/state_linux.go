//go:build !android

package server

import (
	"github.com/netbirdio/netbird/client/firewall/iptables"
	"github.com/netbirdio/netbird/client/firewall/nftables"
	"github.com/netbirdio/netbird/client/internal/dns"
	"github.com/netbirdio/netbird/client/internal/routemanager/systemops"
	"github.com/netbirdio/netbird/client/internal/statemanager"
	"github.com/netbirdio/netbird/client/ssh/config"
	vncserver "github.com/netbirdio/netbird/client/vnc/server"
)

// registerStates registers all states that need crash recovery cleanup.
func registerStates(mgr *statemanager.Manager) {
	mgr.RegisterState(&dns.ShutdownState{})
	mgr.RegisterState(&systemops.ShutdownState{})
	mgr.RegisterState(&nftables.ShutdownState{})
	mgr.RegisterState(&iptables.ShutdownState{})
	mgr.RegisterState(&config.ShutdownState{})
	// Virtual VNC sessions leave an X server and a desktop behind if the daemon
	// dies without stopping them.
	mgr.RegisterState(&vncserver.ShutdownState{})
	// Per-session VNC agents keep the desktop's screen and input grants if
	// the daemon dies without stopping them. Registered whether or not VNC is
	// enabled, so a daemon restarted with VNC off still stops them.
	mgr.RegisterState(&vncserver.AgentState{})
}
