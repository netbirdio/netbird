package cmd

// Flag constants for system configuration
const (
	disableClientRoutesFlag = "disable-client-routes"
	disableServerRoutesFlag = "disable-server-routes"
	disableDNSFlag          = "disable-dns"
	disableFirewallFlag     = "disable-firewall"
	blockLANAccessFlag      = "block-lan-access"
	blockInboundFlag        = "block-inbound"
	disableIPv6Flag         = "disable-ipv6"
	forceRelayFlag          = "force-relay"
)

var (
	disableClientRoutes bool
	disableServerRoutes bool
	disableDNS          bool
	disableFirewall     bool
	blockLANAccess      bool
	blockInbound        bool
	disableIPv6         bool
	forceRelay          bool
)

func init() {
	// Add system flags to upCmd
	upCmd.PersistentFlags().BoolVar(&disableClientRoutes, disableClientRoutesFlag, false,
		"Disable client routes. If enabled, the client won't process client routes received from the management service.")

	upCmd.PersistentFlags().BoolVar(&disableServerRoutes, disableServerRoutesFlag, false,
		"Disable server routes. If enabled, the client won't act as a router for server routes received from the management service.")

	upCmd.PersistentFlags().BoolVar(&disableDNS, disableDNSFlag, false,
		"Disable NetBird's management of system DNS settings on this peer. "+
			"Use --disable-dns=false to re-enable DNS management. "+
			"This setting persists across reconnects; omitting the flag keeps the saved value.")

	upCmd.PersistentFlags().BoolVar(&disableFirewall, disableFirewallFlag, false,
		"Disable firewall configuration. If enabled, the client won't modify firewall rules.")

	upCmd.PersistentFlags().BoolVar(&blockLANAccess, blockLANAccessFlag, false,
		"Block access to local networks (LAN) when using this peer as a router or exit node")

	upCmd.PersistentFlags().BoolVar(&blockInbound, blockInboundFlag, false,
		"Block inbound connections. If enabled, the client will not allow any inbound connections to the local machine nor routed networks.\n"+
			"This overrides any policies received from the management service.")

	upCmd.PersistentFlags().BoolVar(&disableIPv6, disableIPv6Flag, false,
		"Disable IPv6 overlay. If enabled, the client won't request or use an IPv6 overlay address.")

	upCmd.PersistentFlags().BoolVar(&forceRelay, forceRelayFlag, false,
		"Force relay. If enabled, the client never tries a direct connection and always connects to peers through a relay.\n"+
			"The value is saved in the profile configuration, whether set by this flag or by NB_FORCE_RELAY in the CLI environment.\n"+
			"NB_FORCE_RELAY in the daemon environment overrides the saved value.")
}
