package listener

// NetworkChangeListener is a callback interface for mobile system
type NetworkChangeListener interface {
	// OnNetworkChanged invoke when network settings has been changed
	OnNetworkChanged(string)
	// SetInterfaceIP announces the interface addresses in CIDR form; ipv6 is empty without an IPv6 overlay address
	SetInterfaceIP(ip string, ipv6 string)
}
