package configurer

// WgInterfaceDefault is the default interface name on OpenBSD; the tun driver
// only accepts tun[0-9]* names, so wt0 is not usable here.
const WgInterfaceDefault = "tun100"
