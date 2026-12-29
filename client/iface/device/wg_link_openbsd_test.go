package device

import "testing"

// Interface routes print "if address" with no "gateway" line; gateway routes
// print "gateway". Both shapes come from route(8) get on OpenBSD 8.0.
func TestParseRouteGet(t *testing.T) {
	ifaceRoute := []byte(`   route to: 100.64.0.0
destination: 100.64.0.0
       mask: 255.255.0.0
  interface: tun100
 if address: 100.64.159.115
   priority: 8 (static)
      flags: <UP,DONE,STATIC>
`)
	gw, iface := parseRouteGet(ifaceRoute)
	if gw != "100.64.159.115" || iface != "tun100" {
		t.Errorf("interface route: got gateway %q iface %q", gw, iface)
	}

	gatewayRoute := []byte(`   route to: 198.51.100.13
destination: 198.51.100.13
    gateway: 100.64.159.115
  interface: tun100
 if address: 100.64.159.115
      flags: <UP,GATEWAY,HOST,DONE,PROTO1>
`)
	gw, iface = parseRouteGet(gatewayRoute)
	if gw != "100.64.159.115" || iface != "tun100" {
		t.Errorf("gateway route: got gateway %q iface %q", gw, iface)
	}
}
