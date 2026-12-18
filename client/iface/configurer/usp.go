package configurer

import (
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/iface/bind"
	"github.com/netbirdio/netbird/client/iface/wgbackend"
	nbnet "github.com/netbirdio/netbird/client/net"
	"github.com/netbirdio/netbird/monotime"
)

var ErrAllowedIPNotFound = fmt.Errorf("allowed IP not found")

type WGUSPConfigurer struct {
	device           *wgbackend.Device
	deviceName       string
	activityRecorder *bind.ActivityRecorder
	statsCache       *statsCache

	uapiListener  net.Listener
	amneziaConfig AmneziaConfig
}

// NewUSPConfigurer creates a userspace configurer and starts its UAPI listener.
func NewUSPConfigurer(device *wgbackend.Device, deviceName string, activityRecorder *bind.ActivityRecorder, amneziaConfig AmneziaConfig) *WGUSPConfigurer {
	wgCfg := NewUSPConfigurerNoUAPI(device, deviceName, activityRecorder, amneziaConfig)
	wgCfg.startUAPI()
	return wgCfg
}

// NewUSPConfigurerNoUAPI creates a userspace configurer without a UAPI listener.
func NewUSPConfigurerNoUAPI(device *wgbackend.Device, deviceName string, activityRecorder *bind.ActivityRecorder, amneziaConfig AmneziaConfig) *WGUSPConfigurer {
	wgCfg := &WGUSPConfigurer{
		device:           device,
		deviceName:       deviceName,
		activityRecorder: activityRecorder,
		amneziaConfig:    amneziaConfig,
	}
	wgCfg.statsCache = newStatsCache(statsCacheTTL, wgCfg.fetchStats)
	if device != nil && activityRecorder != nil {
		device.SetDataReceiveCallback(func(pubKey wgbackend.NoisePublicKey) {
			activityRecorder.RecordByKey(wgtypes.Key(pubKey).String())
		})
	}
	return wgCfg
}

// ConfigureInterface sets the device key, port and firewall mark, replacing all peers.
func (c *WGUSPConfigurer) ConfigureInterface(privateKey string, port int) error {
	log.Debugf("adding Wireguard private key")
	key, err := wgtypes.ParseKey(privateKey)
	if err != nil {
		return err
	}
	if port < 0 || port > math.MaxUint16 {
		return fmt.Errorf("invalid listen port %d", port)
	}
	if c.amneziaConfig != nil && !c.amneziaConfig.IsEmpty() {
		const maxTransportPadding = uint32(wgbackend.MaxMessageSize - wgbackend.MessageTransportSize)
		if s4 := c.amneziaConfig.GetS4(); s4 >= maxTransportPadding {
			return fmt.Errorf("amneziawg s4 padding (%d) exceeds available transport payload buffer (%d)", s4, maxTransportPadding)
		}
	}

	if err := c.device.SetPrivateKey(wgbackend.NoisePrivateKey(key)); err != nil {
		return fmt.Errorf("set private key: %w", err)
	}
	if c.amneziaConfig != nil && !c.amneziaConfig.IsEmpty() {
		var sb strings.Builder
		writeAmneziaWgSettings(&sb, c.amneziaConfig)
		if uapi := sb.String(); uapi != "" {
			if err := c.device.IpcSet(uapi); err != nil {
				return fmt.Errorf("set amneziawg config: %w", err)
			}
		}
	}
	if err := c.device.SetListenPort(uint16(port)); err != nil {
		return fmt.Errorf("set listen port %d: %w", port, err)
	}
	c.device.RemoveAllPeers()
	if err := c.device.BindSetMark(uint32(getFwmark())); err != nil {
		return fmt.Errorf("set fwmark: %w", err)
	}
	return nil
}

// SetPresharedKey sets the preshared key for a peer.
// If updateOnly is true, only updates the existing peer; if false, creates or updates.
func (c *WGUSPConfigurer) SetPresharedKey(peerKey string, psk wgtypes.Key, updateOnly bool) error {
	parsedPeerKey, err := wgtypes.ParseKey(peerKey)
	if err != nil {
		return err
	}

	presharedKey := wgbackend.NoisePresharedKey(psk)
	return c.device.ConfigurePeer(wgbackend.NoisePublicKey(parsedPeerKey), wgbackend.PeerConfig{
		PresharedKey: &presharedKey,
		UpdateOnly:   updateOnly,
	})
}

// UpdatePeer creates or updates a peer, merging allowed IPs with its existing set.
func (c *WGUSPConfigurer) UpdatePeer(peerKey string, allowedIps []netip.Prefix, keepAlive time.Duration, endpoint *net.UDPAddr, preSharedKey *wgtypes.Key) error {
	peerKeyParsed, err := wgtypes.ParseKey(peerKey)
	if err != nil {
		return err
	}

	prefixes, err := validPrefixes(allowedIps)
	if err != nil {
		return err
	}

	cfg := wgbackend.PeerConfig{
		PersistentKeepalive: &keepAlive,
		AllowedIPs:          prefixes,
	}

	var addrPort netip.AddrPort
	if endpoint != nil {
		addr, ok := netip.AddrFromSlice(endpoint.IP)
		if !ok {
			return fmt.Errorf("parse endpoint address %v", endpoint.IP)
		}
		addr = addr.Unmap()
		addrPort = netip.AddrPortFrom(addr, uint16(endpoint.Port))
		cfg.Endpoint = &bind.Endpoint{AddrPort: netip.AddrPortFrom(addr.WithZone(endpoint.Zone), addrPort.Port())}
	}

	if preSharedKey != nil {
		psk := wgbackend.NoisePresharedKey(*preSharedKey)
		cfg.PresharedKey = &psk
	}

	if err := c.device.ConfigurePeer(wgbackend.NoisePublicKey(peerKeyParsed), cfg); err != nil {
		return fmt.Errorf("configure peer: %w", err)
	}

	if endpoint != nil {
		c.activityRecorder.UpsertAddress(peerKey, addrPort)
	}
	return nil
}

// RemoveEndpointAddress clears the endpoint of a peer while keeping it configured.
// The session is reset and the keepalive is switched off until the next endpoint arrives.
// The peer is kept in place, so it keeps its preshared key and psk is not used.
func (c *WGUSPConfigurer) RemoveEndpointAddress(peerKey string, _ *wgtypes.Key) error {
	peerKeyParsed, err := wgtypes.ParseKey(peerKey)
	if err != nil {
		return fmt.Errorf("parse peer key: %w", err)
	}

	peer := c.device.LookupPeer(wgbackend.NoisePublicKey(peerKeyParsed))
	if peer == nil {
		return ErrPeerNotFound
	}

	peer.ClearEndpoint()
	peer.ZeroAndFlushAll()

	var noKeepAlive time.Duration
	if err := c.device.ConfigurePeer(wgbackend.NoisePublicKey(peerKeyParsed), wgbackend.PeerConfig{
		PersistentKeepalive: &noKeepAlive,
		UpdateOnly:          true,
	}); err != nil {
		return fmt.Errorf("disable keepalive: %w", err)
	}
	return nil
}

// RemovePeer removes a peer and clears its activity record.
func (c *WGUSPConfigurer) RemovePeer(peerKey string) error {
	peerKeyParsed, err := wgtypes.ParseKey(peerKey)
	if err != nil {
		return err
	}

	c.device.RemovePeer(wgbackend.NoisePublicKey(peerKeyParsed))
	c.activityRecorder.Remove(peerKey)
	return nil
}

// AddAllowedIP adds a prefix to an existing peer; an absent peer is a silent no-op.
func (c *WGUSPConfigurer) AddAllowedIP(peerKey string, allowedIP netip.Prefix) error {
	peerKeyParsed, err := wgtypes.ParseKey(peerKey)
	if err != nil {
		return err
	}
	if !allowedIP.IsValid() {
		return fmt.Errorf("invalid allowed IP %v", allowedIP)
	}

	peer := c.device.LookupPeer(wgbackend.NoisePublicKey(peerKeyParsed))
	if peer == nil {
		return nil
	}

	peer.AddAllowedIP(normalizePrefix(allowedIP))
	return nil
}

// RemoveAllowedIP removes a prefix while preserving the peer's other allowed IPs.
// It returns ErrAllowedIPNotFound if the prefix is not assigned to the peer.
func (c *WGUSPConfigurer) RemoveAllowedIP(peerKey string, allowedIP netip.Prefix) error {
	peerKeyParsed, err := wgtypes.ParseKey(peerKey)
	if err != nil {
		return fmt.Errorf("parse peer key: %w", err)
	}
	if !allowedIP.IsValid() {
		return ErrAllowedIPNotFound
	}

	peer := c.device.LookupPeer(wgbackend.NoisePublicKey(peerKeyParsed))
	if peer == nil {
		return ErrPeerNotFound
	}

	if !peer.RemoveAllowedIP(normalizePrefix(allowedIP)) {
		return ErrAllowedIPNotFound
	}
	return nil
}

func (c *WGUSPConfigurer) FullStats() (*Stats, error) {
	peers := c.device.Peers()
	stats := &Stats{
		DeviceName: c.deviceName,
		PublicKey:  wgtypes.Key(c.device.PublicKey()).String(),
		ListenPort: int(c.device.ListenPort()),
		FWMark:     int(c.device.FirewallMark()),
		Peers:      make([]Peer, 0, len(peers)),
	}
	for _, peer := range peers {
		stats.Peers = append(stats.Peers, peerStats(peer))
	}
	return stats, nil
}

func (c *WGUSPConfigurer) LastActivities() map[string]monotime.Time {
	return c.activityRecorder.GetLastActivities()
}

func (c *WGUSPConfigurer) GetStats() (map[string]WGStats, error) {
	return c.statsCache.get()
}

func (c *WGUSPConfigurer) Close() {
	if c.uapiListener != nil {
		err := c.uapiListener.Close()
		if err != nil {
			log.Errorf("failed to close uapi listener: %v", err)
		}
	}

	if runtime.GOOS == "linux" {
		sockPath := "/var/run/wireguard/" + c.deviceName + ".sock"
		if _, statErr := os.Stat(sockPath); statErr == nil {
			_ = os.Remove(sockPath)
		}
	}
}

// startUAPI starts the UAPI listener for managing the WireGuard interface via external tool
func (c *WGUSPConfigurer) startUAPI() {
	var err error
	c.uapiListener, err = openUAPI(c.deviceName)
	if err != nil {
		log.Errorf("failed to open uapi listener: %v", err)
		return
	}

	go func(uapi net.Listener) {
		for {
			uapiConn, uapiErr := uapi.Accept()
			if uapiErr != nil {
				log.Tracef("%s", uapiErr)
				return
			}
			go func() {
				c.device.IpcHandle(uapiConn)
			}()
		}
	}(c.uapiListener)
}

func (c *WGUSPConfigurer) fetchStats() (map[string]WGStats, error) {
	peers := c.device.Peers()
	stats := make(map[string]WGStats, len(peers))
	for _, peer := range peers {
		stats[wgtypes.Key(peer.PublicKey()).String()] = WGStats{
			LastHandshake: peer.LastHandshake(),
			TxBytes:       int64(peer.TxBytes()),
			RxBytes:       int64(peer.RxBytes()),
		}
	}
	return stats, nil
}

func peerStats(peer *wgbackend.Peer) Peer {
	stats := Peer{
		PublicKey:     wgtypes.Key(peer.PublicKey()).String(),
		AllowedIPs:    prefixesToIPNets(peer.AllowedIPs()),
		TxBytes:       int64(peer.TxBytes()),
		RxBytes:       int64(peer.RxBytes()),
		LastHandshake: peer.LastHandshake(),
		PresharedKey:  [32]byte(peer.PresharedKey()),
	}
	if addrPort, ok := endpointAddrPort(peer.Endpoint()); ok {
		stats.Endpoint = net.UDPAddr{IP: addrPort.Addr().AsSlice(), Port: int(addrPort.Port())}
	}
	return stats
}

func endpointAddrPort(endpoint wgbackend.Endpoint) (netip.AddrPort, bool) {
	if endpoint == nil {
		return netip.AddrPort{}, false
	}
	if ep, ok := endpoint.(*bind.Endpoint); ok {
		return ep.AddrPort, true
	}
	addrPort, err := netip.ParseAddrPort(endpoint.DstToString())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return addrPort, true
}

func validPrefixes(prefixes []netip.Prefix) ([]netip.Prefix, error) {
	for _, prefix := range prefixes {
		if !prefix.IsValid() {
			return nil, fmt.Errorf("invalid allowed IP %v", prefix)
		}
	}
	return normalizePrefixes(prefixes), nil
}

func getFwmark() int {
	if nbnet.AdvancedRouting() && runtime.GOOS == "linux" {
		return int(nbnet.ControlPlaneMark)
	}
	return 0
}

func writeAmneziaWgSettings(sb *strings.Builder, conf AmneziaConfig) {
	if val := conf.GetJc(); val > 0 {
		fmt.Fprintf(sb, "jc=%d\n", val)
		if jmin := conf.GetJmin(); jmin > 0 {
			fmt.Fprintf(sb, "jmin=%d\n", jmin)
		}
		if jmax := conf.GetJmax(); jmax > 0 {
			fmt.Fprintf(sb, "jmax=%d\n", jmax)
		}
	}
	if val := conf.GetS1(); val > 0 {
		fmt.Fprintf(sb, "s1=%d\n", val)
	}
	if val := conf.GetS2(); val > 0 {
		fmt.Fprintf(sb, "s2=%d\n", val)
	}
	if val := conf.GetS3(); val > 0 {
		fmt.Fprintf(sb, "s3=%d\n", val)
	}
	if val := conf.GetS4(); val > 0 {
		fmt.Fprintf(sb, "s4=%d\n", val)
	}

	minVal, maxVal := conf.GetH1()
	writeUintRange(sb, "h1", minVal, maxVal)
	minVal, maxVal = conf.GetH2()
	writeUintRange(sb, "h2", minVal, maxVal)
	minVal, maxVal = conf.GetH3()
	writeUintRange(sb, "h3", minVal, maxVal)
	minVal, maxVal = conf.GetH4()
	writeUintRange(sb, "h4", minVal, maxVal)

	if val := conf.GetI1(); val != "" {
		fmt.Fprintf(sb, "i1=%s\n", val)
	}
	if val := conf.GetI2(); val != "" {
		fmt.Fprintf(sb, "i2=%s\n", val)
	}
	if val := conf.GetI3(); val != "" {
		fmt.Fprintf(sb, "i3=%s\n", val)
	}
	if val := conf.GetI4(); val != "" {
		fmt.Fprintf(sb, "i4=%s\n", val)
	}
	if val := conf.GetI5(); val != "" {
		fmt.Fprintf(sb, "i5=%s\n", val)
	}

	minVal, maxVal = conf.GetRekeyAfterTime()
	writeUintRange(sb, "rekey_after_time", minVal, maxVal)
	minVal, maxVal = conf.GetRekeyTimeout()
	writeUintRange(sb, "rekey_timeout", minVal, maxVal)
	minVal, maxVal = conf.GetRejectAfterTime()
	writeUintRange(sb, "reject_after_time", minVal, maxVal)
	minVal, maxVal = conf.GetKeepaliveTimeout()
	writeUintRange(sb, "keepalive_timeout", minVal, maxVal)
	minVal, maxVal = conf.GetMaxHandshakeAttempts()
	writeUintRange(sb, "max_handshake_attempts", minVal, maxVal)
	minVal, maxVal = conf.GetContentPaddingAddition()
	writeUintRange(sb, "content_padding_addition", minVal, maxVal)

	if val := conf.GetHeaderProtectionKey(); val != [32]byte{} {
		fmt.Fprintf(sb, "header_protection_key=%s\n", hex.EncodeToString(val[:]))
	}
	if conf.GetRandomTrailers() {
		sb.WriteString("random_trailers=1\n")
	}
	if conf.GetDisableCookies() {
		sb.WriteString("disable_cookies=1\n")
	}
}

func writeUintRange(sb *strings.Builder, key string, minVal, maxVal uint32) {
	if minVal == 0 && maxVal == 0 {
		return
	}
	if maxVal == 0 {
		maxVal = minVal
	}
	if maxVal == minVal {
		fmt.Fprintf(sb, "%s=%d\n", key, minVal)
		return
	}
	fmt.Fprintf(sb, "%s=%d-%d\n", key, minVal, maxVal)
}
