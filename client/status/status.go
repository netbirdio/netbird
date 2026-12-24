package status

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gopkg.in/yaml.v3"

	"golang.org/x/exp/maps"

	"github.com/netbirdio/netbird/client/anonymize"
	"github.com/netbirdio/netbird/client/internal/peer"
	probeRelay "github.com/netbirdio/netbird/client/internal/relay"
	"github.com/netbirdio/netbird/client/proto"
	"github.com/netbirdio/netbird/shared/management/domain"
	"github.com/netbirdio/netbird/version"
)

// DaemonStatus represents the current state of the NetBird daemon.
// These values mirror internal.StatusType but are defined here to avoid an import cycle.
type DaemonStatus string

const (
	DaemonStatusIdle           DaemonStatus = "Idle"
	DaemonStatusConnecting     DaemonStatus = "Connecting"
	DaemonStatusConnected      DaemonStatus = "Connected"
	DaemonStatusNeedsLogin     DaemonStatus = "NeedsLogin"
	DaemonStatusLoginFailed    DaemonStatus = "LoginFailed"
	DaemonStatusSessionExpired DaemonStatus = "SessionExpired"
)

// ParseDaemonStatus converts a raw status string to DaemonStatus.
// Unrecognized values are preserved as-is to remain visible during version skew.
func ParseDaemonStatus(s string) DaemonStatus {
	return DaemonStatus(s)
}

// ConvertOptions holds parameters for ConvertToStatusOutputOverview.
type ConvertOptions struct {
	Anonymize bool
	// AnonymizeLevel selects how much the anonymizer redacts. Only
	// meaningful when Anonymize is set.
	AnonymizeLevel       anonymize.Level
	DaemonVersion        string
	DaemonStatus         DaemonStatus
	StatusFilter         string
	PrefixNamesFilter    []string
	PrefixNamesFilterMap map[string]struct{}
	IPsFilter            map[string]struct{}
	ConnectionTypeFilter string
	ProfileName          string
	// SessionExpiresAt is the absolute UTC instant at which the peer's SSO
	// session expires. Zero when the peer is not SSO-tracked or login
	// expiration is disabled. Sourced from StatusResponse.SessionExpiresAt.
	SessionExpiresAt time.Time
}

type PeerStateDetailOutput struct {
	FQDN                   string           `json:"fqdn" yaml:"fqdn"`
	IP                     string           `json:"netbirdIp" yaml:"netbirdIp"`
	IPv6                   string           `json:"netbirdIpv6,omitempty" yaml:"netbirdIpv6,omitempty"`
	PubKey                 string           `json:"publicKey" yaml:"publicKey"`
	Status                 string           `json:"status" yaml:"status"`
	LastStatusUpdate       time.Time        `json:"lastStatusUpdate" yaml:"lastStatusUpdate"`
	ConnType               string           `json:"connectionType" yaml:"connectionType"`
	IceCandidateType       IceCandidateType `json:"iceCandidateType" yaml:"iceCandidateType"`
	IceCandidateEndpoint   IceCandidateType `json:"iceCandidateEndpoint" yaml:"iceCandidateEndpoint"`
	RelayAddress           string           `json:"relayAddress" yaml:"relayAddress"`
	LastWireguardHandshake time.Time        `json:"lastWireguardHandshake" yaml:"lastWireguardHandshake"`
	TransferReceived       int64            `json:"transferReceived" yaml:"transferReceived"`
	TransferSent           int64            `json:"transferSent" yaml:"transferSent"`
	Latency                time.Duration    `json:"latency" yaml:"latency"`
	RosenpassEnabled       bool             `json:"quantumResistance" yaml:"quantumResistance"`
	Networks               []string         `json:"networks" yaml:"networks"`
}

type PeersStateOutput struct {
	Total     int                     `json:"total" yaml:"total"`
	Connected int                     `json:"connected" yaml:"connected"`
	Details   []PeerStateDetailOutput `json:"details" yaml:"details"`
}

type SignalStateOutput struct {
	URL       string `json:"url" yaml:"url"`
	Connected bool   `json:"connected" yaml:"connected"`
	Error     string `json:"error" yaml:"error"`
}

type ManagementStateOutput struct {
	URL       string `json:"url" yaml:"url"`
	Connected bool   `json:"connected" yaml:"connected"`
	Error     string `json:"error" yaml:"error"`
}

type RelayStateOutputDetail struct {
	URI       string `json:"uri" yaml:"uri"`
	Available bool   `json:"available" yaml:"available"`
	Error     string `json:"error" yaml:"error"`
	Transport string `json:"transport,omitempty" yaml:"transport,omitempty"`
}

type RelayStateOutput struct {
	Total     int                      `json:"total" yaml:"total"`
	Available int                      `json:"available" yaml:"available"`
	Details   []RelayStateOutputDetail `json:"details" yaml:"details"`
}

type IceCandidateType struct {
	Local  string `json:"local" yaml:"local"`
	Remote string `json:"remote" yaml:"remote"`
}

type NsServerGroupStateOutput struct {
	Servers []string `json:"servers" yaml:"servers"`
	Domains []string `json:"domains" yaml:"domains"`
	Enabled bool     `json:"enabled" yaml:"enabled"`
	Error   string   `json:"error" yaml:"error"`
}

type SSHSessionOutput struct {
	Username      string   `json:"username" yaml:"username"`
	RemoteAddress string   `json:"remoteAddress" yaml:"remoteAddress"`
	Command       string   `json:"command" yaml:"command"`
	JWTUsername   string   `json:"jwtUsername,omitempty" yaml:"jwtUsername,omitempty"`
	PortForwards  []string `json:"portForwards,omitempty" yaml:"portForwards,omitempty"`
}

type SSHServerStateOutput struct {
	Enabled  bool               `json:"enabled" yaml:"enabled"`
	Sessions []SSHSessionOutput `json:"sessions" yaml:"sessions"`
}

type VNCSessionOutput struct {
	RemoteAddress string `json:"remoteAddress" yaml:"remoteAddress"`
	Mode          string `json:"mode" yaml:"mode"`
	Username      string `json:"username,omitempty" yaml:"username,omitempty"`
	UserID        string `json:"userID,omitempty" yaml:"userID,omitempty"`
	Initiator     string `json:"initiator,omitempty" yaml:"initiator,omitempty"`
}

type VNCServerStateOutput struct {
	Enabled  bool               `json:"enabled" yaml:"enabled"`
	Sessions []VNCSessionOutput `json:"sessions" yaml:"sessions"`
}

type OutputOverview struct {
	Peers                 PeersStateOutput           `json:"peers" yaml:"peers"`
	CliVersion            string                     `json:"cliVersion" yaml:"cliVersion"`
	DaemonVersion         string                     `json:"daemonVersion" yaml:"daemonVersion"`
	DaemonStatus          DaemonStatus               `json:"daemonStatus" yaml:"daemonStatus"`
	ManagementState       ManagementStateOutput      `json:"management" yaml:"management"`
	SignalState           SignalStateOutput          `json:"signal" yaml:"signal"`
	Relays                RelayStateOutput           `json:"relays" yaml:"relays"`
	IP                    string                     `json:"netbirdIp" yaml:"netbirdIp"`
	IPv6                  string                     `json:"netbirdIpv6,omitempty" yaml:"netbirdIpv6,omitempty"`
	PubKey                string                     `json:"publicKey" yaml:"publicKey"`
	KernelInterface       bool                       `json:"usesKernelInterface" yaml:"usesKernelInterface"`
	WgPort                int                        `json:"wireguardPort" yaml:"wireguardPort"`
	FQDN                  string                     `json:"fqdn" yaml:"fqdn"`
	RosenpassEnabled      bool                       `json:"quantumResistance" yaml:"quantumResistance"`
	RosenpassPermissive   bool                       `json:"quantumResistancePermissive" yaml:"quantumResistancePermissive"`
	MLKEMEnabled          bool                       `json:"mlkemEnabled" yaml:"mlkemEnabled"`
	MLKEMStrict           bool                       `json:"mlkemStrict" yaml:"mlkemStrict"`
	Networks              []string                   `json:"networks" yaml:"networks"`
	NSServerGroups        []NsServerGroupStateOutput `json:"dnsServers" yaml:"dnsServers"`
	Events                []SystemEventOutput        `json:"events" yaml:"events"`
	LazyConnectionEnabled bool                       `json:"lazyConnectionEnabled" yaml:"lazyConnectionEnabled"`
	ProfileName           string                     `json:"profileName" yaml:"profileName"`
	SSHServerState        SSHServerStateOutput       `json:"sshServer" yaml:"sshServer"`
	VNCServerState        VNCServerStateOutput       `json:"vncServer" yaml:"vncServer"`
	// SessionExpiresAt is the absolute UTC instant at which the peer's SSO
	// session expires. nil when the peer is not SSO-tracked or login
	// expiration is disabled. Pointer (rather than zero-value time.Time) so
	// JSON / YAML omit the field entirely with `,omitempty`.
	SessionExpiresAt *time.Time `json:"sessionExpiresAt,omitempty" yaml:"sessionExpiresAt,omitempty"`
}

// ConvertToStatusOutputOverview converts protobuf status to the output overview.
func ConvertToStatusOutputOverview(pbFullStatus *proto.FullStatus, opts ConvertOptions) OutputOverview {
	managementState := pbFullStatus.GetManagementState()
	managementOverview := ManagementStateOutput{
		URL:       managementState.GetURL(),
		Connected: managementState.GetConnected(),
		Error:     managementState.Error,
	}

	signalState := pbFullStatus.GetSignalState()
	signalOverview := SignalStateOutput{
		URL:       signalState.GetURL(),
		Connected: signalState.GetConnected(),
		Error:     signalState.Error,
	}

	relayOverview := mapRelays(pbFullStatus.GetRelays())
	sshServerOverview := mapSSHServer(pbFullStatus.GetSshServerState())
	vncServerOverview := mapVNCServer(pbFullStatus.GetVncServerState())
	peersOverview := mapPeers(pbFullStatus.GetPeers(), opts.StatusFilter, opts.PrefixNamesFilter, opts.PrefixNamesFilterMap, opts.IPsFilter, opts.ConnectionTypeFilter)

	overview := OutputOverview{
		Peers:                 peersOverview,
		CliVersion:            version.NetbirdVersion(),
		DaemonVersion:         opts.DaemonVersion,
		DaemonStatus:          opts.DaemonStatus,
		ManagementState:       managementOverview,
		SignalState:           signalOverview,
		Relays:                relayOverview,
		IP:                    pbFullStatus.GetLocalPeerState().GetIP(),
		IPv6:                  pbFullStatus.GetLocalPeerState().GetIpv6(),
		PubKey:                pbFullStatus.GetLocalPeerState().GetPubKey(),
		KernelInterface:       pbFullStatus.GetLocalPeerState().GetKernelInterface(),
		WgPort:                int(pbFullStatus.GetLocalPeerState().GetWgPort()),
		FQDN:                  pbFullStatus.GetLocalPeerState().GetFqdn(),
		RosenpassEnabled:      pbFullStatus.GetLocalPeerState().GetRosenpassEnabled(),
		RosenpassPermissive:   pbFullStatus.GetLocalPeerState().GetRosenpassPermissive(),
		MLKEMEnabled:          pbFullStatus.GetLocalPeerState().GetMlkemEnabled(),
		MLKEMStrict:           pbFullStatus.GetLocalPeerState().GetMlkemStrict(),
		Networks:              pbFullStatus.GetLocalPeerState().GetNetworks(),
		NSServerGroups:        mapNSGroups(pbFullStatus.GetDnsServers()),
		Events:                mapEvents(pbFullStatus.GetEvents()),
		LazyConnectionEnabled: pbFullStatus.GetLazyConnectionEnabled(),
		ProfileName:           opts.ProfileName,
		SSHServerState:        sshServerOverview,
		VNCServerState:        vncServerOverview,
	}
	if !opts.SessionExpiresAt.IsZero() {
		t := opts.SessionExpiresAt
		overview.SessionExpiresAt = &t
	}

	if opts.Anonymize {
		anonymizer := anonymize.NewAnonymizer(anonymize.DefaultAddresses())
		anonymizer.SetLevel(opts.AnonymizeLevel)
		anonymizeOverview(anonymizer, &overview)
	}

	return overview
}

func mapRelays(relays []*proto.RelayState) RelayStateOutput {
	var relayStateDetail []RelayStateOutputDetail

	var relaysAvailable int
	for _, relay := range relays {
		available := relay.GetAvailable()
		relayStateDetail = append(relayStateDetail,
			RelayStateOutputDetail{
				URI:       relay.URI,
				Available: available,
				Error:     relayErrorString(relay.GetError()),
				Transport: relay.GetTransport(),
			},
		)

		if available {
			relaysAvailable++
		}
	}

	return RelayStateOutput{
		Total:     len(relays),
		Available: relaysAvailable,
		Details:   relayStateDetail,
	}
}

// relayErrorString flattens a newline-joined aggregated relay error onto a
// single line for status output.
func relayErrorString(s string) string {
	return strings.ReplaceAll(s, "\n", "; ")
}

func mapNSGroups(servers []*proto.NSGroupState) []NsServerGroupStateOutput {
	mappedNSGroups := make([]NsServerGroupStateOutput, 0, len(servers))
	for _, pbNsGroupServer := range servers {
		mappedNSGroups = append(mappedNSGroups, NsServerGroupStateOutput{
			Servers: pbNsGroupServer.GetServers(),
			Domains: pbNsGroupServer.GetDomains(),
			Enabled: pbNsGroupServer.GetEnabled(),
			Error:   pbNsGroupServer.GetError(),
		})
	}
	return mappedNSGroups
}

func mapSSHServer(sshServerState *proto.SSHServerState) SSHServerStateOutput {
	if sshServerState == nil {
		return SSHServerStateOutput{
			Enabled:  false,
			Sessions: []SSHSessionOutput{},
		}
	}

	sessions := make([]SSHSessionOutput, 0, len(sshServerState.GetSessions()))
	for _, session := range sshServerState.GetSessions() {
		sessions = append(sessions, SSHSessionOutput{
			Username:      session.GetUsername(),
			RemoteAddress: session.GetRemoteAddress(),
			Command:       session.GetCommand(),
			JWTUsername:   session.GetJwtUsername(),
			PortForwards:  session.GetPortForwards(),
		})
	}

	return SSHServerStateOutput{
		Enabled:  sshServerState.GetEnabled(),
		Sessions: sessions,
	}
}

func mapVNCServer(state *proto.VNCServerState) VNCServerStateOutput {
	if state == nil {
		return VNCServerStateOutput{Sessions: []VNCSessionOutput{}}
	}
	sessions := make([]VNCSessionOutput, 0, len(state.GetSessions()))
	for _, sess := range state.GetSessions() {
		sessions = append(sessions, VNCSessionOutput{
			RemoteAddress: sess.GetRemoteAddress(),
			Mode:          sess.GetMode(),
			Username:      sess.GetUsername(),
			UserID:        sess.GetUserID(),
			Initiator:     sess.GetInitiator(),
		})
	}
	return VNCServerStateOutput{
		Enabled:  state.GetEnabled(),
		Sessions: sessions,
	}
}

func mapPeers(
	peers []*proto.PeerState,
	statusFilter string,
	prefixNamesFilter []string,
	prefixNamesFilterMap map[string]struct{},
	ipsFilter map[string]struct{},
	connectionTypeFilter string,
) PeersStateOutput {
	var peersStateDetail []PeerStateDetailOutput
	peersConnected := 0
	for _, pbPeerState := range peers {
		localICE := ""
		remoteICE := ""
		localICEEndpoint := ""
		remoteICEEndpoint := ""
		relayServerAddress := ""
		connType := "-"
		lastHandshake := time.Time{}
		transferReceived := int64(0)
		transferSent := int64(0)

		isPeerConnected := pbPeerState.ConnStatus == peer.StatusConnected.String()

		if isPeerConnected {
			connType = "P2P"
			if pbPeerState.Relayed {
				connType = "Relayed"
			}
		}

		if skipDetailByFilters(pbPeerState, pbPeerState.ConnStatus, statusFilter, prefixNamesFilter, prefixNamesFilterMap, ipsFilter, connectionTypeFilter, connType) {
			continue
		}
		if isPeerConnected {
			peersConnected++

			localICE = pbPeerState.GetLocalIceCandidateType()
			remoteICE = pbPeerState.GetRemoteIceCandidateType()
			localICEEndpoint = pbPeerState.GetLocalIceCandidateEndpoint()
			remoteICEEndpoint = pbPeerState.GetRemoteIceCandidateEndpoint()
			relayServerAddress = pbPeerState.GetRelayAddress()
			lastHandshake = pbPeerState.GetLastWireguardHandshake().AsTime().Local()
			transferReceived = pbPeerState.GetBytesRx()
			transferSent = pbPeerState.GetBytesTx()
		}

		timeLocal := pbPeerState.GetConnStatusUpdate().AsTime().Local()
		peerState := PeerStateDetailOutput{
			IP:               pbPeerState.GetIP(),
			IPv6:             pbPeerState.GetIpv6(),
			PubKey:           pbPeerState.GetPubKey(),
			Status:           pbPeerState.GetConnStatus(),
			LastStatusUpdate: timeLocal,
			ConnType:         connType,
			IceCandidateType: IceCandidateType{
				Local:  localICE,
				Remote: remoteICE,
			},
			IceCandidateEndpoint: IceCandidateType{
				Local:  localICEEndpoint,
				Remote: remoteICEEndpoint,
			},
			RelayAddress:           relayServerAddress,
			FQDN:                   pbPeerState.GetFqdn(),
			LastWireguardHandshake: lastHandshake,
			TransferReceived:       transferReceived,
			TransferSent:           transferSent,
			Latency:                pbPeerState.GetLatency().AsDuration(),
			RosenpassEnabled:       pbPeerState.GetRosenpassEnabled(),
			Networks:               pbPeerState.GetNetworks(),
		}

		peersStateDetail = append(peersStateDetail, peerState)
	}

	sortPeersByIP(peersStateDetail)

	peersOverview := PeersStateOutput{
		Total:     len(peersStateDetail),
		Connected: peersConnected,
		Details:   peersStateDetail,
	}
	return peersOverview
}

func sortPeersByIP(peersStateDetail []PeerStateDetailOutput) {
	if len(peersStateDetail) > 0 {
		sort.SliceStable(peersStateDetail, func(i, j int) bool {
			iAddr, _ := netip.ParseAddr(peersStateDetail[i].IP)
			jAddr, _ := netip.ParseAddr(peersStateDetail[j].IP)
			return iAddr.Compare(jAddr) == -1
		})
	}
}

// JSON returns the status overview as a JSON string.
func (o *OutputOverview) JSON() (string, error) {
	jsonBytes, err := json.Marshal(o)
	if err != nil {
		return "", fmt.Errorf("json marshal failed")
	}
	return string(jsonBytes), err
}

// YAML returns the status overview as a YAML string.
func (o *OutputOverview) YAML() (string, error) {
	yamlBytes, err := yaml.Marshal(o)
	if err != nil {
		return "", fmt.Errorf("yaml marshal failed")
	}
	return string(yamlBytes), nil
}

// GeneralSummary returns a general summary of the status overview.
func (o *OutputOverview) GeneralSummary(showURL bool, showRelays bool, showNameServers bool, showSessions bool) string {
	managementConnString := connectionSummary(o.ManagementState.Connected, o.ManagementState.URL, o.ManagementState.Error, showURL)
	signalConnString := connectionSummary(o.SignalState.Connected, o.SignalState.URL, o.SignalState.Error, showURL)

	interfaceTypeString, interfaceIP := o.interfaceSummary()

	ipv6Line := ""
	if o.IPv6 != "" {
		ipv6Line = fmt.Sprintf("NetBird IPv6: %s\n", o.IPv6)
	}

	relaysString := o.relaysSummary(showRelays)

	networks := "-"
	if len(o.Networks) > 0 {
		sort.Strings(o.Networks)
		networks = strings.Join(o.Networks, ", ")
	}

	dnsServersString := o.nameserversSummary(showNameServers)

	// Quantum resistance is the outcome (post-quantum protected or not); the mechanism
	// that provides it — ML-KEM or Rosenpass, strict or permissive — is a separate detail.
	mechanism := quantumResistanceMechanism(o.RosenpassEnabled, o.RosenpassPermissive, o.MLKEMEnabled, o.MLKEMStrict)
	quantumResistanceStatus := "false"
	mechanismLine := ""
	if mechanism != "none" {
		quantumResistanceStatus = "true"
		mechanismLine = fmt.Sprintf("Quantum resistance mechanism: %s\n", mechanism)
	}

	lazyConnectionEnabledStatus := "false"
	if o.LazyConnectionEnabled {
		lazyConnectionEnabledStatus = "true"
	}

	sshServerStatus := o.sshServerSummary(showSessions)
	vncServerStatus := o.vncServerSummary(showSessions)

	peersCountString := fmt.Sprintf("%d/%d Connected", o.Peers.Connected, o.Peers.Total)

	var sessionExpiryString string
	if o.SessionExpiresAt != nil && !o.SessionExpiresAt.IsZero() {
		sessionExpiryString = fmt.Sprintf(
			"Session expires: %s (in %s)\n",
			o.SessionExpiresAt.Format(time.RFC3339),
			FormatRemainingDuration(time.Until(*o.SessionExpiresAt)),
		)
	}

	osString, daemonVersion, cliVersion := o.versionSummary()

	wgPortString := "N/A"
	if o.WgPort > 0 {
		wgPortString = fmt.Sprintf("%d", o.WgPort)
	}

	summary := fmt.Sprintf(
		"OS: %s\n"+
			"Daemon version: %s\n"+
			"CLI version: %s\n"+
			"Profile: %s\n"+
			"Management: %s\n"+
			"Signal: %s\n"+
			"Relays: %s\n"+
			"Nameservers: %s\n"+
			"FQDN: %s\n"+
			"NetBird IP: %s\n"+
			"%s"+
			"Interface type: %s\n"+
			"Wireguard port: %s\n"+
			"Quantum resistance: %s\n"+
			"%s"+
			"Lazy connection: %s\n"+
			"SSH Server: %s\n"+
			"VNC Server: %s\n"+
			"Networks: %s\n"+
			"%s"+
			"Peers count: %s\n",
		osString,
		daemonVersion,
		cliVersion,
		o.ProfileName,
		managementConnString,
		signalConnString,
		relaysString,
		dnsServersString,
		domain.Domain(o.FQDN).SafeString(),
		interfaceIP,
		ipv6Line,
		interfaceTypeString,
		wgPortString,
		quantumResistanceStatus,
		mechanismLine,
		lazyConnectionEnabledStatus,
		sshServerStatus,
		vncServerStatus,
		networks,
		sessionExpiryString,
		peersCountString,
	)
	return summary
}

// connectionSummary describes a management or signal connection in one line:
// where it is connected to, or why it is not.
func connectionSummary(connected bool, url, errMsg string, showURL bool) string {
	if !connected {
		if errMsg != "" {
			return fmt.Sprintf("Disconnected, reason: %s", errMsg)
		}
		return "Disconnected"
	}
	if showURL {
		return fmt.Sprintf("Connected to %s", url)
	}
	return "Connected"
}

// interfaceSummary reports the WireGuard interface type and the address to
// print for it.
func (o *OutputOverview) interfaceSummary() (string, string) {
	if o.KernelInterface {
		return "Kernel", o.IP
	}
	if o.IP == "" {
		return "N/A", "N/A"
	}
	return "Userspace", o.IP
}

// relaysSummary lists each relay and its availability when showRelays is set,
// and otherwise reduces them to an available-of-total count.
func (o *OutputOverview) relaysSummary(showRelays bool) string {
	if !showRelays {
		return fmt.Sprintf("%d/%d Available", o.Relays.Available, o.Relays.Total)
	}

	var summary string
	for _, relay := range o.Relays.Details {
		available := "Available"
		reason := ""

		if !relay.Available {
			if relay.Error == probeRelay.ErrCheckInProgress.Error() {
				available = "Checking..."
			} else {
				available = "Unavailable"
				reason = fmt.Sprintf(", reason: %s", relay.Error)
			}
		} else if relay.Transport != "" {
			available = fmt.Sprintf("%s via %s", available, relay.Transport)
		}

		summary += fmt.Sprintf("\n  [%s] is %s%s", relay.URI, available, reason)
	}
	return summary
}

// nameserversSummary lists each nameserver group and the domains it serves
// when showNameServers is set, and otherwise reduces them to a count.
func (o *OutputOverview) nameserversSummary(showNameServers bool) string {
	if !showNameServers {
		return fmt.Sprintf("%d/%d Available", countEnabled(o.NSServerGroups), len(o.NSServerGroups))
	}

	var summary string
	for _, nsServerGroup := range o.NSServerGroups {
		enabled := "Available"
		if !nsServerGroup.Enabled {
			enabled = "Unavailable"
		}
		errorString := ""
		if nsServerGroup.Error != "" {
			errorString = strings.TrimSpace(fmt.Sprintf(", reason: %s", nsServerGroup.Error))
		}

		domainsString := strings.Join(nsServerGroup.Domains, ", ")
		if domainsString == "" {
			domainsString = "." // Show "." for the default zone
		}
		summary += fmt.Sprintf(
			"\n  [%s] for [%s] is %s%s",
			strings.Join(nsServerGroup.Servers, ", "),
			domainsString,
			enabled,
			errorString,
		)
	}
	return summary
}

// sshServerSummary reports whether the SSH server runs and how many sessions
// it carries, listing them when showSessions is set.
func (o *OutputOverview) sshServerSummary(showSessions bool) string {
	if !o.SSHServerState.Enabled {
		return "Disabled"
	}

	sessions := o.SSHServerState.Sessions
	summary := serverEnabledLine(len(sessions))
	if !showSessions {
		return summary
	}

	for _, session := range sessions {
		summary += "\n  " + formatSSHSessionLine(session)
		for _, pf := range session.PortForwards {
			summary += "\n    " + pf
		}
	}
	return summary
}

// vncServerSummary is sshServerSummary for the VNC server.
func (o *OutputOverview) vncServerSummary(showSessions bool) string {
	if !o.VNCServerState.Enabled {
		return "Disabled"
	}

	sessions := o.VNCServerState.Sessions
	summary := serverEnabledLine(len(sessions))
	if !showSessions {
		return summary
	}

	for _, sess := range sessions {
		summary += "\n  " + formatVNCSessionLine(sess)
	}
	return summary
}

// serverEnabledLine states that a remote-access server is enabled, naming the
// session count when it carries any.
func serverEnabledLine(sessionCount int) string {
	if sessionCount == 0 {
		return "Enabled"
	}
	sessionWord := "session"
	if sessionCount > 1 {
		sessionWord = "sessions"
	}
	return fmt.Sprintf("Enabled (%d active %s)", sessionCount, sessionWord)
}

// versionSummary reports the platform this binary runs on, plus the daemon and
// CLI versions to print.
func (o *OutputOverview) versionSummary() (string, string, string) {
	goarch := runtime.GOARCH
	goarm := ""
	if goarch == "arm" {
		goarm = fmt.Sprintf(" (ARMv%s)", os.Getenv("GOARM"))
	}
	osString := fmt.Sprintf("%s/%s%s", runtime.GOOS, goarch, goarm)

	daemonVersion := "N/A"
	if o.DaemonVersion != "" {
		daemonVersion = o.DaemonVersion
	}

	cliVersion := version.NetbirdVersion()
	if o.CliVersion != "" {
		cliVersion = o.CliVersion
	}
	return osString, daemonVersion, cliVersion
}

// FullDetailSummary returns a full detailed summary with peer details and events.
func (o *OutputOverview) FullDetailSummary() string {
	parsedPeersString := parsePeers(o.Peers, o.RosenpassEnabled, o.RosenpassPermissive, o.MLKEMEnabled, o.MLKEMStrict)
	parsedEventsString := parseEvents(o.Events)
	summary := o.GeneralSummary(true, true, true, true)

	return fmt.Sprintf(
		"Peers detail:"+
			"%s\n"+
			"Events:"+
			"%s\n"+
			"%s",
		parsedPeersString,
		parsedEventsString,
		summary,
	)
}

func ToProtoFullStatus(fullStatus peer.FullStatus) *proto.FullStatus {
	pbFullStatus := proto.FullStatus{
		ManagementState: &proto.ManagementState{},
		SignalState:     &proto.SignalState{},
		LocalPeerState:  &proto.LocalPeerState{},
		Peers:           []*proto.PeerState{},
	}

	pbFullStatus.ManagementState.URL = fullStatus.ManagementState.URL
	pbFullStatus.ManagementState.Connected = fullStatus.ManagementState.Connected
	if err := fullStatus.ManagementState.Error; err != nil {
		pbFullStatus.ManagementState.Error = err.Error()
	}

	pbFullStatus.SignalState.URL = fullStatus.SignalState.URL
	pbFullStatus.SignalState.Connected = fullStatus.SignalState.Connected
	if err := fullStatus.SignalState.Error; err != nil {
		pbFullStatus.SignalState.Error = err.Error()
	}

	pbFullStatus.LocalPeerState.IP = fullStatus.LocalPeerState.IP
	pbFullStatus.LocalPeerState.Ipv6 = fullStatus.LocalPeerState.IPv6
	pbFullStatus.LocalPeerState.PubKey = fullStatus.LocalPeerState.PubKey
	pbFullStatus.LocalPeerState.KernelInterface = fullStatus.LocalPeerState.KernelInterface
	pbFullStatus.LocalPeerState.Fqdn = fullStatus.LocalPeerState.FQDN
	pbFullStatus.LocalPeerState.RosenpassPermissive = fullStatus.RosenpassState.Permissive
	pbFullStatus.LocalPeerState.RosenpassEnabled = fullStatus.RosenpassState.Enabled
	pbFullStatus.LocalPeerState.MlkemEnabled = fullStatus.MLKEMState.Enabled
	pbFullStatus.LocalPeerState.MlkemStrict = fullStatus.MLKEMState.Strict
	pbFullStatus.LocalPeerState.Networks = maps.Keys(fullStatus.LocalPeerState.Routes)
	pbFullStatus.LazyConnectionEnabled = fullStatus.LazyConnectionEnabled
	pbFullStatus.AlignedHeartbeat = peer.AlignedHeartbeatToProto(fullStatus.AlignedHeartbeat)

	for _, peerState := range fullStatus.Peers {
		pbPeerState := &proto.PeerState{
			IP:                         peerState.IP,
			Ipv6:                       peerState.IPv6,
			PubKey:                     peerState.PubKey,
			ConnStatus:                 peerState.ConnStatus.String(),
			ConnStatusUpdate:           timestamppb.New(peerState.ConnStatusUpdate),
			Relayed:                    peerState.Relayed,
			LocalIceCandidateType:      peerState.LocalIceCandidateType,
			RemoteIceCandidateType:     peerState.RemoteIceCandidateType,
			LocalIceCandidateEndpoint:  peerState.LocalIceCandidateEndpoint,
			RemoteIceCandidateEndpoint: peerState.RemoteIceCandidateEndpoint,
			RelayAddress:               peerState.RelayServerAddress,
			Fqdn:                       peerState.FQDN,
			LastWireguardHandshake:     timestamppb.New(peerState.LastWireguardHandshake),
			BytesRx:                    peerState.BytesRx,
			BytesTx:                    peerState.BytesTx,
			RosenpassEnabled:           peerState.RosenpassEnabled,
			Networks:                   maps.Keys(peerState.GetRoutes()),
			Latency:                    durationpb.New(peerState.Latency),
			SshHostKey:                 peerState.SSHHostKey,
		}
		pbFullStatus.Peers = append(pbFullStatus.Peers, pbPeerState)
	}

	for _, relayState := range fullStatus.Relays {
		pbRelayState := &proto.RelayState{
			URI:       relayState.URI,
			Available: relayState.Err == nil,
		}
		if err := relayState.Err; err != nil {
			pbRelayState.Error = err.Error()
		}
		pbFullStatus.Relays = append(pbFullStatus.Relays, pbRelayState)
	}

	for _, dnsState := range fullStatus.NSGroupStates {
		var err string
		if dnsState.Error != nil {
			err = dnsState.Error.Error()
		}

		var servers []string
		for _, server := range dnsState.Servers {
			servers = append(servers, server.String())
		}

		pbDnsState := &proto.NSGroupState{
			Servers: servers,
			Domains: dnsState.Domains,
			Enabled: dnsState.Enabled,
			Error:   err,
		}
		pbFullStatus.DnsServers = append(pbFullStatus.DnsServers, pbDnsState)
	}

	pbFullStatus.Events = fullStatus.Events

	return &pbFullStatus
}

// quantumResistanceMechanism reports which post-quantum mechanism the local client runs,
// as an enum: "none", "ML-KEM strict", "ML-KEM permissive", "Rosenpass strict", "Rosenpass permissive".
// ML-KEM and Rosenpass are mutually exclusive, so at most one is active; ML-KEM takes
// precedence if somehow both are set. Strict/permissive is the fail-closed vs fail-open mode.
func quantumResistanceMechanism(rosenpassEnabled, rosenpassPermissive, mlkemEnabled, mlkemStrict bool) string {
	switch {
	case mlkemEnabled && mlkemStrict:
		return "ML-KEM strict"
	case mlkemEnabled:
		return "ML-KEM permissive"
	case rosenpassEnabled && !rosenpassPermissive:
		return "Rosenpass strict"
	case rosenpassEnabled:
		return "Rosenpass permissive"
	default:
		return "none"
	}
}

// peerQuantumResistanceStatus renders the per-peer "Quantum resistance" field. established
// reports whether this peer's tunnel is post-quantum protected (Rosenpass or ML-KEM). When
// it is not, the reason is phrased for whichever mechanism is active locally.
func peerQuantumResistanceStatus(established, rosenpassEnabled, rosenpassPermissive, mlkemEnabled, mlkemStrict bool) string {
	if established {
		return "true"
	}
	switch {
	case mlkemEnabled && mlkemStrict:
		return "false (ML-KEM strict: no post-quantum PSK established for this peer yet)"
	case mlkemEnabled:
		return "false (ML-KEM: not converged yet, or peer does not run the exchange)"
	case rosenpassEnabled && rosenpassPermissive:
		return "false (remote didn't enable quantum resistance)"
	case rosenpassEnabled:
		return "false (connection won't work without a permissive mode)"
	default:
		return "false"
	}
}

func parsePeers(peers PeersStateOutput, rosenpassEnabled, rosenpassPermissive, mlkemEnabled, mlkemStrict bool) string {
	var (
		peersString = ""
	)

	for _, peerState := range peers.Details {

		localICE := "-"
		if peerState.IceCandidateType.Local != "" {
			localICE = peerState.IceCandidateType.Local
		}

		remoteICE := "-"
		if peerState.IceCandidateType.Remote != "" {
			remoteICE = peerState.IceCandidateType.Remote
		}

		localICEEndpoint := "-"
		if peerState.IceCandidateEndpoint.Local != "" {
			localICEEndpoint = peerState.IceCandidateEndpoint.Local
		}

		remoteICEEndpoint := "-"
		if peerState.IceCandidateEndpoint.Remote != "" {
			remoteICEEndpoint = peerState.IceCandidateEndpoint.Remote
		}

		rosenpassEnabledStatus := peerQuantumResistanceStatus(peerState.RosenpassEnabled, rosenpassEnabled, rosenpassPermissive, mlkemEnabled, mlkemStrict)

		networks := "-"
		if len(peerState.Networks) > 0 {
			sort.Strings(peerState.Networks)
			networks = strings.Join(peerState.Networks, ", ")
		}

		ipv6Line := ""
		if peerState.IPv6 != "" {
			ipv6Line = fmt.Sprintf("  NetBird IPv6: %s\n", peerState.IPv6)
		}

		peerString := fmt.Sprintf(
			"\n %s:\n"+
				"  NetBird IP: %s\n"+
				"%s"+
				"  Public key: %s\n"+
				"  Status: %s\n"+
				"  -- detail --\n"+
				"  Connection type: %s\n"+
				"  ICE candidate (Local/Remote): %s/%s\n"+
				"  ICE candidate endpoints (Local/Remote): %s/%s\n"+
				"  Relay server address: %s\n"+
				"  Last connection update: %s\n"+
				"  Last WireGuard handshake: %s\n"+
				"  Transfer status (received/sent) %s/%s\n"+
				"  Quantum resistance: %s\n"+
				"  Networks: %s\n"+
				"  Latency: %s\n",
			domain.Domain(peerState.FQDN).SafeString(),
			peerState.IP,
			ipv6Line,
			peerState.PubKey,
			peerState.Status,
			peerState.ConnType,
			localICE,
			remoteICE,
			localICEEndpoint,
			remoteICEEndpoint,
			peerState.RelayAddress,
			timeAgo(peerState.LastStatusUpdate),
			timeAgo(peerState.LastWireguardHandshake),
			toIEC(peerState.TransferReceived),
			toIEC(peerState.TransferSent),
			rosenpassEnabledStatus,
			networks,
			peerState.Latency.String(),
		)

		peersString += peerString
	}
	return peersString
}

func skipDetailByFilters(peerState *proto.PeerState, peerStatus string, statusFilter string, prefixNamesFilter []string, prefixNamesFilterMap map[string]struct{}, ipsFilter map[string]struct{}, connectionTypeFilter, connType string) bool {
	statusEval := false
	ipEval := false
	nameEval := true
	connectionTypeEval := false

	if statusFilter != "" {
		if !strings.EqualFold(peerStatus, statusFilter) {
			statusEval = true
		}
	}

	if len(ipsFilter) > 0 {
		_, ok := ipsFilter[peerState.IP]
		if !ok {
			_, ok = ipsFilter[peerState.Ipv6]
		}
		if !ok {
			ipEval = true
		}
	}

	if len(prefixNamesFilter) > 0 {
		for prefixNameFilter := range prefixNamesFilterMap {
			if strings.HasPrefix(peerState.Fqdn, prefixNameFilter) {
				nameEval = false
				break
			}
		}
	} else {
		nameEval = false
	}
	if connectionTypeFilter != "" && !strings.EqualFold(connType, connectionTypeFilter) {
		connectionTypeEval = true
	}

	return statusEval || ipEval || nameEval || connectionTypeEval
}

func toIEC(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB",
		float64(b)/float64(div), "KMGTPE"[exp])
}

func countEnabled(dnsServers []NsServerGroupStateOutput) int {
	count := 0
	for _, server := range dnsServers {
		if server.Enabled {
			count++
		}
	}
	return count
}

// timeAgo returns a string representing the duration since the provided time in a human-readable format.
func timeAgo(t time.Time) string {
	if t.IsZero() || t.Equal(time.Unix(0, 0)) {
		return "-"
	}
	duration := time.Since(t)
	switch {
	case duration < time.Second:
		return "Now"
	case duration < time.Minute:
		seconds := int(duration.Seconds())
		if seconds == 1 {
			return "1 second ago"
		}
		return fmt.Sprintf("%d seconds ago", seconds)
	case duration < time.Hour:
		minutes := int(duration.Minutes())
		seconds := int(duration.Seconds()) % 60
		if minutes == 1 {
			if seconds == 1 {
				return "1 minute, 1 second ago"
			} else if seconds > 0 {
				return fmt.Sprintf("1 minute, %d seconds ago", seconds)
			}
			return "1 minute ago"
		}
		if seconds > 0 {
			return fmt.Sprintf("%d minutes, %d seconds ago", minutes, seconds)
		}
		return fmt.Sprintf("%d minutes ago", minutes)
	case duration < 24*time.Hour:
		hours := int(duration.Hours())
		minutes := int(duration.Minutes()) % 60
		if hours == 1 {
			if minutes == 1 {
				return "1 hour, 1 minute ago"
			} else if minutes > 0 {
				return fmt.Sprintf("1 hour, %d minutes ago", minutes)
			}
			return "1 hour ago"
		}
		if minutes > 0 {
			return fmt.Sprintf("%d hours, %d minutes ago", hours, minutes)
		}
		return fmt.Sprintf("%d hours ago", hours)
	}

	days := int(duration.Hours()) / 24
	hours := int(duration.Hours()) % 24
	if days == 1 {
		if hours == 1 {
			return "1 day, 1 hour ago"
		} else if hours > 0 {
			return fmt.Sprintf("1 day, %d hours ago", hours)
		}
		return "1 day ago"
	}
	if hours > 0 {
		return fmt.Sprintf("%d days, %d hours ago", days, hours)
	}
	return fmt.Sprintf("%d days ago", days)
}

func anonymizePeerDetail(a *anonymize.Anonymizer, peer *PeerStateDetailOutput) {
	peer.FQDN = a.AnonymizeDomain(peer.FQDN)
	peer.PubKey = a.AnonymizeWGKey(peer.PubKey)
	if localIP, port, err := net.SplitHostPort(peer.IceCandidateEndpoint.Local); err == nil {
		peer.IceCandidateEndpoint.Local = fmt.Sprintf("%s:%s", a.AnonymizeIPString(localIP), port)
	}
	if remoteIP, port, err := net.SplitHostPort(peer.IceCandidateEndpoint.Remote); err == nil {
		peer.IceCandidateEndpoint.Remote = fmt.Sprintf("%s:%s", a.AnonymizeIPString(remoteIP), port)
	}

	peer.IPv6 = a.AnonymizeIPString(peer.IPv6)
	peer.RelayAddress = a.AnonymizeURI(peer.RelayAddress)

	for i, route := range peer.Networks {
		peer.Networks[i] = a.AnonymizeIPString(route)
	}

	for i, route := range peer.Networks {
		peer.Networks[i] = a.AnonymizeRoute(route)
	}
}

// formatSSHSessionLine renders a single SSH session row for the detailed
// status output. A JWT-authenticated session names both the identity that
// authenticated and the OS user it landed on; a key-authenticated one has only
// the latter.
func formatSSHSessionLine(session SSHSessionOutput) string {
	if session.JWTUsername != "" {
		return fmt.Sprintf("[%s@%s -> %s] %s",
			session.JWTUsername,
			session.RemoteAddress,
			session.Username,
			session.Command,
		)
	}
	return fmt.Sprintf("[%s@%s] %s",
		session.Username,
		session.RemoteAddress,
		session.Command,
	)
}

// formatVNCSessionLine renders a single VNC session row for the detailed
// status output. The leading slot identifies the initiator (display name
// when known, hashed UserID otherwise); the post-arrow slot is the OS
// user the session targets and is omitted in attach mode where the
// destination is the current console user (unknown to the daemon).
func formatVNCSessionLine(sess VNCSessionOutput) string {
	who := sess.Initiator
	if who == "" {
		who = sess.UserID
	}
	prefix := sess.RemoteAddress
	if who != "" {
		prefix = fmt.Sprintf("%s@%s", who, sess.RemoteAddress)
	}
	if sess.Username != "" {
		return fmt.Sprintf("[%s -> %s] mode=%s", prefix, sess.Username, sess.Mode)
	}
	return fmt.Sprintf("[%s] mode=%s", prefix, sess.Mode)
}

func anonymizeOverview(a *anonymize.Anonymizer, overview *OutputOverview) {
	seedSingleLabelZones(a, overview)

	for i, peer := range overview.Peers.Details {
		peer := peer
		anonymizePeerDetail(a, &peer)
		overview.Peers.Details[i] = peer
	}

	overview.ManagementState.URL = a.AnonymizeURI(overview.ManagementState.URL)
	overview.ManagementState.Error = a.AnonymizeString(overview.ManagementState.Error)
	overview.SignalState.URL = a.AnonymizeURI(overview.SignalState.URL)
	overview.SignalState.Error = a.AnonymizeString(overview.SignalState.Error)

	overview.PubKey = a.AnonymizeWGKey(overview.PubKey)
	overview.IP = a.AnonymizeIPString(overview.IP)
	overview.IPv6 = a.AnonymizeIPString(overview.IPv6)
	for i, detail := range overview.Relays.Details {
		detail.URI = a.AnonymizeURI(detail.URI)
		detail.Error = a.AnonymizeString(detail.Error)
		overview.Relays.Details[i] = detail
	}

	anonymizeNSServerGroups(a, overview)

	for i, route := range overview.Networks {
		overview.Networks[i] = a.AnonymizeRoute(route)
	}

	overview.FQDN = a.AnonymizeDomain(overview.FQDN)

	anonymizeEvents(a, overview)
	anonymizeServerSessions(a, overview)
}

// seedSingleLabelZones establishes the single-label match domains as zones without rewriting
// them, so a multi-label name under one gets the same anonymized base wherever it appears,
// whatever order the overview is converted in.
func seedSingleLabelZones(a *anonymize.Anonymizer, overview *OutputOverview) {
	for _, nsGroup := range overview.NSServerGroups {
		for _, domain := range nsGroup.Domains {
			if !strings.Contains(strings.TrimSuffix(domain, "."), ".") {
				_ = a.AnonymizeDomainName(domain)
			}
		}
	}
}

func anonymizeNSServerGroups(a *anonymize.Anonymizer, overview *OutputOverview) {
	for i, nsGroup := range overview.NSServerGroups {
		for j, domain := range nsGroup.Domains {
			overview.NSServerGroups[i].Domains[j] = a.AnonymizeDomainName(domain)
		}
		for j, ns := range nsGroup.Servers {
			host, port, err := net.SplitHostPort(ns)
			if err == nil {
				overview.NSServerGroups[i].Servers[j] = fmt.Sprintf("%s:%s", a.AnonymizeIPString(host), port)
			}
		}
	}
}

func anonymizeEvents(a *anonymize.Anonymizer, overview *OutputOverview) {
	for i, event := range overview.Events {
		overview.Events[i].Message = a.AnonymizeString(event.Message)
		overview.Events[i].UserMessage = a.AnonymizeString(event.UserMessage)

		for k, v := range event.Metadata {
			event.Metadata[k] = a.AnonymizeString(v)
		}
	}
}

func anonymizeRemoteAddress(a *anonymize.Anonymizer, addr string) string {
	if host, port, err := net.SplitHostPort(addr); err == nil {
		return fmt.Sprintf("%s:%s", a.AnonymizeIPString(host), port)
	}
	return a.AnonymizeIPString(addr)
}

func anonymizeServerSessions(a *anonymize.Anonymizer, overview *OutputOverview) {
	for i, session := range overview.SSHServerState.Sessions {
		overview.SSHServerState.Sessions[i].RemoteAddress = anonymizeRemoteAddress(a, session.RemoteAddress)
		overview.SSHServerState.Sessions[i].Command = a.AnonymizeString(session.Command)
	}
	for i, sess := range overview.VNCServerState.Sessions {
		overview.VNCServerState.Sessions[i].RemoteAddress = anonymizeRemoteAddress(a, sess.RemoteAddress)
		overview.VNCServerState.Sessions[i].Username = a.AnonymizeString(sess.Username)
		overview.VNCServerState.Sessions[i].UserID = a.AnonymizeString(sess.UserID)
		overview.VNCServerState.Sessions[i].Initiator = a.AnonymizeString(sess.Initiator)
	}
}

// FormatRemainingDuration renders a time.Duration for the "Session expires"
// line. Examples: "2h 15m", "47m 12s", "8s", "expired 3m ago".
//
// Granularity drops to seconds only under a minute, otherwise minutes are
// the smallest unit shown — sub-minute precision is noise for a deadline
// that's hours or days out.
func FormatRemainingDuration(d time.Duration) string {
	if d <= 0 {
		return "expired " + HumaniseDuration(-d) + " ago"
	}
	return HumaniseDuration(d)
}

// HumaniseDuration renders a positive duration in compact form (e.g.
// "2h 15m", "47m", "8s"). Exposed alongside FormatRemainingDuration so
// callers that don't need the "expired … ago" wording can format
// positive durations directly.
func HumaniseDuration(d time.Duration) string {
	if d < time.Minute {
		s := int(d.Round(time.Second).Seconds())
		if s < 1 {
			s = 1
		}
		return fmt.Sprintf("%ds", s)
	}

	const (
		day    = 24 * time.Hour
		hour   = time.Hour
		minute = time.Minute
	)

	days := int64(d / day)
	d -= time.Duration(days) * day
	hours := int64(d / hour)
	d -= time.Duration(hours) * hour
	minutes := int64(d / minute)

	switch {
	case days > 0:
		if hours == 0 {
			return fmt.Sprintf("%dd", days)
		}
		return fmt.Sprintf("%dd %dh", days, hours)
	case hours > 0:
		if minutes == 0 {
			return fmt.Sprintf("%dh", hours)
		}
		return fmt.Sprintf("%dh %dm", hours, minutes)
	default:
		return fmt.Sprintf("%dm", minutes)
	}
}
