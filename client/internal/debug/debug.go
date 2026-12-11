package debug

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"sort"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/netbirdio/netbird/client/anonymize"
	"github.com/netbirdio/netbird/client/configs"
	"github.com/netbirdio/netbird/client/internal/peer"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/internal/updater/installer"
	"github.com/netbirdio/netbird/client/mdm"
	nbstatus "github.com/netbirdio/netbird/client/status"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/netiputil"
)

const readmeContent = `This debug bundle contains the following files.
If anonymization is enabled (--anonymize / --anonymize-level), the files are anonymized to protect sensitive information.

status.txt: Anonymized status information of the NetBird client.
client.log: Most recent, anonymized client log file of the NetBird client.
netbird.err: Most recent, anonymized stderr log file of the NetBird client.
netbird.out: Most recent, anonymized stdout log file of the NetBird client.
routes.txt: Detailed system routing table in tabular format including destination, gateway, interface, metrics, and protocol information, if --system-info flag was provided.
interfaces.txt: Anonymized network interface information, if --system-info flag was provided.
ip_rules.txt: Detailed IP routing rules in tabular format including priority, source, destination, interfaces, table, and action information (Linux only), if --system-info flag was provided.
iptables.txt: Anonymized iptables (IPv4) rules with packet counters, if --system-info flag was provided.
ip6tables.txt: Anonymized ip6tables (IPv6) rules with packet counters, if --system-info flag was provided.
ipset.txt: Anonymized ipset list output, if --system-info flag was provided.
nftables.txt: Anonymized nftables rules with packet counters across all families (ip, ip6, inet, etc.), if --system-info flag was provided.
sysctls.txt: Forwarding, reverse-path filter, source-validation, and conntrack accounting sysctl values that the NetBird client may read or modify, if --system-info flag was provided (Linux only).
resolv.conf: DNS resolver configuration from /etc/resolv.conf (Unix systems only), if --system-info flag was provided.
scutil_dns.txt: DNS configuration from scutil --dns (macOS only), if --system-info flag was provided.
dns_windows.txt: Anonymized NRPT rules and policy table in effect, DNS client policy, and per-interface and per-adapter DNS configuration (Windows only), if --system-info flag was provided.
resolved_domains.txt: Anonymized resolved domain IP addresses from the status recorder.
config.txt: Anonymized configuration information of the NetBird client.
profiles.txt: Inventory of the profiles stored on this device, one block per profile: profile ID (the config filename stem), display name, path, whether it was the active profile when the bundle was created, and the owners recorded in the profile JSON. Profile names and paths are not anonymized.
active_profile.json: Verbatim copy of the daemon's active profile state file, naming the profile ID that was active and the user it was activated for.
network_map.json: Anonymized sync response containing peer configurations, routes, DNS settings, and firewall rules.
state.json: Anonymized client state dump containing netbird states for the active profile.
service_params.json: Sanitized service install parameters (service.json). Sensitive environment variable values are masked. Only present when service.json exists.
metrics.txt: Buffered client metrics in InfluxDB line protocol format. Only present when metrics collection is enabled. Peer identifiers are anonymized.
mutex.prof: Mutex profiling information.
goroutine.prof: Goroutine profiling information.
block.prof: Block profiling information.
heap.prof: Heap profiling information (snapshot of memory allocations).
allocs.prof: Allocations profiling information.
threadcreate.prof: Thread creation profiling information.
cpu.prof: CPU profiling information.
stack_trace.txt: Complete stack traces of all goroutines at the time of bundle creation.
capture.pcap: Packet capture in pcap format. Only present when capture was running during bundle collection. Omitted from anonymized bundles because it contains raw decrypted packet data.


Anonymization Process
The files in this bundle have been anonymized to protect sensitive information. The level applied to this bundle is recorded at the top of this file. Here's how the anonymization was applied:

IP Addresses

Default level:
- Public IPv4 addresses are replaced with addresses starting from 198.51.100.0
- Public IPv6 addresses are replaced with addresses starting from 2001:db8:ffff::
- IPv6 unique local addresses (fc00::/7) are anonymized as well: their random global ID uniquely identifies the network.
- IP addresses from internal IPv4 ranges and well-known addresses are not anonymized (e.g. 8.8.8.8, 100.64.0.0/10, addresses starting with 192.168., 172.16., 10., 169.254., fe80::).

Strict level (--anonymize-level strict), in addition to the default level:
- Private (RFC 1918), CGNAT (100.64.0.0/10), and link-local (169.254.0.0/16, fe80::/10) addresses are anonymized too.
- Internal IPv4 addresses are replaced with addresses starting from 198.18.0.0 and internal IPv6 addresses with addresses starting from 2001:db8:1::, so internal addresses remain distinguishable from public ones.
- Addresses are mapped in order of first appearance: subnet structure, allocation scheme, and gateway conventions are not preserved. Prefix lengths of networks are preserved.
- Peer names in front of NetBird domains are replaced with numbered placeholders (e.g. peer-1.netbird.cloud), and subdomain labels of other domains with host-N placeholders.
- WireGuard public keys are replaced with consistent placeholder keys.

Reoccuring IP addresses are replaced with the same anonymized address.

Note: The anonymized IP addresses in the status file do not match those in the log and routes files. However, the anonymized IP addresses are consistent within the status file and across the routes and log files.

MAC Addresses
MAC addresses are replaced at every anonymization level with consistent placeholders counting up from 02:00:00:00:00:01. Broadcast, multicast, and all-zero addresses are kept. At the default level a preserved IPv6 link-local address may still embed a MAC address (EUI-64); the strict level anonymizes those addresses.

Domains
All domain names (except for the netbird domains) are replaced with randomly generated strings ending in ".domain". Anonymized domains are consistent across all files in the bundle.
Reoccuring domain names are replaced with the same anonymized domain.
At the strict level, the peer name labels in front of netbird domains are anonymized as well.

Sync Response
The network_map.json file contains the following anonymized information:
- Peer configurations (addresses, FQDNs, DNS settings)
- Remote and offline peer information (allowed IPs, FQDNs)
- Routes (network ranges, associated domains)
- DNS configuration (nameservers, domains, custom zones)
- Firewall rules (peer IPs, source/destination ranges)

SSH keys in the sync response are replaced with a placeholder value. All IP addresses and domains in the sync response follow the same anonymization rules as described above.

State File
The state.json file contains anonymized internal state information of the NetBird client, including:
- DNS settings and configuration
- Firewall rules
- Exclusion routes
- Route selection
- Other internal states that may be present

The state file follows the same anonymization rules as other files:
- IP addresses (both individual and CIDR ranges) are anonymized while preserving their structure
- Domain names are consistently anonymized
- Technical identifiers and non-sensitive data remain unchanged

Mutex, Goroutines, Block, and Heap Profiling Files
The goroutine, block, mutex, and heap profiling files contain process information that might help the NetBird team diagnose performance or memory issues. The information in these files doesn't contain personal data.
You can check each using the following go command:

go tool pprof -http=:8088 <profile_name>.prof

For example, to view the heap profile:
go tool pprof -http=:8088 heap.prof

This will open a web browser tab with the profiling information.

Stack Trace
The stack_trace.txt file contains a complete snapshot of all goroutine stack traces at the time the debug bundle was created.

Routes
The routes.txt file contains detailed routing table information in a tabular format:

- Destination: Network prefix (IP_ADDRESS/PREFIX_LENGTH)
- Gateway: Next hop IP address (or "-" if direct)
- Interface: Network interface name
- Metric: Route priority/metric (lower values preferred)
- Protocol: Routing protocol (kernel, static, dhcp, etc.)
- Scope: Route scope (global, link, host, etc.)
- Type: Route type (unicast, local, broadcast, etc.)
- Table: Routing table name (main, local, netbird, etc.)

The table format provides a comprehensive view of the system's routing configuration, including information from multiple routing tables on Linux systems. This is valuable for troubleshooting routing issues and understanding traffic flow.

For anonymized routes, IP addresses are replaced as described above. The prefix length remains unchanged. Note that for prefixes, the anonymized IP might not be a network address, but the prefix length is still correct. Interface names are anonymized using string anonymization.

Resolved Domains
The resolved_domains.txt file contains information about domain names that have been resolved to IP addresses by NetBird's DNS resolver. This includes:
- Original domain patterns that were configured for routing
- Resolved domain names that matched those patterns
- IP address prefixes that were resolved for each domain
- Parent domain associations showing which original pattern each resolved domain belongs to

All domain names and IP addresses in this file follow the same anonymization rules as described above. This information is valuable for troubleshooting DNS resolution and routing issues.

Network Interfaces
The interfaces.txt file contains information about network interfaces, including:
- Interface name
- Interface index
- MTU (Maximum Transmission Unit)
- Flags
- IP addresses associated with each interface

The IP addresses in the interfaces file are anonymized using the same process as described above. Interface names, indexes, MTUs, and flags are not anonymized.

Profiles
The profiles.txt file lists every profile JSON on disk, including profiles the running client does not load. Owners are recorded as principals, "uid:<id>" on Unix and "sid:<sid>" on Windows. The whole owners list is reported, while the client currently honors only the first entry. An empty list means the profile predates ownership or was never claimed.

Configuration
The config.txt file contains anonymized configuration information of the NetBird client. Sensitive information such as private keys and SSH keys are excluded. The following fields are anonymized:
- ManagementURL
- NATExternalIPs
- CustomDNSAddress

Other non-sensitive configuration options are included without anonymization.

Firewall Rules (Linux only)
The bundle includes the following firewall-related files:

iptables.txt:
- IPv4 iptables ruleset with packet counters using 'iptables-save' and 'iptables -v -n -L'
- Includes all tables (filter, nat, mangle, raw, security)
- Shows packet and byte counters for each rule
- All IP addresses are anonymized
- Chain names, table names, and other non-sensitive information remain unchanged

ip6tables.txt:
- IPv6 ip6tables ruleset with packet counters using 'ip6tables-save' and 'ip6tables -v -n -L'
- Same table coverage and anonymization as iptables.txt
- Omitted when ip6tables is not installed or no IPv6 rules are present

ipset.txt:
- Output of 'ipset list' (family-agnostic)
- IP addresses are anonymized; set names and types remain unchanged

nftables.txt:
- Complete nftables ruleset across all families (ip, ip6, inet, arp, bridge, netdev) via 'nft -a list ruleset'
- Includes rule handle numbers and packet counters
- All IP addresses are anonymized; chain/table names remain unchanged

sysctls.txt:
- Forwarding (IPv4 + IPv6, global and per-interface), reverse-path filter, source-validation, conntrack accounting, and TCP-related sysctls that netbird may read or modify
- Per-interface keys are enumerated from /proc/sys/net/ipv{4,6}/conf
- Interface names anonymized when --anonymize is set

IP Rules (Linux only)
The ip_rules.txt file contains detailed IP routing rule information:

- Priority: Rule priority number (lower values processed first)
- From: Source IP prefix or "all" if unspecified
- To: Destination IP prefix or "all" if unspecified
- IIF: Input interface name or "-" if unspecified
- OIF: Output interface name or "-" if unspecified
- Table: Target routing table name (main, local, netbird, etc.)
- Action: Rule action (lookup, goto, blackhole, etc.)
- Mark: Firewall mark value in hex format or "-" if unspecified

The table format provides comprehensive visibility into the IP routing decision process, including how traffic is directed to different routing tables based on various criteria. This is valuable for troubleshooting advanced routing configurations and policy-based routing.

For anonymized rules, IP addresses and prefixes are replaced as described above. Interface names are anonymized using string anonymization. Table names, actions, and other non-sensitive information remain unchanged.

DNS Configuration
The debug bundle includes platform-specific DNS configuration files:

resolv.conf (Unix systems):
- Contains DNS resolver configuration from /etc/resolv.conf
- Includes nameserver entries, search domains, and resolver options
- All IP addresses and domain names are anonymized following the same rules as other files

scutil_dns.txt (macOS only):
- Contains detailed DNS configuration from scutil --dns
- Shows DNS configuration for all network interfaces
- Includes search domains, nameservers, and DNS resolver settings
- All IP addresses and domain names are anonymized

dns_windows.txt (Windows only):
- Lists the NRPT rules of both policy stores, the local one and the group policy one, marking the rules the client created
- Follows them with the policy table the resolver has loaded, which differs from the rules while a change has not been picked up yet
- Includes the DNS client group policy, the global TCP/IP and Dnscache parameters, and the DNS values of every interface that has any
- Ends with the resolver configuration in effect per adapter, from GetAdaptersAddresses
- All IP addresses and domain names are anonymized
`

const (
	clientLogFile = "client.log"
	errorLogFile  = "netbird.err"
	stdoutLogFile = "netbird.out"

	// Rotated-log glob prefixes (base log name without extension) passed to
	// addRotatedLogFiles. The daemon's own log and the GUI log live in the same
	// dir, so the prefixes must be disjoint to keep their rotated siblings apart.
	clientLogPrefix = "client"
	uiLogPrefix     = "gui-client"

	darwinErrorLogPath  = "/var/log/netbird.out.log"
	darwinStdoutLogPath = "/var/log/netbird.err.log"
)

// MetricsExporter is an interface for exporting metrics
type MetricsExporter interface {
	Export(w io.Writer) error
}

// LogOpener opens a log file for inclusion in the bundle. It exists so that log
// files whose path was supplied by an IPC caller can be opened under a check
// the daemon defines, instead of being opened with the daemon's privileges
// unconditionally.
type LogOpener func(path string) (*os.File, error)

func openLogFile(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	return f, nil
}

type BundleGenerator struct {
	anonymizer *anonymize.Anonymizer

	// deps
	internalConfig *profilemanager.Config
	statusRecorder *peer.Status
	syncResponse   *mgmProto.SyncResponse
	logPath        string
	uiLogPath      string
	uiLogOpener    LogOpener
	tempDir        string
	statePath      string
	cpuProfile     []byte
	capturePath    string
	refreshStatus  func() // Optional callback to refresh status before bundle generation
	clientMetrics  MetricsExporter
	daemonVersion  string
	cliVersion     string

	anonymize         bool
	anonymizeLevel    anonymize.Level
	includeSystemInfo bool
	logFileCount      uint32

	archive *zip.Writer
}

type BundleConfig struct {
	Anonymize bool
	// AnonymizeLevel selects how much the anonymizer redacts.
	// anonymize.LevelStrict implies Anonymize.
	AnonymizeLevel    anonymize.Level
	IncludeSystemInfo bool
	LogFileCount      uint32
}

type GeneratorDependencies struct {
	InternalConfig *profilemanager.Config
	StatusRecorder *peer.Status
	SyncResponse   *mgmProto.SyncResponse
	LogPath        string
	UILogPath      string // Absolute path to the desktop UI's gui-client.log, reported via RegisterUILog. Empty if no UI registered one.
	// UILogOpener opens the UI log and its rotated siblings. The path comes from
	// a local IPC caller, so the daemon must not open it with plain os.Open: the
	// opener is where the caller's right to that file is enforced. Defaults to
	// os.Open, which is only correct where the path is not caller-supplied
	// (mobile).
	UILogOpener   LogOpener
	TempDir       string // Directory for temporary bundle zip files. If empty, os.TempDir() is used.
	StatePath     string // Path to the state file. If empty, the ServiceManager default path is used.
	CPUProfile    []byte
	CapturePath   string
	RefreshStatus func()
	ClientMetrics MetricsExporter
	DaemonVersion string
	CliVersion    string
}

func NewBundleGenerator(deps GeneratorDependencies, cfg BundleConfig) *BundleGenerator {
	// Default to 1 log file for backward compatibility when 0 is provided
	logFileCount := cfg.LogFileCount
	if logFileCount == 0 {
		logFileCount = 1
	}

	uiLogOpener := deps.UILogOpener
	if uiLogOpener == nil {
		uiLogOpener = openLogFile
	}

	anonymizer := anonymize.NewAnonymizer(anonymize.DefaultAddresses())
	anonymizer.SetLevel(cfg.AnonymizeLevel)

	return &BundleGenerator{
		anonymizer: anonymizer,

		internalConfig: deps.InternalConfig,
		statusRecorder: deps.StatusRecorder,
		syncResponse:   deps.SyncResponse,
		logPath:        deps.LogPath,
		uiLogPath:      deps.UILogPath,
		uiLogOpener:    uiLogOpener,
		tempDir:        deps.TempDir,
		statePath:      deps.StatePath,
		cpuProfile:     deps.CPUProfile,
		capturePath:    deps.CapturePath,
		refreshStatus:  deps.RefreshStatus,
		clientMetrics:  deps.ClientMetrics,
		daemonVersion:  deps.DaemonVersion,
		cliVersion:     deps.CliVersion,

		anonymize:         cfg.Anonymize || cfg.AnonymizeLevel >= anonymize.LevelStrict,
		anonymizeLevel:    cfg.AnonymizeLevel,
		includeSystemInfo: cfg.IncludeSystemInfo,
		logFileCount:      logFileCount,
	}
}

// bundleFilePattern names the bundle zips Generate creates in tempDir; the
// asterisk is filled in by os.CreateTemp.
const bundleFilePattern = "netbird.debug.*.zip"

const exportedBundlePrefix = "netbird.debug-file."

const exportedBundleMaxAge = 24 * time.Hour

// RemoveStaleBundles deletes bundle zips that an interrupted generation or
// upload left behind in dir. Only files older than maxAge go, so a bundle that
// another caller is still writing or uploading in the same directory survives.
// Exported bundles are kept for exportedBundleMaxAge instead.
func RemoveStaleBundles(dir string, maxAge time.Duration) {
	removeStaleFiles(dir, bundleFilePattern, maxAge)
	removeStaleFiles(dir, exportedBundlePrefix+"*.zip", exportedBundleMaxAge)
}

// ExportBundle renames a generated bundle out of the RemoveStaleBundles pattern
// and returns the new path. The caller owns the file from then on; an export
// abandoned for longer than exportedBundleMaxAge is removed by RemoveStaleBundles.
func ExportBundle(path string) (string, error) {
	base := strings.TrimPrefix(filepath.Base(path), strings.SplitN(bundleFilePattern, "*", 2)[0])
	exported := filepath.Join(filepath.Dir(path), exportedBundlePrefix+base)
	if err := os.Rename(path, exported); err != nil {
		return "", fmt.Errorf("export debug bundle: %w", err)
	}
	return exported, nil
}

// Generate creates a debug bundle and returns the location.
func (g *BundleGenerator) Generate() (resp string, err error) {
	bundlePath, err := os.CreateTemp(g.tempDir, bundleFilePattern)
	if err != nil {
		return "", fmt.Errorf("create zip file: %w", err)
	}
	defer func() {
		if closeErr := bundlePath.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close zip file: %w", closeErr)
		}

		if err != nil {
			if removeErr := os.Remove(bundlePath.Name()); removeErr != nil {
				log.Errorf("Failed to remove zip file: %v", removeErr)
			}
		}
	}()

	g.archive = zip.NewWriter(bundlePath)

	if err := g.createArchive(); err != nil {
		return "", err
	}

	if err := g.archive.Close(); err != nil {
		return "", fmt.Errorf("close archive writer: %w", err)
	}

	return bundlePath.Name(), nil
}

func (g *BundleGenerator) createArchive() error {
	if err := g.addReadme(); err != nil {
		return fmt.Errorf("add readme: %w", err)
	}

	if err := g.addStatus(); err != nil {
		return fmt.Errorf("add status: %w", err)
	}

	if err := g.addConfig(); err != nil {
		log.Errorf("failed to add config to debug bundle: %v", err)
	}

	if err := g.addProfiles(); err != nil {
		log.Errorf("failed to add profiles to debug bundle: %v", err)
	}

	if err := g.addResolvedDomains(); err != nil {
		log.Errorf("failed to add resolved domains to debug bundle: %v", err)
	}

	if g.includeSystemInfo {
		g.addSystemInfo()
	}

	if err := g.addProf(); err != nil {
		log.Errorf("failed to add pprof profiles to debug bundle: %v", err)
	}

	if err := g.addCPUProfile(); err != nil {
		log.Errorf("failed to add CPU profile to debug bundle: %v", err)
	}

	if err := g.addCaptureFile(); err != nil {
		log.Errorf("failed to add capture file to debug bundle: %v", err)
	}

	if err := g.addStackTrace(); err != nil {
		log.Errorf("failed to add stack trace to debug bundle: %v", err)
	}

	if err := g.addSyncResponse(); err != nil {
		return fmt.Errorf("add sync response: %w", err)
	}

	if err := g.addStateFile(); err != nil {
		log.Errorf("failed to add state file to debug bundle: %v", err)
	}

	if err := g.addCorruptedStateFiles(); err != nil {
		log.Errorf("failed to add corrupted state files to debug bundle: %v", err)
	}

	if err := g.addServiceParams(); err != nil {
		log.Errorf("failed to add service params to debug bundle: %v", err)
	}

	if err := g.addMetrics(); err != nil {
		log.Errorf("failed to add metrics to debug bundle: %v", err)
	}

	if err := g.addWgShow(); err != nil {
		log.Errorf("failed to add wg show output: %v", err)
	}

	if err := g.addPlatformLog(); err != nil {
		log.Errorf("failed to add logs to debug bundle: %v", err)
	}

	if err := g.addUILog(); err != nil {
		log.Errorf("failed to add UI log to debug bundle: %v", err)
	}

	if err := g.addUpdateLogs(); err != nil {
		log.Errorf("failed to add updater logs: %v", err)
	}

	return nil
}

func (g *BundleGenerator) addSystemInfo() {
	if err := g.addRoutes(); err != nil {
		log.Errorf("failed to add routes to debug bundle: %v", err)
	}

	if err := g.addInterfaces(); err != nil {
		log.Errorf("failed to add interfaces to debug bundle: %v", err)
	}

	if err := g.addIPRules(); err != nil {
		log.Errorf("failed to add IP rules to debug bundle: %v", err)
	}

	if err := g.addFirewallRules(); err != nil {
		log.Errorf("failed to add firewall rules to debug bundle: %v", err)
	}

	if err := g.addSysctls(); err != nil {
		log.Errorf("failed to add sysctls to debug bundle: %v", err)
	}

	if err := g.addDNSInfo(); err != nil {
		log.Errorf("failed to add DNS info to debug bundle: %v", err)
	}
}

func (g *BundleGenerator) addReadme() error {
	level := "none (anonymization disabled)"
	if g.anonymize {
		level = g.anonymizeLevel.String()
	}
	header := fmt.Sprintf("Netbird debug bundle\nAnonymization level applied to this bundle: %s\n", level)

	readmeReader := strings.NewReader(header + readmeContent)
	if err := g.addFileToZip(readmeReader, "README.txt"); err != nil {
		return fmt.Errorf("add README file to zip: %w", err)
	}
	return nil
}

func (g *BundleGenerator) addStatus() error {
	if g.statusRecorder != nil {
		pm := profilemanager.NewProfileManager()
		var profName string
		if activeProf, err := pm.GetActiveProfile(); err == nil {
			profName = activeProf.Name
		}

		if g.refreshStatus != nil {
			g.refreshStatus()
		}

		fullStatus := g.statusRecorder.GetFullStatus()
		protoFullStatus := nbstatus.ToProtoFullStatus(fullStatus)
		overview := nbstatus.ConvertToStatusOutputOverview(protoFullStatus, nbstatus.ConvertOptions{
			Anonymize:      g.anonymize,
			AnonymizeLevel: g.anonymizeLevel,
			ProfileName:    profName,
			DaemonVersion:  g.daemonVersion,
		})
		overview.CliVersion = g.cliVersion
		statusOutput := overview.FullDetailSummary()

		statusReader := strings.NewReader(statusOutput)
		if err := g.addFileToZip(statusReader, "status.txt"); err != nil {
			return fmt.Errorf("add status file to zip: %w", err)
		}
		seedFromStatus(g.anonymizer, &fullStatus)
	} else {
		log.Debugf("no status recorder available for seeding")
	}
	return nil
}

// mdmOnlyKeys are the policy keys with no Config field: config.txt would
// otherwise show that they are managed but not their value.
var mdmOnlyKeys = []string{
	mdm.KeyDisableUpdateSettings,
	mdm.KeyDisableProfiles,
	mdm.KeyDisableNetworks,
	mdm.KeyDisableAdvancedView,
	mdm.KeyDisableAutostart,
	mdm.KeyDisableUpdateNotifications,
	mdm.KeyDisableMetricsCollection,
	mdm.KeyKeepConnectedOnQuit,
	mdm.KeyDefaultLanguage,
	mdm.KeyDefaultViewMode,
	mdm.KeyDefaultTheme,
	mdm.KeySplitTunnelMode,
	mdm.KeySplitTunnelApps,
	mdm.KeyAllowGroups,
}

// addMDMOnlyValues writes the values of the managed keys that have no Config
// field. Group names can identify the organization, so an anonymized bundle
// only counts them.
func (g *BundleGenerator) addMDMOnlyValues(sb *strings.Builder) {
	policy := g.internalConfig.Policy()
	for _, key := range mdmOnlyKeys {
		v, ok := policy.Value(key)
		if !ok {
			continue
		}
		rendered := fmt.Sprint(v)
		if key == mdm.KeyAllowGroups && g.anonymize {
			groups, _ := policy.GetStringSlice(key)
			rendered = fmt.Sprintf("<%d group(s) redacted>", len(mdm.SplitList(groups)))
		}
		sb.WriteString(fmt.Sprintf("MDM %s: %s\n", key, rendered))
	}
}

func (g *BundleGenerator) addConfig() error {
	if g.internalConfig == nil {
		log.Debug("skipping empty config in debug bundle")
		return nil
	}

	var configContent strings.Builder
	g.addCommonConfigFields(&configContent)

	if g.anonymize {
		if g.internalConfig.ManagementURL != nil {
			configContent.WriteString(fmt.Sprintf("ManagementURL: %s\n", g.anonymizer.AnonymizeURI(g.internalConfig.ManagementURL.String())))
		}
		configContent.WriteString(fmt.Sprintf("NATExternalIPs: %v\n", anonymizeNATExternalIPs(g.internalConfig.NATExternalIPs, g.anonymizer)))
		if g.internalConfig.CustomDNSAddress != "" {
			configContent.WriteString(fmt.Sprintf("CustomDNSAddress: %s\n", g.anonymizer.AnonymizeString(g.internalConfig.CustomDNSAddress)))
		}
	} else {
		if g.internalConfig.ManagementURL != nil {
			configContent.WriteString(fmt.Sprintf("ManagementURL: %s\n", g.internalConfig.ManagementURL.String()))
		}
		configContent.WriteString(fmt.Sprintf("NATExternalIPs: %v\n", g.internalConfig.NATExternalIPs))
		if g.internalConfig.CustomDNSAddress != "" {
			configContent.WriteString(fmt.Sprintf("CustomDNSAddress: %s\n", g.internalConfig.CustomDNSAddress))
		}
	}

	// Surface the set of MDM-enforced keys so a support engineer reading
	// the bundle can tell which field values are user-set vs MDM-overridden.
	// Same semantics as the mDMManagedFields list returned by the
	// GetConfig RPC consumed by `netbird debug config`.
	if managed := g.internalConfig.Policy().ManagedKeys(); len(managed) > 0 {
		configContent.WriteString(fmt.Sprintf("MDMManagedFields: %v\n", managed))
	}
	g.addMDMOnlyValues(&configContent)

	configReader := strings.NewReader(configContent.String())
	if err := g.addFileToZip(configReader, "config.txt"); err != nil {
		return fmt.Errorf("add config file to zip: %w", err)
	}

	return nil
}

const (
	serviceParamsFile    = "service.json"
	serviceParamsBundle  = "service_params.json"
	maskedValue          = "***"
	envVarPrefix         = "NB_"
	jsonKeyManagementURL = "management_url"
	jsonKeyServiceEnv    = "service_env_vars"
)

var sensitiveEnvSubstrings = []string{"key", "token", "secret", "password", "credential", "pin", "pkcs11"}

// addServiceParams reads the service.json file and adds a sanitized version to the bundle.
// Non-NB_ env vars and vars with sensitive names are masked. Other NB_ values are anonymized.
func (g *BundleGenerator) addServiceParams() error {
	path := filepath.Join(configs.StateDir, serviceParamsFile)

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read service params: %w", err)
	}

	var params map[string]any
	if err := json.Unmarshal(data, &params); err != nil {
		return fmt.Errorf("parse service params: %w", err)
	}

	if g.anonymize {
		if mgmtURL, ok := params[jsonKeyManagementURL].(string); ok && mgmtURL != "" {
			params[jsonKeyManagementURL] = g.anonymizer.AnonymizeURI(mgmtURL)
		}
	}

	g.sanitizeServiceEnvVars(params)

	sanitizedData, err := json.MarshalIndent(params, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal sanitized service params: %w", err)
	}

	if err := g.addFileToZip(bytes.NewReader(sanitizedData), serviceParamsBundle); err != nil {
		return fmt.Errorf("add service params to zip: %w", err)
	}

	return nil
}

// sanitizeServiceEnvVars masks or anonymizes env var values in service params.
// Non-NB_ vars and vars with sensitive names (key, token, etc.) are fully masked.
// Other NB_ var values are passed through the anonymizer when anonymization is enabled.
func (g *BundleGenerator) sanitizeServiceEnvVars(params map[string]any) {
	envVars, ok := params[jsonKeyServiceEnv].(map[string]any)
	if !ok {
		return
	}

	sanitized := make(map[string]any, len(envVars))
	for k, v := range envVars {
		val, _ := v.(string)
		switch {
		case !strings.HasPrefix(k, envVarPrefix) || isSensitiveEnvVar(k):
			sanitized[k] = maskedValue
		case g.anonymize:
			sanitized[k] = g.anonymizer.AnonymizeString(val)
		default:
			sanitized[k] = val
		}
	}
	params[jsonKeyServiceEnv] = sanitized
}

// isSensitiveEnvVar returns true for env var names that may contain secrets.
func isSensitiveEnvVar(key string) bool {
	lower := strings.ToLower(key)
	for _, s := range sensitiveEnvSubstrings {
		if strings.Contains(lower, s) {
			return true
		}
	}
	return false
}

const (
	profilesBundleFile      = "profiles.txt"
	activeProfileBundleFile = "active_profile.json"

	profileJSONSuffix      = ".json"
	profileStateJSONSuffix = ".state.json"

	noneValue = "(none)"
)

// profileMeta is the slice of a profile JSON the bundle reports on. The owners
// list is read whole, unlike the client, which honors only the first entry.
type profileMeta struct {
	Name   string
	Owners []string
}

// profileEntry is one profile JSON found on disk.
type profileEntry struct {
	id       string
	name     string
	path     string
	owners   []string
	isActive bool
	// loadErr is kept instead of returned so one unreadable profile does not
	// hide the rest.
	loadErr error
}

// addProfiles inventories every profile JSON on disk with its ID, name and
// owners, and dumps the active profile state file verbatim.
func (g *BundleGenerator) addProfiles() error {
	activeState, activeRaw, activeErr := readActiveProfileState()
	if activeErr != nil {
		log.Warnf("failed to read active profile state for debug bundle: %v", activeErr)
	}

	entries := collectProfileEntries(activeState)
	content := renderProfiles(entries, activeState, activeErr)

	if err := g.addFileToZip(strings.NewReader(content), profilesBundleFile); err != nil {
		return fmt.Errorf("add profiles file to zip: %w", err)
	}

	// A file that is present but empty still says something: the state was
	// truncated rather than never written.
	if activeRaw == nil {
		return nil
	}
	if err := g.addFileToZip(bytes.NewReader(activeRaw), activeProfileBundleFile); err != nil {
		return fmt.Errorf("add active profile state to zip: %w", err)
	}

	return nil
}

// readActiveProfileState reads the state file directly rather than through
// ServiceManager, whose getters seed a default one when it is missing. Bundle
// collection must not write the state it reports on. The raw bytes come back
// even when parsing fails, so a corrupted file still reaches the bundle, and
// they are nil only when nothing was read at all.
func readActiveProfileState() (*profilemanager.ActiveProfileState, []byte, error) {
	data, err := os.ReadFile(profilemanager.ActiveProfileStatePath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("read active profile state: %w", err)
	}

	var state profilemanager.ActiveProfileState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, data, fmt.Errorf("parse active profile state: %w", err)
	}

	return &state, data, nil
}

// collectProfileEntries walks the state directory. The default profile sits at
// the top level and every subdirectory holds profiles of its own.
func collectProfileEntries(active *profilemanager.ActiveProfileState) []profileEntry {
	root := profilemanager.DefaultConfigPathDir

	var entries []profileEntry
	if _, err := os.Stat(profilemanager.DefaultConfigPath); err == nil {
		entries = append(entries, newProfileEntry(profilemanager.DefaultProfileName, profilemanager.DefaultConfigPath, active))
	}

	dirs, err := os.ReadDir(root)
	if err != nil {
		log.Warnf("failed to read profiles directory %s: %v", root, err)
		return entries
	}

	var nested []profileEntry
	for _, dir := range dirs {
		if !dir.IsDir() {
			continue
		}
		nested = append(nested, collectProfilesInDir(filepath.Join(root, dir.Name()), active)...)
	}

	sort.Slice(nested, func(i, j int) bool { return nested[i].path < nested[j].path })

	return append(entries, nested...)
}

func collectProfilesInDir(dir string, active *profilemanager.ActiveProfileState) []profileEntry {
	files, err := os.ReadDir(dir)
	if err != nil {
		log.Warnf("failed to read profiles directory %s: %v", dir, err)
		return nil
	}

	var entries []profileEntry
	for _, file := range files {
		if file.IsDir() || !isProfileJSON(file.Name()) {
			continue
		}
		path := filepath.Join(dir, file.Name())
		id := strings.TrimSuffix(file.Name(), profileJSONSuffix)
		entries = append(entries, newProfileEntry(id, path, active))
	}

	return entries
}

func isProfileJSON(name string) bool {
	return strings.HasSuffix(name, profileJSONSuffix) && !strings.HasSuffix(name, profileStateJSONSuffix) && !strings.HasSuffix(name, ".prefs.json")
}

func newProfileEntry(id, path string, active *profilemanager.ActiveProfileState) profileEntry {
	entry := profileEntry{
		id:       id,
		name:     id,
		path:     path,
		isActive: active != nil && active.ID.String() == id,
	}

	meta, err := readProfileMeta(path)
	if err != nil {
		entry.loadErr = err
		return entry
	}

	// The profile loader falls back to the ID when the name field is unset.
	if name := profilemanager.StripCtrlChars(meta.Name); name != "" {
		entry.name = name
	}
	for _, owner := range meta.Owners {
		entry.owners = append(entry.owners, profilemanager.StripCtrlChars(owner))
	}

	return entry
}

func readProfileMeta(path string) (profileMeta, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return profileMeta{}, fmt.Errorf("read profile: %w", err)
	}

	var meta profileMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		return profileMeta{}, fmt.Errorf("parse profile: %w", err)
	}

	return meta, nil
}

func renderProfiles(entries []profileEntry, active *profilemanager.ActiveProfileState, activeErr error) string {
	var content strings.Builder

	content.WriteString("NetBird profiles\n\n")
	content.WriteString(fmt.Sprintf("Profiles directory: %s\n", profilemanager.DefaultConfigPathDir))
	content.WriteString(fmt.Sprintf("Active profile state file: %s\n", profilemanager.ActiveProfileStatePath))

	switch {
	case activeErr != nil:
		content.WriteString(fmt.Sprintf("Active profile: unknown (%v)\n", activeErr))
	case active == nil:
		content.WriteString("Active profile: none recorded\n")
	default:
		content.WriteString(fmt.Sprintf("Active profile: %s\n", active.ID))
	}

	content.WriteString(fmt.Sprintf("Profiles found: %d\n", len(entries)))

	for _, entry := range entries {
		content.WriteString("\n")
		entry.render(&content)
	}

	return content.String()
}

func (e profileEntry) render(content *strings.Builder) {
	content.WriteString(fmt.Sprintf("[%s]\n", e.id))
	content.WriteString(fmt.Sprintf("  Name:   %s\n", e.name))
	content.WriteString(fmt.Sprintf("  Path:   %s\n", e.path))
	content.WriteString(fmt.Sprintf("  Active: %s\n", yesNo(e.isActive)))
	content.WriteString(fmt.Sprintf("  Owners: %s\n", valueOrNone(strings.Join(e.owners, ", "))))

	if e.loadErr != nil {
		content.WriteString(fmt.Sprintf("  Error:  %v\n", e.loadErr))
	}
}

func valueOrNone(value string) string {
	if value == "" {
		return noneValue
	}
	return value
}

func yesNo(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

func (g *BundleGenerator) addCommonConfigFields(configContent *strings.Builder) {
	configContent.WriteString("NetBird Client Configuration:\n\n")

	if key, err := wgtypes.ParseKey(g.internalConfig.PrivateKey); err == nil {
		configContent.WriteString(fmt.Sprintf("PublicKey: %s\n", g.anonymizer.AnonymizeWGKey(key.PublicKey().String())))
	}
	configContent.WriteString(fmt.Sprintf("WgIface: %s\n", g.internalConfig.WgIface))
	configContent.WriteString(fmt.Sprintf("WgPort: %d\n", g.internalConfig.WgPort))
	if g.internalConfig.NetworkMonitor != nil {
		configContent.WriteString(fmt.Sprintf("NetworkMonitor: %v\n", *g.internalConfig.NetworkMonitor))
	}
	configContent.WriteString(fmt.Sprintf("IFaceBlackList: %v\n", g.internalConfig.IFaceBlackList))
	configContent.WriteString(fmt.Sprintf("DisableIPv6Discovery: %v\n", g.internalConfig.DisableIPv6Discovery))
	configContent.WriteString(fmt.Sprintf("RosenpassEnabled: %v\n", g.internalConfig.RosenpassEnabled))
	configContent.WriteString(fmt.Sprintf("RosenpassPermissive: %v\n", g.internalConfig.RosenpassPermissive))
	configContent.WriteString(fmt.Sprintf("MLKEMEnabled: %v\n", g.internalConfig.MLKEMEnabled))
	configContent.WriteString(fmt.Sprintf("MLKEMStrict: %v\n", g.internalConfig.MLKEMStrict))
	mlkemEnabled, mlkemStrict := g.internalConfig.MLKEMInEffect()
	configContent.WriteString(fmt.Sprintf("MLKEMEnabledInEffect: %v\n", mlkemEnabled))
	configContent.WriteString(fmt.Sprintf("MLKEMStrictInEffect: %v\n", mlkemStrict))
	if g.internalConfig.ServerSSHAllowed != nil {
		configContent.WriteString(fmt.Sprintf("ServerSSHAllowed: %v\n", *g.internalConfig.ServerSSHAllowed))
	}
	if g.internalConfig.RemoteJobsAllowed != nil {
		configContent.WriteString(fmt.Sprintf("RemoteJobsAllowed: %v\n", *g.internalConfig.RemoteJobsAllowed))
	}
	if g.internalConfig.EnableSSHRoot != nil {
		configContent.WriteString(fmt.Sprintf("EnableSSHRoot: %v\n", *g.internalConfig.EnableSSHRoot))
	}
	if g.internalConfig.EnableSSHSFTP != nil {
		configContent.WriteString(fmt.Sprintf("EnableSSHSFTP: %v\n", *g.internalConfig.EnableSSHSFTP))
	}
	if g.internalConfig.EnableSSHLocalPortForwarding != nil {
		configContent.WriteString(fmt.Sprintf("EnableSSHLocalPortForwarding: %v\n", *g.internalConfig.EnableSSHLocalPortForwarding))
	}
	if g.internalConfig.EnableSSHRemotePortForwarding != nil {
		configContent.WriteString(fmt.Sprintf("EnableSSHRemotePortForwarding: %v\n", *g.internalConfig.EnableSSHRemotePortForwarding))
	}
	if g.internalConfig.DisableSSHAuth != nil {
		configContent.WriteString(fmt.Sprintf("DisableSSHAuth: %v\n", *g.internalConfig.DisableSSHAuth))
	}
	if g.internalConfig.SSHJWTCacheTTL != nil {
		configContent.WriteString(fmt.Sprintf("SSHJWTCacheTTL: %d\n", *g.internalConfig.SSHJWTCacheTTL))
	}
	if g.internalConfig.ServerVNCAllowed != nil {
		configContent.WriteString(fmt.Sprintf("ServerVNCAllowed: %v\n", *g.internalConfig.ServerVNCAllowed))
	}
	if g.internalConfig.DisableVNCApproval != nil {
		configContent.WriteString(fmt.Sprintf("DisableVNCApproval: %v\n", *g.internalConfig.DisableVNCApproval))
	}

	configContent.WriteString(fmt.Sprintf("DisableClientRoutes: %v\n", g.internalConfig.DisableClientRoutes))
	configContent.WriteString(fmt.Sprintf("DisableServerRoutes: %v\n", g.internalConfig.DisableServerRoutes))
	configContent.WriteString(fmt.Sprintf("DisableDNS: %v\n", g.internalConfig.DisableDNS))
	configContent.WriteString(fmt.Sprintf("DisableFirewall: %v\n", g.internalConfig.DisableFirewall))
	configContent.WriteString(fmt.Sprintf("BlockLANAccess: %v\n", g.internalConfig.BlockLANAccess))
	configContent.WriteString(fmt.Sprintf("BlockInbound: %v\n", g.internalConfig.BlockInbound))
	configContent.WriteString(fmt.Sprintf("DisableIPv6: %v\n", g.internalConfig.DisableIPv6))
	configContent.WriteString(fmt.Sprintf("ForceRelay: %v\n", g.internalConfig.ForceRelay))
	configContent.WriteString(fmt.Sprintf("ForceRelayInEffect: %v\n", g.internalConfig.ForceRelayInEffect()))
	configContent.WriteString(fmt.Sprintf("LocalMetricsEnabled: %v\n", g.internalConfig.LocalMetricsEnabled))
	configContent.WriteString(fmt.Sprintf("LocalMetricsAddress: %s\n", g.internalConfig.LocalMetricsAddress))
	configContent.WriteString(fmt.Sprintf("SyncMessageVersion: %v\n", g.internalConfig.SyncMessageVersion))

	if g.internalConfig.DisableNotifications != nil {
		configContent.WriteString(fmt.Sprintf("DisableNotifications: %v\n", *g.internalConfig.DisableNotifications))
	}

	configContent.WriteString(fmt.Sprintf("DNSLabels: %v\n", g.internalConfig.DNSLabels))

	configContent.WriteString(fmt.Sprintf("DisableAutoConnect: %v\n", g.internalConfig.DisableAutoConnect))

	configContent.WriteString(fmt.Sprintf("DNSRouteInterval: %s\n", g.internalConfig.DNSRouteInterval))

	if g.internalConfig.ClientCertPath != "" {
		configContent.WriteString(fmt.Sprintf("ClientCertPath: %s\n", g.internalConfig.ClientCertPath))
	}
	if g.internalConfig.ClientCertKeyPath != "" {
		configContent.WriteString(fmt.Sprintf("ClientCertKeyPath: %s\n", g.internalConfig.ClientCertKeyPath))
	}

	configContent.WriteString(fmt.Sprintf("LazyConnection: %q\n", g.internalConfig.LazyConnection))
	configContent.WriteString(fmt.Sprintf("MTU: %d\n", g.internalConfig.MTU))
}

func (g *BundleGenerator) addProf() (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic while profiling: %v", r)
		}
	}()

	runtime.SetBlockProfileRate(1)
	_ = runtime.SetMutexProfileFraction(1)
	defer runtime.SetBlockProfileRate(0)
	defer runtime.SetMutexProfileFraction(0)

	time.Sleep(5 * time.Second)

	for _, profile := range []string{"goroutine", "block", "mutex", "heap", "allocs", "threadcreate"} {
		var buff []byte
		myBuff := bytes.NewBuffer(buff)
		err := pprof.Lookup(profile).WriteTo(myBuff, 0)
		if err != nil {
			return fmt.Errorf("write %s profile: %w", profile, err)
		}

		if err := g.addFileToZip(myBuff, profile+".prof"); err != nil {
			return fmt.Errorf("add %s file to zip: %w", profile, err)
		}
	}
	return nil
}

func (g *BundleGenerator) addCPUProfile() error {
	if len(g.cpuProfile) == 0 {
		return nil
	}

	reader := bytes.NewReader(g.cpuProfile)
	if err := g.addFileToZip(reader, "cpu.prof"); err != nil {
		return fmt.Errorf("add CPU profile to zip: %w", err)
	}

	return nil
}

func (g *BundleGenerator) addCaptureFile() error {
	if g.capturePath == "" {
		return nil
	}

	if g.anonymize {
		log.Info("skipping capture file in anonymized bundle (contains raw packet data)")
		return nil
	}

	f, err := os.Open(g.capturePath)
	if err != nil {
		return fmt.Errorf("open capture file: %w", err)
	}
	defer f.Close()

	if err := g.addFileToZip(f, "capture.pcap"); err != nil {
		return fmt.Errorf("add capture file to zip: %w", err)
	}

	return nil
}

func (g *BundleGenerator) addStackTrace() error {
	buf := make([]byte, 5242880) // 5 MB buffer
	n := runtime.Stack(buf, true)

	stackTrace := bytes.NewReader(buf[:n])
	if err := g.addFileToZip(stackTrace, "stack_trace.txt"); err != nil {
		return fmt.Errorf("add stack trace file to zip: %w", err)
	}

	return nil
}

func (g *BundleGenerator) addInterfaces() error {
	interfaces, err := net.Interfaces()
	if err != nil {
		return fmt.Errorf("get interfaces: %w", err)
	}

	interfacesContent := formatInterfaces(interfaces, g.anonymize, g.anonymizer)
	interfacesReader := strings.NewReader(interfacesContent)
	if err := g.addFileToZip(interfacesReader, "interfaces.txt"); err != nil {
		return fmt.Errorf("add interfaces file to zip: %w", err)
	}

	return nil
}

func (g *BundleGenerator) addResolvedDomains() error {
	if g.statusRecorder == nil {
		log.Debugf("skipping resolved domains in debug bundle: no status recorder")
		return nil
	}

	resolvedDomains := g.statusRecorder.GetResolvedDomainsStates()
	if len(resolvedDomains) == 0 {
		log.Debugf("skipping resolved domains in debug bundle: no resolved domains")
		return nil
	}

	resolvedDomainsContent := formatResolvedDomains(resolvedDomains, g.anonymize, g.anonymizer)
	resolvedDomainsReader := strings.NewReader(resolvedDomainsContent)
	if err := g.addFileToZip(resolvedDomainsReader, "resolved_domains.txt"); err != nil {
		return fmt.Errorf("add resolved domains file to zip: %w", err)
	}

	return nil
}

func (g *BundleGenerator) addSyncResponse() error {
	if g.syncResponse == nil {
		log.Debugf("skipping empty sync response in debug bundle")
		return nil
	}

	if g.anonymize {
		if err := anonymizeSyncResponse(g.syncResponse, g.anonymizer); err != nil {
			return fmt.Errorf("anonymize sync response: %w", err)
		}
	}

	options := protojson.MarshalOptions{
		EmitUnpopulated: true,
		UseProtoNames:   true,
		Indent:          "  ",
		AllowPartial:    true,
	}

	g.maskSecrets()

	jsonBytes, err := options.Marshal(g.syncResponse)
	if err != nil {
		return fmt.Errorf("generate json: %w", err)
	}

	if err := g.addFileToZip(bytes.NewReader(jsonBytes), "network_map.json"); err != nil {
		return fmt.Errorf("add sync response to zip: %w", err)
	}

	return nil
}

func (g *BundleGenerator) maskSecrets() {
	if g.syncResponse == nil || g.syncResponse.NetbirdConfig == nil {
		return
	}

	if g.syncResponse.NetbirdConfig.Flow != nil {
		g.syncResponse.NetbirdConfig.Flow.TokenPayload = maskedValue

	}

	if g.syncResponse.NetbirdConfig.Relay != nil {
		g.syncResponse.NetbirdConfig.Relay.TokenPayload = maskedValue
	}

	// The auth token is a credential and names the peer's keys, so it is masked even without anonymizing.
	if len(g.syncResponse.NetbirdConfig.AuthToken) > 0 {
		g.syncResponse.NetbirdConfig.AuthToken = []byte(maskedValue)
	}

	for i := range g.syncResponse.NetbirdConfig.Turns {
		if g.syncResponse.NetbirdConfig.Turns[i] != nil {
			g.syncResponse.NetbirdConfig.Turns[i].Password = maskedValue
		}
	}
}

func (g *BundleGenerator) addStateFile() error {
	path := g.statePath
	if path == "" {
		sm := profilemanager.NewServiceManager("")
		path = sm.GetStatePath()
	}
	if path == "" {
		return nil
	}

	log.Debugf("Adding state file from: %s", path)

	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read state file: %w", err)
	}

	if g.anonymize {
		var rawStates map[string]json.RawMessage
		if err := json.Unmarshal(data, &rawStates); err != nil {
			return fmt.Errorf("unmarshal states: %w", err)
		}

		if err := anonymizeStateFile(&rawStates, g.anonymizer); err != nil {
			return fmt.Errorf("anonymize state file: %w", err)
		}

		bs, err := json.MarshalIndent(rawStates, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal states: %w", err)
		}
		data = bs
	}

	if err := g.addFileToZip(bytes.NewReader(data), "state.json"); err != nil {
		return fmt.Errorf("add state file to zip: %w", err)
	}

	return nil
}

func (g *BundleGenerator) addUpdateLogs() error {
	inst := installer.New()
	logFiles := inst.LogFiles()
	if len(logFiles) == 0 {
		return nil
	}

	log.Infof("adding updater logs")
	for _, logFile := range logFiles {
		data, err := os.ReadFile(logFile)
		if err != nil {
			log.Warnf("failed to read update log file %s: %v", logFile, err)
			continue
		}

		baseName := filepath.Base(logFile)
		data, err = g.anonymizeBytes(data)
		if err != nil {
			log.Warnf("skipping update log file %s: %v", baseName, err)
			continue
		}
		if err := g.addFileToZip(bytes.NewReader(data), filepath.Join("update-logs", baseName)); err != nil {
			return fmt.Errorf("add update log file %s to zip: %w", baseName, err)
		}
	}
	return nil
}

func (g *BundleGenerator) addCorruptedStateFiles() error {
	sm := profilemanager.NewServiceManager("")
	pattern := sm.GetStatePath()
	if pattern == "" {
		return nil
	}
	pattern += "*.corrupted.*"
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return fmt.Errorf("find corrupted state files: %w", err)
	}

	for _, match := range matches {
		data, err := os.ReadFile(match)
		if err != nil {
			log.Warnf("Failed to read corrupted state file %s: %v", match, err)
			continue
		}

		fileName := filepath.Base(match)
		// Corrupted state files usually fail structured JSON anonymization,
		// so run them through the string anonymizer instead.
		data, err = g.anonymizeBytes(data)
		if err != nil {
			log.Warnf("skipping corrupted state file %s: %v", fileName, err)
			continue
		}
		if err := g.addFileToZip(bytes.NewReader(data), "corrupted_states/"+fileName); err != nil {
			log.Warnf("Failed to add corrupted state file %s to zip: %v", fileName, err)
			continue
		}

		log.Debugf("Added corrupted state file to debug bundle: %s", fileName)
	}

	return nil
}

// anonymizeBytes runs raw file content through the string anonymizer line by
// line when anonymization is enabled. It errors instead of returning partial
// content, so a caller never adds an unanonymized fallback to the bundle.
func (g *BundleGenerator) anonymizeBytes(data []byte) ([]byte, error) {
	if !g.anonymize {
		return data, nil
	}

	var buf bytes.Buffer
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	for scanner.Scan() {
		buf.WriteString(g.anonymizer.AnonymizeString(scanner.Text()))
		buf.WriteByte('\n')
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("anonymize content: %w", err)
	}
	return buf.Bytes(), nil
}

func (g *BundleGenerator) addMetrics() error {
	if g.clientMetrics == nil {
		log.Debugf("skipping metrics in debug bundle: no metrics collector")
		return nil
	}

	var buf bytes.Buffer
	if err := g.clientMetrics.Export(&buf); err != nil {
		return fmt.Errorf("export metrics: %w", err)
	}

	if buf.Len() == 0 {
		log.Debugf("skipping metrics.txt in debug bundle: no metrics data")
		return nil
	}

	if err := g.addFileToZip(&buf, "metrics.txt"); err != nil {
		return fmt.Errorf("add metrics file to zip: %w", err)
	}

	log.Debugf("added metrics to debug bundle")
	return nil
}

func (g *BundleGenerator) addLogfile() error {
	if g.logPath == "" {
		log.Debugf("skipping empty log file in debug bundle")
		return nil
	}

	logDir := filepath.Dir(g.logPath)

	if err := g.addSingleLogfile(openLogFile, g.logPath, clientLogFile); err != nil {
		return fmt.Errorf("add client log file to zip: %w", err)
	}

	g.addRotatedLogFiles(openLogFile, logDir, clientLogPrefix)

	stdErrLogPath := filepath.Join(logDir, errorLogFile)
	stdoutLogPath := filepath.Join(logDir, stdoutLogFile)
	if runtime.GOOS == "darwin" {
		stdErrLogPath = darwinErrorLogPath
		stdoutLogPath = darwinStdoutLogPath
	}

	if err := g.addSingleLogfile(openLogFile, stdErrLogPath, errorLogFile); err != nil {
		log.Warnf("Failed to add %s to zip: %v", errorLogFile, err)
	}

	if err := g.addSingleLogfile(openLogFile, stdoutLogPath, stdoutLogFile); err != nil {
		log.Warnf("Failed to add %s to zip: %v", stdoutLogFile, err)
	}

	return nil
}

// addUILog adds the desktop UI's gui-client.log (and its rotated siblings) to
// the bundle. The path is reported by the UI via RegisterUILog; empty when no
// UI registered one (e.g. headless / server). Missing file is non-fatal — the
// UI only writes it while the daemon is in debug, so it's often absent.
func (g *BundleGenerator) addUILog() error {
	if g.uiLogPath == "" {
		log.Debugf("no UI log path registered, skipping in debug bundle")
		return nil
	}

	if err := g.addSingleLogfile(g.uiLogOpener, g.uiLogPath, configs.UILogFile); err != nil {
		return fmt.Errorf("add UI log file to zip: %w", err)
	}

	g.addRotatedLogFiles(g.uiLogOpener, filepath.Dir(g.uiLogPath), uiLogPrefix)

	return nil
}

// addSingleLogfile adds a single log file to the archive
func (g *BundleGenerator) addSingleLogfile(open LogOpener, logPath, targetName string) error {
	logFile, err := open(logPath)
	if err != nil {
		return fmt.Errorf("open log file %s: %w", targetName, err)
	}
	defer func() {
		if err := logFile.Close(); err != nil {
			log.Errorf("failed to close log file %s: %v", targetName, err)
		}
	}()

	var logReader io.Reader = logFile
	if g.anonymize {
		var writer *io.PipeWriter
		logReader, writer = io.Pipe()

		go anonymizeLog(logFile, writer, g.anonymizer)
	}
	if err := g.addFileToZip(logReader, targetName); err != nil {
		return fmt.Errorf("add %s to zip: %w", targetName, err)
	}

	return nil
}

// addSingleLogFileGz adds a single gzipped log file to the archive
func (g *BundleGenerator) addSingleLogFileGz(open LogOpener, logPath, targetName string) error {
	f, err := open(logPath)
	if err != nil {
		return fmt.Errorf("open gz log file %s: %w", targetName, err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			log.Errorf("failed to close gz file %s: %v", targetName, err)
		}
	}()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("create gzip reader: %w", err)
	}
	defer func() {
		if err := gzr.Close(); err != nil {
			log.Errorf("failed to close gzip reader %s: %v", targetName, err)
		}
	}()

	var logReader io.Reader = gzr
	if g.anonymize {
		var pw *io.PipeWriter
		logReader, pw = io.Pipe()
		go anonymizeLog(gzr, pw, g.anonymizer)
	}

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := io.Copy(gw, logReader); err != nil {
		return fmt.Errorf("re-gzip: %w", err)
	}

	if err := gw.Close(); err != nil {
		return fmt.Errorf("close gzip writer: %w", err)
	}

	if err := g.addFileToZip(&buf, targetName); err != nil {
		return fmt.Errorf("add anonymized gz: %w", err)
	}

	return nil
}

// addRotatedLogFiles adds rotated log files to the bundle based on logFileCount.
// prefix is the base log name without extension (e.g. "client", "gui-client");
// the glob matches both files rotated by us and by logrotate on linux.
func (g *BundleGenerator) addRotatedLogFiles(open LogOpener, logDir, prefix string) {
	if g.logFileCount == 0 {
		return
	}

	// This pattern matches both logs rotated by us and logrotate on linux
	pattern := filepath.Join(logDir, prefix+"*.log.*")
	files, err := filepath.Glob(pattern)
	if err != nil {
		log.Warnf("failed to glob rotated logs: %v", err)
		return
	}

	if len(files) == 0 {
		return
	}

	// sort files by modification time (newest first)
	sort.Slice(files, func(i, j int) bool {
		fi, err := os.Stat(files[i])
		if err != nil {
			log.Warnf("failed to stat rotated log %s: %v", files[i], err)
			return false
		}
		fj, err := os.Stat(files[j])
		if err != nil {
			log.Warnf("failed to stat rotated log %s: %v", files[j], err)
			return false
		}
		return fi.ModTime().After(fj.ModTime())
	})

	maxFiles := int(g.logFileCount)
	if maxFiles > len(files) {
		maxFiles = len(files)
	}

	for i := 0; i < maxFiles; i++ {
		name := filepath.Base(files[i])
		if strings.HasSuffix(name, ".gz") {
			err = g.addSingleLogFileGz(open, files[i], name)
		} else {
			err = g.addSingleLogfile(open, files[i], name)
		}
		if err != nil {
			log.Warnf("failed to add rotated log %s: %v", name, err)
		}
	}
}

func (g *BundleGenerator) addFileToZip(reader io.Reader, filename string) error {
	header := &zip.FileHeader{
		Name:     filename,
		Method:   zip.Deflate,
		Modified: time.Now(),

		CreatorVersion: 20,    // Version 2.0
		ReaderVersion:  20,    // Version 2.0
		Flags:          0x800, // UTF-8 filename
	}

	// If the reader is a file, we can get more accurate information
	if f, ok := reader.(*os.File); ok {
		if stat, err := f.Stat(); err != nil {
			log.Tracef("failed to get file stat for %s: %v", filename, err)
		} else {
			header.Modified = stat.ModTime()
		}
	}

	writer, err := g.archive.CreateHeader(header)
	if err != nil {
		return fmt.Errorf("create zip file header: %w", err)
	}

	if _, err := io.Copy(writer, reader); err != nil {
		return fmt.Errorf("write file to zip: %w", err)
	}

	return nil
}

func seedFromStatus(a *anonymize.Anonymizer, status *peer.FullStatus) {
	status.ManagementState.URL = a.AnonymizeURI(status.ManagementState.URL)
	status.SignalState.URL = a.AnonymizeURI(status.SignalState.URL)

	status.LocalPeerState.FQDN = a.AnonymizeDomain(status.LocalPeerState.FQDN)

	for _, p := range status.Peers {
		a.AnonymizeDomain(p.FQDN)
		for route := range p.GetRoutes() {
			a.AnonymizeRoute(route)
		}
	}

	for route := range status.LocalPeerState.Routes {
		a.AnonymizeRoute(route)
	}

	for _, nsGroup := range status.NSGroupStates {
		for _, domain := range nsGroup.Domains {
			a.AnonymizeDomain(domain)
		}
	}

	for _, relay := range status.Relays {
		if relay.URI != "" {
			a.AnonymizeURI(relay.URI)
		}
	}
}

func anonymizeLog(reader io.Reader, writer *io.PipeWriter, anonymizer *anonymize.Anonymizer) {
	defer func() {
		// always nil
		_ = writer.Close()
	}()

	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		line := anonymizer.AnonymizeString(scanner.Text())
		if _, err := writer.Write([]byte(line + "\n")); err != nil {
			if err := writer.CloseWithError(fmt.Errorf("anonymize write: %w", err)); err != nil {
				log.Errorf("Failed to close writer: %v", err)
			}
			return
		}
	}
	if err := scanner.Err(); err != nil {
		if err := writer.CloseWithError(fmt.Errorf("anonymize scan: %w", err)); err != nil {
			log.Errorf("Failed to close writer: %v", err)
		}
		return
	}
}

func anonymizeNATExternalIPs(ips []string, anonymizer *anonymize.Anonymizer) []string {
	anonymizedIPs := make([]string, len(ips))
	for i, ip := range ips {
		parts := strings.SplitN(ip, "/", 2)

		ip1, err := netip.ParseAddr(parts[0])
		if err != nil {
			anonymizedIPs[i] = ip
			continue
		}
		ip1anon := anonymizer.AnonymizeIP(ip1)

		if len(parts) == 2 {
			ip2, err := netip.ParseAddr(parts[1])
			if err != nil {
				anonymizedIPs[i] = fmt.Sprintf("%s/%s", ip1anon, parts[1])
			} else {
				ip2anon := anonymizer.AnonymizeIP(ip2)
				anonymizedIPs[i] = fmt.Sprintf("%s/%s", ip1anon, ip2anon)
			}
		} else {
			anonymizedIPs[i] = ip1anon.String()
		}
	}
	return anonymizedIPs
}

func anonymizeNetworkMap(networkMap *mgmProto.NetworkMap, anonymizer *anonymize.Anonymizer) error {
	// A name under a single-label custom zone gets its identity from the zone, so the zones are
	// established before any route or record that sits under one.
	seedCustomZones(networkMap.DNSConfig, anonymizer)

	if networkMap.PeerConfig != nil {
		anonymizePeerConfig(networkMap.PeerConfig, anonymizer)
	}

	for _, p := range networkMap.RemotePeers {
		anonymizeRemotePeer(p, anonymizer)
	}

	for _, p := range networkMap.OfflinePeers {
		anonymizeRemotePeer(p, anonymizer)
	}

	for _, r := range networkMap.Routes {
		anonymizeRoute(r, anonymizer)
	}

	if networkMap.DNSConfig != nil {
		anonymizeDNSConfig(networkMap.DNSConfig, anonymizer)
	}

	for _, rule := range networkMap.FirewallRules {
		anonymizeFirewallRule(rule, anonymizer)
	}

	for _, rule := range networkMap.RoutesFirewallRules {
		anonymizeRouteFirewallRule(rule, anonymizer)
	}

	return nil
}

func anonymizeNetbirdConfig(config *mgmProto.NetbirdConfig, anonymizer *anonymize.Anonymizer) {
	for _, stun := range config.Stuns {
		if stun.Uri != "" {
			stun.Uri = anonymizer.AnonymizeURI(stun.Uri)
		}
	}

	for _, turn := range config.Turns {
		if turn.HostConfig != nil && turn.HostConfig.Uri != "" {
			turn.HostConfig.Uri = anonymizer.AnonymizeURI(turn.HostConfig.Uri)
		}
		if turn.User != "" {
			turn.User = "turn-user-placeholder"
		}
		if turn.Password != "" {
			turn.Password = "turn-password-placeholder"
		}
	}

	if config.Signal != nil && config.Signal.Uri != "" {
		config.Signal.Uri = anonymizer.AnonymizeURI(config.Signal.Uri)
	}

	if config.Relay != nil {
		for i, url := range config.Relay.Urls {
			config.Relay.Urls[i] = anonymizer.AnonymizeURI(url)
		}
		if config.Relay.TokenPayload != "" {
			config.Relay.TokenPayload = "relay-token-payload-placeholder"
		}
		if config.Relay.TokenSignature != "" {
			config.Relay.TokenSignature = "relay-token-signature-placeholder"
		}
	}

	if config.Flow != nil {
		if config.Flow.Url != "" {
			config.Flow.Url = anonymizer.AnonymizeURI(config.Flow.Url)
		}
		if config.Flow.TokenPayload != "" {
			config.Flow.TokenPayload = "flow-token-payload-placeholder"
		}
		if config.Flow.TokenSignature != "" {
			config.Flow.TokenSignature = "flow-token-signature-placeholder"
		}
	}
}

func anonymizeSyncResponse(syncResponse *mgmProto.SyncResponse, anonymizer *anonymize.Anonymizer) error {
	if syncResponse.NetbirdConfig != nil {
		anonymizeNetbirdConfig(syncResponse.NetbirdConfig, anonymizer)
	}

	if syncResponse.PeerConfig != nil {
		anonymizePeerConfig(syncResponse.PeerConfig, anonymizer)
	}

	for _, p := range syncResponse.RemotePeers {
		anonymizeRemotePeer(p, anonymizer)
	}

	if syncResponse.NetworkMap != nil {
		if err := anonymizeNetworkMap(syncResponse.NetworkMap, anonymizer); err != nil {
			return err
		}
	}

	for _, check := range syncResponse.Checks {
		for i, file := range check.Files {
			check.Files[i] = anonymizer.AnonymizeString(file)
		}
	}

	return nil
}

func anonymizeSSHConfig(sshConfig *mgmProto.SSHConfig) {
	if sshConfig != nil && len(sshConfig.SshPubKey) > 0 {
		sshConfig.SshPubKey = []byte("ssh-placeholder-key")
	}
}

func anonymizePeerConfig(config *mgmProto.PeerConfig, anonymizer *anonymize.Anonymizer) {
	if config == nil {
		return
	}

	if addr, err := netip.ParseAddr(config.Address); err == nil {
		config.Address = anonymizer.AnonymizeIP(addr).String()
	}

	if len(config.GetAddressV6()) > 0 {
		v6Prefix, err := netiputil.DecodePrefix(config.GetAddressV6())
		if err != nil {
			config.AddressV6 = nil
		} else {
			anonV6 := anonymizer.AnonymizeIP(v6Prefix.Addr())
			b, err := netiputil.EncodePrefix(netip.PrefixFrom(anonV6, v6Prefix.Bits()))
			if err != nil {
				config.AddressV6 = nil
			} else {
				config.AddressV6 = b
			}
		}
	}

	anonymizeSSHConfig(config.SshConfig)

	config.Dns = anonymizer.AnonymizeString(config.Dns)
	config.Fqdn = anonymizer.AnonymizeDomain(config.Fqdn)
}

func anonymizeRemotePeer(peer *mgmProto.RemotePeerConfig, anonymizer *anonymize.Anonymizer) {
	if peer == nil {
		return
	}

	for i, ip := range peer.AllowedIps {
		if prefix, err := netip.ParsePrefix(ip); err == nil {
			anonIP := anonymizer.AnonymizeIP(prefix.Addr())
			peer.AllowedIps[i] = fmt.Sprintf("%s/%d", anonIP, prefix.Bits())
		} else if addr, err := netip.ParseAddr(ip); err == nil {
			peer.AllowedIps[i] = anonymizer.AnonymizeIP(addr).String()
		}
	}

	peer.Fqdn = anonymizer.AnonymizeDomain(peer.Fqdn)
	peer.WgPubKey = anonymizer.AnonymizeWGKey(peer.WgPubKey)

	anonymizeSSHConfig(peer.SshConfig)
}

func anonymizeRoute(route *mgmProto.Route, anonymizer *anonymize.Anonymizer) {
	if route == nil {
		return
	}

	if prefix, err := netip.ParsePrefix(route.Network); err == nil {
		anonIP := anonymizer.AnonymizeIP(prefix.Addr())
		route.Network = fmt.Sprintf("%s/%d", anonIP, prefix.Bits())
	}

	for i, domain := range route.Domains {
		route.Domains[i] = anonymizer.AnonymizeDomainName(domain)
	}

	route.NetID = anonymizer.AnonymizeString(route.NetID)
}

func anonymizeDNSConfig(config *mgmProto.DNSConfig, anonymizer *anonymize.Anonymizer) {
	if config == nil {
		return
	}

	anonymizeNameBundleGeneratorGroups(config.NameServerGroups, anonymizer)
	anonymizeCustomZones(config.CustomZones, anonymizer)
}

func anonymizeNameBundleGeneratorGroups(groups []*mgmProto.NameServerGroup, anonymizer *anonymize.Anonymizer) {
	for _, group := range groups {
		anonymizeBundleGenerators(group.NameServers, anonymizer)
		anonymizeDomains(group.Domains, anonymizer)
	}
}

func anonymizeBundleGenerators(servers []*mgmProto.NameServer, anonymizer *anonymize.Anonymizer) {
	for _, server := range servers {
		if addr, err := netip.ParseAddr(server.IP); err == nil {
			server.IP = anonymizer.AnonymizeIP(addr).String()
		}
	}
}

func anonymizeDomains(domains []string, anonymizer *anonymize.Anonymizer) {
	for i, domain := range domains {
		domains[i] = anonymizer.AnonymizeDomainName(domain)
	}
}

// seedCustomZones records each custom zone with the anonymizer without rewriting it. The zone
// is rewritten later by anonymizeCustomZones, which then finds the mapping made here.
func seedCustomZones(config *mgmProto.DNSConfig, anonymizer *anonymize.Anonymizer) {
	if config == nil {
		return
	}
	for _, zone := range config.CustomZones {
		_ = anonymizer.AnonymizeDomainName(zone.Domain)
	}
}

func anonymizeCustomZones(zones []*mgmProto.CustomZone, anonymizer *anonymize.Anonymizer) {
	for _, zone := range zones {
		// The zone goes first: its records are then keyed on it.
		zone.Domain = anonymizer.AnonymizeDomainName(zone.Domain)
		anonymizeRecords(zone.Records, anonymizer)
	}
}

func anonymizeRecords(records []*mgmProto.SimpleRecord, anonymizer *anonymize.Anonymizer) {
	for _, record := range records {
		record.Name = anonymizer.AnonymizeDomainName(record.Name)
		anonymizeRData(record, anonymizer)
	}
}

func anonymizeRData(record *mgmProto.SimpleRecord, anonymizer *anonymize.Anonymizer) {
	switch record.Type {
	case 1, 28:
		if addr, err := netip.ParseAddr(record.RData); err == nil {
			record.RData = anonymizer.AnonymizeIP(addr).String()
		}
	default:
		record.RData = anonymizer.AnonymizeString(record.RData)
	}
}

func anonymizeFirewallRule(rule *mgmProto.FirewallRule, anonymizer *anonymize.Anonymizer) {
	if rule == nil {
		return
	}

	//nolint:staticcheck // PeerIP used for backward compatibility
	if addr, err := netip.ParseAddr(rule.PeerIP); err == nil {
		rule.PeerIP = anonymizer.AnonymizeIP(addr).String() //nolint:staticcheck
	}

	for i, raw := range rule.GetSourcePrefixes() {
		p, err := netiputil.DecodePrefix(raw)
		if err != nil {
			continue
		}
		anonAddr := anonymizer.AnonymizeIP(p.Addr())
		if b, err := netiputil.EncodePrefix(netip.PrefixFrom(anonAddr, p.Bits())); err == nil {
			rule.SourcePrefixes[i] = b
		}
	}
}

func anonymizeRouteFirewallRule(rule *mgmProto.RouteFirewallRule, anonymizer *anonymize.Anonymizer) {
	if rule == nil {
		return
	}

	for i, sourceRange := range rule.SourceRanges {
		if prefix, err := netip.ParsePrefix(sourceRange); err == nil {
			anonIP := anonymizer.AnonymizeIP(prefix.Addr())
			rule.SourceRanges[i] = fmt.Sprintf("%s/%d", anonIP, prefix.Bits())
		}
	}

	if prefix, err := netip.ParsePrefix(rule.Destination); err == nil {
		anonIP := anonymizer.AnonymizeIP(prefix.Addr())
		rule.Destination = fmt.Sprintf("%s/%d", anonIP, prefix.Bits())
	}
}

func anonymizeStateFile(rawStates *map[string]json.RawMessage, anonymizer *anonymize.Anonymizer) error {
	for name, rawState := range *rawStates {
		if string(rawState) == "null" {
			continue
		}

		var state map[string]any
		if err := json.Unmarshal(rawState, &state); err != nil {
			return fmt.Errorf("unmarshal state %s: %w", name, err)
		}

		state = anonymizeValue(state, anonymizer).(map[string]any)

		bs, err := json.Marshal(state)
		if err != nil {
			return fmt.Errorf("marshal state %s: %w", name, err)
		}

		(*rawStates)[name] = bs
	}

	return nil
}

func anonymizeValue(value any, anonymizer *anonymize.Anonymizer) any {
	switch v := value.(type) {
	case string:
		return anonymizeString(v, anonymizer)
	case map[string]any:
		return anonymizeMap(v, anonymizer)
	case []any:
		return anonymizeSlice(v, anonymizer)
	}
	return value
}

func anonymizeString(v string, anonymizer *anonymize.Anonymizer) string {
	if prefix, err := netip.ParsePrefix(v); err == nil {
		anonIP := anonymizer.AnonymizeIP(prefix.Addr())
		return fmt.Sprintf("%s/%d", anonIP, prefix.Bits())
	}
	if ip, err := netip.ParseAddr(v); err == nil {
		return anonymizer.AnonymizeIP(ip).String()
	}
	return anonymizer.AnonymizeString(v)
}

func anonymizeMap(v map[string]any, anonymizer *anonymize.Anonymizer) map[string]any {
	result := make(map[string]any, len(v))
	for key, val := range v {
		newKey := anonymizeMapKey(key, anonymizer)
		result[newKey] = anonymizeValue(val, anonymizer)
	}
	return result
}

func anonymizeMapKey(key string, anonymizer *anonymize.Anonymizer) string {
	if prefix, err := netip.ParsePrefix(key); err == nil {
		anonIP := anonymizer.AnonymizeIP(prefix.Addr())
		return fmt.Sprintf("%s/%d", anonIP, prefix.Bits())
	}
	if ip, err := netip.ParseAddr(key); err == nil {
		return anonymizer.AnonymizeIP(ip).String()
	}
	return key
}

func anonymizeSlice(v []any, anonymizer *anonymize.Anonymizer) []any {
	for i, val := range v {
		v[i] = anonymizeValue(val, anonymizer)
	}
	return v
}

func removeStaleFiles(dir, pattern string, maxAge time.Duration) {
	matches, err := filepath.Glob(filepath.Join(dir, pattern))
	if err != nil {
		log.Debugf("glob stale debug bundles in %s: %v", dir, err)
		return
	}

	cutoff := time.Now().Add(-maxAge)
	for _, path := range matches {
		info, err := os.Stat(path)
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		if err := os.Remove(path); err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				log.Warnf("remove stale debug bundle %s: %v", path, err)
			}
			continue
		}
		log.Infof("removed stale debug bundle %s", path)
	}
}
