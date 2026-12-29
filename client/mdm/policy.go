// Package mdm reads MDM-managed configuration from platform-native sources
// (plist on macOS, registry on Windows, UserDefaults on iOS,
// RestrictionsManager on Android). The returned Policy is consumed by
// profilemanager.Config.apply() as the highest-priority override layer.
//
// An empty Policy (no source present, or source present with zero keys)
// means no MDM enforcement is active and the client behaves as if the
// feature did not exist.
package mdm

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

// Well-known policy keys. Names mirror the corresponding ConfigInput Go field
// names (lowerCamelCase) so the daemon can map a Policy key directly to a
// configuration field.
const (
	KeyManagementURL         = "managementURL"
	KeyDisableUpdateSettings = "disableUpdateSettings"
	KeyDisableProfiles       = "disableProfiles"
	KeyDisableNetworks       = "disableNetworks"
	// KeyDisableAdvancedView gates the advanced-view section in the
	// upcoming UI revision. UI-only: NOT stored on Config, not
	// applied by applyMDMPolicy, not rejectable via SetConfig. The
	// daemon surfaces it through GetFeatures (tristate: present
	// true / present false / absent) and the same key appears in
	// GetConfigResponse.mDMManagedFields when set.
	KeyDisableAdvancedView      = "disableAdvancedView"
	KeyDisableClientRoutes      = "disableClientRoutes"
	KeyDisableServerRoutes      = "disableServerRoutes"
	KeyBlockInbound             = "blockInbound"
	KeyDisableMetricsCollection = "disableMetricsCollection"
	KeyAllowServerSSH           = "allowServerSSH"
	KeyAllowServerVNC           = "allowServerVNC"
	KeyDisableVNCApproval       = "disableVNCApproval"
	KeyDisableAutoConnect       = "disableAutoConnect"
	// KeyDisableAutostart suppresses the GUI's fresh-install
	// launch-on-login default and marks the Settings toggle as
	// MDM-managed. UI-only: NOT stored on Config and not applied by
	// applyMDMPolicy; the GUI reads it directly and it appears in
	// GetConfigResponse.mDMManagedFields when set.
	KeyDisableAutostart = "disableAutostart"
	// KeySetupKey enrolls the peer without user interaction: when Management
	// does not know the peer, the daemon registers with this key instead of
	// waiting for a login. A peer Management already knows never spends a use.
	// Ignored unless the same policy sets KeyManagementURL.
	KeySetupKey = "setupKey"
	// KeyMachineSetupKey turns on the machine tunnel on Windows: while no
	// profile is connected, the device connects with a peer of its own that
	// registers with this key. A user's profile then connects only while that
	// user is signed in. Ignored unless the same policy sets KeyManagementURL.
	KeyMachineSetupKey     = "machineSetupKey"
	KeyPreSharedKey        = "preSharedKey"
	KeyRosenpassEnabled    = "rosenpassEnabled"
	KeyRosenpassPermissive = "rosenpassPermissive"
	// KeyMLKEMEnabled and KeyMLKEMStrict enforce the ML-KEM post-quantum PSK
	// exchange and its fail-closed mode. Either wins over NB_ENABLE_PQ_MLKEM and
	// NB_PQ_MLKEM_STRICT in the daemon environment. Strict applies only while
	// ML-KEM is enabled. An unreadable mlkemStrict is enforced as true. An
	// unreadable mlkemEnabled is dropped: turning it on would replace strict
	// Rosenpass with permissive ML-KEM.
	KeyMLKEMEnabled        = "mlkemEnabled"
	KeyMLKEMStrict         = "mlkemStrict"
	KeyWireguardPort       = "wireguardPort"
	KeyEnableLocalMetrics  = "enableLocalMetrics"
	KeyLocalMetricsAddress = "localMetricsAddress"

	// Split tunnel is modeled as a single conceptual policy with two
	// registry/plist values. KeySplitTunnelMode is the discriminator
	// ("allow" or "disallow"); KeySplitTunnelApps is a comma-separated
	// list of package names. The values are mutually exclusive by
	// construction — only one mode can be set at a time.
	KeySplitTunnelMode = "splitTunnelMode"
	KeySplitTunnelApps = "splitTunnelApps"

	// KeyLazyConnection forces the lazy-connection feature on or off, overriding
	// the management feature flag. Read as a bool (native bool, or on/off,
	// true/false, 1/0, yes/no); absent = defer to management.
	KeyLazyConnection = "lazyConnection"

	// KeyRemoteJobsAllowed opts the peer into management-requested remote jobs
	// (e.g. debug bundles). Read as a bool; absent = defer to the local config
	// (which defaults to disabled). Stored on Config as RemoteJobsAllowed.
	KeyRemoteJobsAllowed = "allowRemoteJobs"

	// KeyAllowGroups restricts the daemon control socket and the JSON socket
	// to the listed principals, overriding the install-time --allow-group in
	// both directions: a managed host can be restricted without a reinstall,
	// and an empty value lifts a restriction the install set. Absent = defer to
	// the install-time flag.
	//
	// Read as a list of principals in kind:value form, "gid:1001" on Unix and
	// "sid:S-1-5-21-..." on Windows, either as a real list or comma-separated.
	// Resolved principals rather than group names because this is read on the
	// daemon's boot path, where resolving a name can block on an unreachable
	// LDAP or Active Directory backend. A name is still accepted, and still
	// resolved, for a host where that is not a concern.
	KeyAllowGroups = "allowGroups"

	// KeyBundleUploadURL overrides the debug-bundle upload service URL for
	// remote jobs, taking precedence over the management-supplied value. Read
	// as a string; must be an https URL with a host. Absent = defer to the
	// management-supplied URL (or the default upload server).
	KeyBundleUploadURL = "debugBundleUploadURL"

	// KeyDisableUpdateNotifications stops the daemon from announcing new
	// client versions, so the UI shows no update indicator, tray icon or
	// notification. Read as a bool; true = never announce, false = announce
	// even when the --disable-update-notifications service flag is set, absent =
	// defer to that flag (announce when it is unset).
	// Daemon-only: NOT stored on Config. Detection and management-driven
	// installs are unaffected.
	KeyDisableUpdateNotifications = "disableUpdateNotifications"

	// KeyExtraIFaceBlackList adds interface name prefixes to the blacklist
	// used for connection candidate discovery. Additive, unlike every other
	// key: the defaults, the profile file and the --extra-iface-blacklist flag
	// keep their entries, so a device can still exclude its own interfaces.
	// Read as a list or a comma-separated string.
	KeyExtraIFaceBlackList = "extraIFaceBlackList"

	// Network and daemon overrides: each replaces the matching Config field
	// and rejects a user write that diverges from it.
	KeyDisableDNS           = "disableDNS"
	KeyDisableIPv6          = "disableIPv6"
	KeyDisableFirewall      = "disableFirewall"
	KeyBlockLANAccess       = "blockLANAccess"
	KeyDisableNotifications = "disableNotifications"
	KeyNetworkMonitor       = "networkMonitor"
	// KeyDisableIPv6Discovery has no RPC or CLI surface, so it is never
	// rejected; it only overrides the value in the profile file.
	KeyDisableIPv6Discovery = "disableIPv6Discovery"
	KeyInterfaceName        = "interfaceName"
	KeyMTU                  = "mtu"
	// KeyDNSRouteInterval is read as a Go duration string such as "1m30s".
	KeyDNSRouteInterval = "dnsRouteInterval"
	// KeyNATExternalIPs is read as a list or a comma-separated string.
	KeyNATExternalIPs = "natExternalIPs"
	// KeyForceRelay also wins over NB_FORCE_RELAY in the daemon environment.
	KeyForceRelay = "forceRelay"

	// SSH server overrides: they shape the server allowServerSSH turns on.
	KeyEnableSSHRoot                 = "enableSSHRoot"
	KeyEnableSSHSFTP                 = "enableSSHSFTP"
	KeyEnableSSHLocalPortForwarding  = "enableSSHLocalPortForwarding"
	KeyEnableSSHRemotePortForwarding = "enableSSHRemotePortForwarding"
	KeyDisableSSHAuth                = "disableSSHAuth"
	// KeySSHJWTCacheTTL is in seconds; 0 disables the cache.
	KeySSHJWTCacheTTL = "sshJWTCacheTTL"

	// KeyKeepConnectedOnQuit enforces whether quitting the desktop app leaves
	// the connection up. Read by the app itself; the daemon ignores it.
	KeyKeepConnectedOnQuit = "keepConnectedOnQuit"

	// KeyStrictSessionIsolation opts a shared Windows device into strict
	// session isolation: the NetBird interface is restricted to the owner and
	// the service accounts, the connection also goes down when the owner
	// leaves the console or signs out, and profiles registered before the
	// registration kind was recorded are isolated too. Read by the daemon.
	KeyStrictSessionIsolation = "strictSessionIsolation"

	// KeyOpenLoginAtSignIn makes the desktop app start the SSO login when a
	// user signs in to Windows and their profile needs a login. Read by the
	// app itself; the daemon ignores it.
	KeyOpenLoginAtSignIn = "openLoginAtSignIn"

	// Default preferences of the desktop app: applied when the key appears or
	// its value changes, and left for the user to change afterwards. Only
	// cosmetic settings belong here.
	KeyDefaultLanguage = "defaultLanguage"
	// KeyDefaultViewMode is "default" or "advanced".
	KeyDefaultViewMode = "defaultViewMode"
	// KeyDefaultTheme is "system", "light" or "dark".
	KeyDefaultTheme = "defaultTheme"
)

// Split-tunnel mode literals (KeySplitTunnelMode values).
const (
	SplitTunnelModeAllow    = "allow"
	SplitTunnelModeDisallow = "disallow"
)

// SecretKeys lists keys whose values must be redacted in logs.
var SecretKeys = map[string]struct{}{
	KeyPreSharedKey: {},
	// A setup key grants enrollment into the account.
	KeySetupKey:        {},
	KeyMachineSetupKey: {},
	// The upload URL can embed credentials or signed query tokens.
	KeyBundleUploadURL: {},
}

// boolStringLiterals enumerates the textual boolean encodings the
// platform loaders may produce (Windows REG_SZ "true", iOS / Android
// managed-config booleans-as-strings, etc.). Lookup keeps GetBool flat
// (no nested switch on the string case).
var boolStringLiterals = map[string]bool{
	"true":  true,
	"1":     true,
	"yes":   true,
	"on":    true,
	"false": false,
	"0":     false,
	"no":    false,
	"off":   false,
}

// Policy holds MDM-managed settings read from the platform source. A nil or
// empty Policy means no enforcement is active.
type Policy struct {
	values map[string]any
}

// NewPolicy constructs a Policy from a key→value map. Pass nil or an
// empty map to construct an empty (no-enforcement) Policy. The returned
// *Policy is always non-nil.
func NewPolicy(values map[string]any) *Policy {
	if values == nil {
		values = map[string]any{}
	}
	return &Policy{values: dropUnusableValues(values)}
}

// PolicyFetcher supplies the managed configuration to a Loader. Mobile
// platforms (Android / iOS) implement it to push the OS-managed values
// into the Go runtime. On every platform a non-nil fetcher takes
// precedence over the native source, which is the test seam for the
// registry / plist loaders; a nil fetcher leaves the native source in
// charge, or disables MDM enforcement where there is none.
type PolicyFetcher interface {
	Fetch() map[string]any
}

// Loader is the DI-friendly entry point for reading the active MDM
// policy. Construct one at the daemon's lifecycle owner (Server on
// desktop, gomobile-exposed bridge on mobile) and pass it to anything
// that needs to read MDM state (the reload ticker, profilemanager's
// Config). Each callsite has the Loader handed in instead of looking
// up package-level state.
type Loader struct {
	fetcher PolicyFetcher

	// enrolledMu guards enrolledLogged, the managed key set last logged, so
	// a caller that reads the policy often does not repeat the same line.
	enrolledMu     sync.Mutex
	enrolledLogged string
}

// NewLoader constructs a Loader. A non-nil fetcher takes precedence over
// the platform-native source; production desktop callers pass nil so the
// registry / plist stays authoritative.
func NewLoader(f PolicyFetcher) *Loader {
	return &Loader{fetcher: f}
}

// Load reads the platform-native MDM configuration and returns a
// Policy. Returns an empty (but non-nil) Policy when no source is
// present, the source is empty, or the platform is unsupported.
//
// Diagnostic logging differentiates the three states:
//   - source absent / unsupported platform: trace log only
//   - source present, zero keys:             info "MDM enrolled (no managed keys)"
//   - source present, N keys:                info "MDM enrolled with N managed keys: [...]"
func (l *Loader) Load() *Policy {
	policy, err := l.LoadWithError()
	if err != nil {
		log.Warnf("MDM policy unreadable, running without it: %v", err)
		return &Policy{values: map[string]any{}}
	}
	return policy
}

// LoadWithError reads the platform-native MDM configuration and reports a
// source that is present but could not be read, which Load hides behind an
// empty Policy.
//
// A caller that enforces a managed security setting must use this and fail
// closed: an unreadable source is not the same as an absent one, and treating
// it as absent silently drops whatever the administrator configured. A caller
// that only decides a default, such as the UI's autostart checkbox, is better
// served by Load.
//
// An absent source is not an error. The platform loaders return the
// documented (nil, nil) sentinel for "not enrolled", so only a real read
// failure surfaces here.
func (l *Loader) LoadWithError() (*Policy, error) {
	if l == nil {
		return &Policy{values: map[string]any{}}, nil
	}

	values, err := l.loadPlatform()
	if err != nil {
		return nil, fmt.Errorf("read MDM policy source: %w", err)
	}
	if values == nil {
		return &Policy{values: map[string]any{}}, nil
	}
	l.logEnrolled(values)
	return &Policy{values: dropUnusableValues(values)}, nil
}

// logEnrolled logs the managed key set when it differs from the one logged
// last.
func (l *Loader) logEnrolled(values map[string]any) {
	msg := "MDM enrolled (no managed keys)"
	if len(values) > 0 {
		msg = fmt.Sprintf("MDM enrolled with %d managed key(s): %v", len(values), sortedKeys(values))
	}
	l.enrolledMu.Lock()
	changed := msg != l.enrolledLogged
	l.enrolledLogged = msg
	l.enrolledMu.Unlock()
	if changed {
		log.Info(msg)
	}
}

// IsEmpty reports whether the Policy has no managed keys.
func (p *Policy) IsEmpty() bool {
	return p == nil || len(p.values) == 0
}

// HasKey reports whether the given key is MDM-managed.
func (p *Policy) HasKey(key string) bool {
	if p == nil {
		return false
	}
	_, ok := p.values[key]
	return ok
}

// Equal reports whether both policies manage the same keys with the same
// values. A nil Policy equals an empty one.
func (p *Policy) Equal(other *Policy) bool {
	return policiesEqual(p, other)
}

// ManagedKeys returns the sorted list of managed key names. Returns an empty
// slice (not nil) on an empty Policy.
func (p *Policy) ManagedKeys() []string {
	if p == nil {
		return []string{}
	}
	return sortedKeys(p.values)
}

// Value returns the managed value for key as the platform delivered it, and
// whether the key was set.
func (p *Policy) Value(key string) (any, bool) {
	if p == nil {
		return nil, false
	}
	v, ok := p.values[key]
	return v, ok
}

// GetString returns the managed value for key coerced to string, and whether
// the key was set. A non-string value returns ("", false).
func (p *Policy) GetString(key string) (string, bool) {
	if p == nil {
		return "", false
	}
	v, ok := p.values[key]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	if !ok || s == "" {
		return "", false
	}
	return s, true
}

// GetBool returns the managed value for key coerced to bool, and whether the
// key was set. Accepts native bool and string literals (true/false, 1/0,
// yes/no, on/off), case-insensitively and trimmed of surrounding whitespace,
// and integers, nonzero meaning true. A macOS plist <integer> decodes to uint64.
func (p *Policy) GetBool(key string) (bool, bool) {
	if p == nil {
		return false, false
	}
	v, ok := p.values[key]
	if !ok {
		return false, false
	}
	switch t := v.(type) {
	case bool:
		return t, true
	case string:
		b, known := boolStringLiterals[strings.ToLower(strings.TrimSpace(t))]
		return b, known
	case int:
		return t != 0, true
	case int64:
		return t != 0, true
	case uint64:
		return t != 0, true
	case float64:
		return t != 0, true
	}
	return false, false
}

// GetInt returns the managed value for key as int64, and whether the key
// was set. Accepts native int / int64 (as produced by the Windows registry
// loader for REG_DWORD/REG_QWORD) and numeric strings (decimal).
func (p *Policy) GetInt(key string) (int64, bool) {
	if p == nil {
		return 0, false
	}
	v, ok := p.values[key]
	if !ok {
		return 0, false
	}
	switch t := v.(type) {
	case int64:
		return t, true
	case int:
		return int64(t), true
	case int32:
		return int64(t), true
	case uint64:
		return int64(t), true
	case float64:
		return int64(t), true
	case string:
		if n, err := strconv.ParseInt(t, 10, 64); err == nil {
			return n, true
		}
	}
	return 0, false
}

// GetStringSlice returns the managed value for key as []string, and whether
// the key was set. Accepts []string, []any (of strings), and a single string
// (treated as a one-element list).
func (p *Policy) GetStringSlice(key string) ([]string, bool) {
	if p == nil {
		return nil, false
	}
	v, ok := p.values[key]
	if !ok {
		return nil, false
	}
	switch t := v.(type) {
	case []string:
		return append([]string(nil), t...), true
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	case string:
		return []string{t}, true
	}
	return nil, false
}

// GetDuration returns the managed value for key parsed as a Go duration
// string ("90s", "1m30s"), and whether the key was set to a valid one.
func (p *Policy) GetDuration(key string) (time.Duration, bool) {
	s, ok := p.GetString(key)
	if !ok {
		return 0, false
	}
	d, err := time.ParseDuration(strings.TrimSpace(s))
	if err != nil {
		return 0, false
	}
	return d, true
}

// SplitList flattens comma-separated values into trimmed, non-empty, unique
// entries, since one managed-configuration string can carry a whole list.
func SplitList(values []string) []string {
	var entries []string
	for _, value := range values {
		for _, entry := range strings.Split(value, ",") {
			if entry = strings.TrimSpace(entry); entry != "" && !slices.Contains(entries, entry) {
				entries = append(entries, entry)
			}
		}
	}
	return entries
}

// sortedKeys returns the keys of m as a deterministic, lexicographically
// sorted slice. Used internally by Policy.ManagedKeys and Loader.Load's
// diagnostic log line so callers see a stable key order across runs
// regardless of Go's randomised map iteration.
func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
