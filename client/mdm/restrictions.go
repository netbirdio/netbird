package mdm

import "encoding/json"

// Fields carries the per-key MDM enforcement state for a UI: value-typed
// fields hold the enforced value (nil pointer = not managed), boolean
// fields report that the key is managed, except MLKEMForcedOn and
// RosenpassForcedOn, which carry a value.
type Fields struct {
	ManagementURL                 string `json:"managementURL"`
	PreSharedKey                  bool   `json:"preSharedKey"`
	WireguardPort                 bool   `json:"wireguardPort"`
	RosenpassEnabled              bool   `json:"rosenpassEnabled"`
	RosenpassPermissive           bool   `json:"rosenpassPermissive"`
	MLKEMEnabled                  bool   `json:"mlkemEnabled"`
	MLKEMStrict                   bool   `json:"mlkemStrict"`
	DisableClientRoutes           bool   `json:"disableClientRoutes"`
	DisableServerRoutes           bool   `json:"disableServerRoutes"`
	AllowServerSSH                *bool  `json:"allowServerSSH"`
	AllowServerVNC                *bool  `json:"allowServerVNC"`
	DisableVNCApproval            bool   `json:"disableVNCApproval"`
	DisableAutoConnect            bool   `json:"disableAutoConnect"`
	DisableAutostart              bool   `json:"disableAutostart"`
	BlockInbound                  bool   `json:"blockInbound"`
	DisableMetricsCollection      bool   `json:"disableMetricsCollection"`
	SplitTunnelMode               bool   `json:"splitTunnelMode"`
	SplitTunnelApps               bool   `json:"splitTunnelApps"`
	RemoteJobsAllowed             bool   `json:"allowRemoteJobs"`
	DisableAdvancedView           *bool  `json:"disableAdvancedView"`
	InterfaceName                 bool   `json:"interfaceName"`
	MTU                           bool   `json:"mtu"`
	DisableDNS                    bool   `json:"disableDNS"`
	DisableIPv6                   bool   `json:"disableIPv6"`
	DisableFirewall               bool   `json:"disableFirewall"`
	BlockLANAccess                bool   `json:"blockLANAccess"`
	DisableNotifications          bool   `json:"disableNotifications"`
	NetworkMonitor                bool   `json:"networkMonitor"`
	EnableSSHRoot                 bool   `json:"enableSSHRoot"`
	EnableSSHSFTP                 bool   `json:"enableSSHSFTP"`
	EnableSSHLocalPortForwarding  bool   `json:"enableSSHLocalPortForwarding"`
	EnableSSHRemotePortForwarding bool   `json:"enableSSHRemotePortForwarding"`
	DisableSSHAuth                bool   `json:"disableSSHAuth"`
	SSHJWTCacheTTL                bool   `json:"sshJWTCacheTTL"`
	KeepConnectedOnQuit           bool   `json:"keepConnectedOnQuit"`
	ForceRelay                    bool   `json:"forceRelay"`
	// MLKEMForcedOn and RosenpassForcedOn report that the policy turns the
	// feature on; false also when the key is not managed, which MLKEMEnabled and
	// RosenpassEnabled tell. ML-KEM and Rosenpass are mutually exclusive, so a UI
	// hides the other feature's controls.
	MLKEMForcedOn     bool `json:"mlkemForcedOn"`
	RosenpassForcedOn bool `json:"rosenpassForcedOn"`
}

// Features carries the feature gates a UI must honor.
type Features struct {
	DisableProfiles       bool `json:"disableProfiles"`
	DisableNetworks       bool `json:"disableNetworks"`
	LockNetworks          bool `json:"lockNetworks"`
	DisableUpdateSettings bool `json:"disableUpdateSettings"`
}

// Restrictions is the UI-facing enforcement snapshot; the JSON shape is
// shared by the desktop frontend and the mobile bridges.
type Restrictions struct {
	MDM      Fields   `json:"mdm"`
	Features Features `json:"features"`
}

func forcedOn(policy *Policy, key string) bool {
	v, ok := policy.GetBool(key)
	return ok && v
}

// BuildRestrictions derives the UI enforcement snapshot from the active
// policy.
func BuildRestrictions(policy *Policy) Restrictions {
	var r Restrictions
	if policy.IsEmpty() {
		return r
	}

	if v, ok := policy.GetString(KeyManagementURL); ok {
		r.MDM.ManagementURL = CanonicalURL(v)
	}
	r.MDM.PreSharedKey = policy.HasKey(KeyPreSharedKey)
	r.MDM.WireguardPort = policy.HasKey(KeyWireguardPort)
	r.MDM.RosenpassEnabled = policy.HasKey(KeyRosenpassEnabled)
	r.MDM.RosenpassPermissive = policy.HasKey(KeyRosenpassPermissive)
	r.MDM.MLKEMEnabled = policy.HasKey(KeyMLKEMEnabled)
	r.MDM.MLKEMStrict = policy.HasKey(KeyMLKEMStrict)
	r.MDM.DisableClientRoutes = policy.HasKey(KeyDisableClientRoutes)
	r.MDM.DisableServerRoutes = policy.HasKey(KeyDisableServerRoutes)
	r.MDM.DisableAutoConnect = policy.HasKey(KeyDisableAutoConnect)
	r.MDM.DisableAutostart = policy.HasKey(KeyDisableAutostart)
	r.MDM.BlockInbound = policy.HasKey(KeyBlockInbound)
	r.MDM.DisableMetricsCollection = policy.HasKey(KeyDisableMetricsCollection)
	r.MDM.SplitTunnelMode = policy.HasKey(KeySplitTunnelMode)
	r.MDM.SplitTunnelApps = policy.HasKey(KeySplitTunnelApps)
	r.MDM.RemoteJobsAllowed = policy.HasKey(KeyRemoteJobsAllowed)
	r.MDM.DisableVNCApproval = policy.HasKey(KeyDisableVNCApproval)
	r.MDM.InterfaceName = policy.HasKey(KeyInterfaceName)
	r.MDM.MTU = policy.HasKey(KeyMTU)
	r.MDM.DisableDNS = policy.HasKey(KeyDisableDNS)
	r.MDM.DisableIPv6 = policy.HasKey(KeyDisableIPv6)
	r.MDM.DisableFirewall = policy.HasKey(KeyDisableFirewall)
	r.MDM.BlockLANAccess = policy.HasKey(KeyBlockLANAccess)
	r.MDM.DisableNotifications = policy.HasKey(KeyDisableNotifications)
	r.MDM.NetworkMonitor = policy.HasKey(KeyNetworkMonitor)
	r.MDM.EnableSSHRoot = policy.HasKey(KeyEnableSSHRoot)
	r.MDM.EnableSSHSFTP = policy.HasKey(KeyEnableSSHSFTP)
	r.MDM.EnableSSHLocalPortForwarding = policy.HasKey(KeyEnableSSHLocalPortForwarding)
	r.MDM.EnableSSHRemotePortForwarding = policy.HasKey(KeyEnableSSHRemotePortForwarding)
	r.MDM.DisableSSHAuth = policy.HasKey(KeyDisableSSHAuth)
	r.MDM.SSHJWTCacheTTL = policy.HasKey(KeySSHJWTCacheTTL)
	r.MDM.KeepConnectedOnQuit = policy.HasKey(KeyKeepConnectedOnQuit)
	r.MDM.ForceRelay = policy.HasKey(KeyForceRelay)
	r.MDM.MLKEMForcedOn = forcedOn(policy, KeyMLKEMEnabled)
	r.MDM.RosenpassForcedOn = forcedOn(policy, KeyRosenpassEnabled)
	if v, ok := policy.GetBool(KeyAllowServerSSH); ok {
		r.MDM.AllowServerSSH = &v
	}
	if v, ok := policy.GetBool(KeyAllowServerVNC); ok {
		r.MDM.AllowServerVNC = &v
	}
	if v, ok := policy.GetBool(KeyDisableAdvancedView); ok {
		r.MDM.DisableAdvancedView = &v
	}

	if v, ok := policy.GetBool(KeyDisableProfiles); ok {
		r.Features.DisableProfiles = v
	}
	if v, ok := policy.GetBool(KeyDisableNetworks); ok {
		r.Features.DisableNetworks = v
	}
	if v, ok := policy.GetBool(KeyLockNetworks); ok {
		r.Features.LockNetworks = v
	}
	if v, ok := policy.GetBool(KeyDisableUpdateSettings); ok {
		r.Features.DisableUpdateSettings = v
	}
	return r
}

// JSON renders the snapshot in the shared UI JSON shape.
func (r Restrictions) JSON() (string, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
