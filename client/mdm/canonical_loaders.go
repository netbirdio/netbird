package mdm

import "strings"

// allKeys is the set of recognised MDM keys. Unknown keys in a managed
// configuration are ignored but logged.
var allKeys = []string{
	KeyManagementURL,
	KeyDisableUpdateSettings,
	KeyDisableProfiles,
	KeyDisableNetworks,
	KeyDisableAdvancedView,
	KeyDisableClientRoutes,
	KeyDisableServerRoutes,
	KeyBlockInbound,
	KeyDisableMetricsCollection,
	KeyAllowServerSSH,
	KeyAllowServerVNC,
	KeyDisableVNCApproval,
	KeyDisableAutoConnect,
	KeyDisableAutostart,
	KeyDisableUpdateNotifications,
	KeyPreSharedKey,
	KeySetupKey,
	KeyMachineSetupKey,
	KeyRosenpassEnabled,
	KeyRosenpassPermissive,
	KeyMLKEMEnabled,
	KeyMLKEMStrict,
	KeyWireguardPort,
	KeyEnableLocalMetrics,
	KeyLocalMetricsAddress,
	KeySplitTunnelMode,
	KeySplitTunnelApps,
	KeyLazyConnection,
	KeyRemoteJobsAllowed,
	KeyBundleUploadURL,
	KeyAllowGroups,
	KeyExtraIFaceBlackList,
	KeyDisableDNS,
	KeyDisableIPv6,
	KeyDisableFirewall,
	KeyBlockLANAccess,
	KeyDisableNotifications,
	KeyNetworkMonitor,
	KeyDisableIPv6Discovery,
	KeyInterfaceName,
	KeyMTU,
	KeyDNSRouteInterval,
	KeyNATExternalIPs,
	KeyForceRelay,
	KeyEnableSSHRoot,
	KeyEnableSSHSFTP,
	KeyEnableSSHLocalPortForwarding,
	KeyEnableSSHRemotePortForwarding,
	KeyDisableSSHAuth,
	KeySSHJWTCacheTTL,
	KeyKeepConnectedOnQuit,
	KeyStrictSessionIsolation,
	KeyOpenLoginAtSignIn,
	KeyDefaultLanguage,
	KeyDefaultViewMode,
	KeyDefaultTheme,
}

// canonicalKey maps the lowercase form of a managed-config value name to
// its canonical mdm.Key* form. Admins commonly write PascalCase value
// names in ADMX / Group Policy ("ManagementURL"); the iOS/AppConfig and
// macOS plist conventions are camelCase ("managementURL"); both must
// resolve to the same Policy lookup.
var canonicalKey = func() map[string]string {
	m := make(map[string]string, len(allKeys))
	for _, k := range allKeys {
		m[strings.ToLower(k)] = k
	}
	return m
}()
