package config

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestManager_SetupSSHClientConfig(t *testing.T) {
	// Create temporary directory for test
	tempDir, err := os.MkdirTemp("", "netbird-ssh-config-test")
	require.NoError(t, err)
	defer func() { assert.NoError(t, os.RemoveAll(tempDir)) }()

	// Override manager paths to use temp directory
	manager := &Manager{
		sshConfigDir:  filepath.Join(tempDir, "ssh_config.d"),
		sshConfigFile: "99-netbird.conf",
	}

	// Test SSH config generation with peers
	peers := []PeerSSHInfo{
		{
			Hostname: "peer1",
			IP:       netip.MustParseAddr("100.125.1.1"),
			FQDN:     "peer1.nb.internal",
		},
		{
			Hostname: "peer2",
			IP:       netip.MustParseAddr("100.125.1.2"),
			FQDN:     "peer2.nb.internal",
		},
	}

	err = manager.SetupSSHClientConfig(peers)
	require.NoError(t, err)

	// Read generated config
	configPath := filepath.Join(manager.sshConfigDir, manager.sshConfigFile)
	content, err := os.ReadFile(configPath)
	require.NoError(t, err)

	configStr := string(content)

	// Verify the basic SSH config structure exists
	assert.Contains(t, configStr, "# NetBird SSH client configuration")
	assert.Contains(t, configStr, "Generated automatically - do not edit manually")

	// Check that peer hostnames are included
	assert.Contains(t, configStr, "100.125.1.1")
	assert.Contains(t, configStr, "100.125.1.2")
	assert.Contains(t, configStr, "peer1.nb.internal")
	assert.Contains(t, configStr, "peer2.nb.internal")

	// Check platform-specific UserKnownHostsFile
	if runtime.GOOS == "windows" {
		assert.Contains(t, configStr, "UserKnownHostsFile NUL")
	} else {
		assert.Contains(t, configStr, "UserKnownHostsFile /dev/null")
	}
}

func TestGetSystemSSHConfigDir(t *testing.T) {
	configDir := getSystemSSHConfigDir()

	// Path should not be empty
	assert.NotEmpty(t, configDir)

	// Should be an absolute path
	assert.True(t, filepath.IsAbs(configDir))

	// On Unix systems, should start with /etc
	// On Windows, should contain ProgramData
	if runtime.GOOS == "windows" {
		assert.Contains(t, strings.ToLower(configDir), "programdata")
	} else {
		assert.Contains(t, configDir, "/etc/ssh")
	}
}

func TestManager_PeerLimit(t *testing.T) {
	// Create temporary directory for test
	tempDir, err := os.MkdirTemp("", "netbird-ssh-config-test")
	require.NoError(t, err)
	defer func() { assert.NoError(t, os.RemoveAll(tempDir)) }()

	// Override manager paths to use temp directory
	manager := &Manager{
		sshConfigDir:  filepath.Join(tempDir, "ssh_config.d"),
		sshConfigFile: "99-netbird.conf",
	}

	// Generate many peers (more than limit)
	var peers []PeerSSHInfo
	for i := 0; i < MaxPeersForSSHConfig+10; i++ {
		peers = append(peers, PeerSSHInfo{
			Hostname: fmt.Sprintf("peer%d", i),
			IP:       netip.MustParseAddr(fmt.Sprintf("100.125.1.%d", i%254+1)),
			FQDN:     fmt.Sprintf("peer%d.nb.internal", i),
		})
	}

	// Test that SSH config generation is skipped when too many peers
	err = manager.SetupSSHClientConfig(peers)
	require.NoError(t, err)

	// Config should not be created due to peer limit
	configPath := filepath.Join(manager.sshConfigDir, manager.sshConfigFile)
	_, err = os.Stat(configPath)
	assert.True(t, os.IsNotExist(err), "SSH config should not be created with too many peers")
}

func TestManager_MatchHostFormat(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "netbird-ssh-config-test")
	require.NoError(t, err)
	defer func() { assert.NoError(t, os.RemoveAll(tempDir)) }()

	manager := &Manager{
		sshConfigDir:  filepath.Join(tempDir, "ssh_config.d"),
		sshConfigFile: "99-netbird.conf",
	}

	peers := []PeerSSHInfo{
		{Hostname: "peer1", IP: netip.MustParseAddr("100.125.1.1"), FQDN: "peer1.nb.internal"},
		{Hostname: "peer2", IP: netip.MustParseAddr("100.125.1.2"), FQDN: "peer2.nb.internal"},
	}

	err = manager.SetupSSHClientConfig(peers)
	require.NoError(t, err)

	configPath := filepath.Join(manager.sshConfigDir, manager.sshConfigFile)
	content, err := os.ReadFile(configPath)
	require.NoError(t, err)
	configStr := string(content)

	// Must use "Match host" with comma-separated patterns, not a bare "Host" directive.
	// A bare "Host" followed by "Match exec" is incorrect per ssh_config(5): the Host block
	// ends at the next Match keyword, making it a no-op and leaving the Match exec unscoped.
	assert.NotContains(t, configStr, "\nHost ", "should not use bare Host directive")
	assert.Contains(t, configStr, "Match host \"100.125.1.1,peer1.nb.internal,peer1,100.125.1.2,peer2.nb.internal,peer2\"",
		"should use Match host with comma-separated patterns")
}

// The ProxyCommand terminates the SSH session locally and authenticates to the peer with
// a token of its own, so the OpenSSH client must never offer a password or key. The
// options are spelled out as "no" so the generated file shows that. Before OpenSSH 8.7
// KbdInteractiveAuthentication and ChallengeResponseAuthentication are separate client
// options, so both are set.
func TestManager_ClientAuthMethodsDisabled(t *testing.T) {
	tempDir := t.TempDir()
	manager := &Manager{
		sshConfigDir:  filepath.Join(tempDir, "ssh_config.d"),
		sshConfigFile: "99-netbird.conf",
	}

	peers := []PeerSSHInfo{
		{Hostname: "peer1", IP: netip.MustParseAddr("100.125.1.1"), FQDN: "peer1.nb.internal"},
	}
	require.NoError(t, manager.SetupSSHClientConfig(peers))

	content, err := os.ReadFile(filepath.Join(manager.sshConfigDir, manager.sshConfigFile))
	require.NoError(t, err)
	configStr := string(content)

	for _, line := range []string{
		"    PasswordAuthentication no\n",
		"    KbdInteractiveAuthentication no\n",
		"    ChallengeResponseAuthentication no\n",
		"    PubkeyAuthentication no\n",
	} {
		assert.Contains(t, configStr, line, "auth method should be explicitly disabled")
	}

	assert.NotContains(t, configStr, "Authentication yes", "no auth method should be enabled")
	assert.NotContains(t, configStr, "PreferredAuthentications", "auth method preference is not needed")
}

func TestManager_HostPatternInjection(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "netbird-ssh-config-test")
	require.NoError(t, err)
	defer func() { assert.NoError(t, os.RemoveAll(tempDir)) }()

	manager := &Manager{
		sshConfigDir:  filepath.Join(tempDir, "ssh_config.d"),
		sshConfigFile: "99-netbird.conf",
	}

	// A malicious peer FQDN/hostname attempts to break out of the Match host
	// directive and inject arbitrary ssh_config (a ProxyCommand executing a
	// command). It must be rejected, not written to the config.
	peers := []PeerSSHInfo{
		{
			Hostname: "evil\"\n    ProxyCommand touch /tmp/pwned\nHost x",
			IP:       netip.MustParseAddr("100.125.1.1"),
			FQDN:     "evil\"\n    ProxyCommand touch /tmp/pwned\nHost x.nb.internal",
		},
		{Hostname: "peer2", IP: netip.MustParseAddr("100.125.1.2"), FQDN: "peer2.nb.internal"},
	}

	err = manager.SetupSSHClientConfig(peers)
	require.NoError(t, err)

	configPath := filepath.Join(manager.sshConfigDir, manager.sshConfigFile)
	content, err := os.ReadFile(configPath)
	require.NoError(t, err)
	configStr := string(content)

	assert.NotContains(t, configStr, "ProxyCommand touch /tmp/pwned",
		"injected directive must not appear in generated config")
	assert.NotContains(t, configStr, "evil",
		"malicious pattern must be dropped entirely")
	// The valid peer must still be present, on a single Match host line.
	assert.Contains(t, configStr, "Match host \"100.125.1.1,100.125.1.2,peer2.nb.internal,peer2\"",
		"valid peers must survive, injected patterns dropped")
}

func TestManager_ForcedSSHConfig(t *testing.T) {
	// Set force environment variable
	t.Setenv(EnvForceSSHConfig, "true")

	// Create temporary directory for test
	tempDir, err := os.MkdirTemp("", "netbird-ssh-config-test")
	require.NoError(t, err)
	defer func() { assert.NoError(t, os.RemoveAll(tempDir)) }()

	// Override manager paths to use temp directory
	manager := &Manager{
		sshConfigDir:  filepath.Join(tempDir, "ssh_config.d"),
		sshConfigFile: "99-netbird.conf",
	}

	// Generate many peers (more than limit)
	var peers []PeerSSHInfo
	for i := 0; i < MaxPeersForSSHConfig+10; i++ {
		peers = append(peers, PeerSSHInfo{
			Hostname: fmt.Sprintf("peer%d", i),
			IP:       netip.MustParseAddr(fmt.Sprintf("100.125.1.%d", i%254+1)),
			FQDN:     fmt.Sprintf("peer%d.nb.internal", i),
		})
	}

	// Test that SSH config generation is forced despite many peers
	err = manager.SetupSSHClientConfig(peers)
	require.NoError(t, err)

	// Config should be created despite peer limit due to force flag
	configPath := filepath.Join(manager.sshConfigDir, manager.sshConfigFile)
	_, err = os.Stat(configPath)
	require.NoError(t, err, "SSH config should be created when forced")

	// Verify config contains peer hostnames
	content, err := os.ReadFile(configPath)
	require.NoError(t, err)
	configStr := string(content)
	assert.Contains(t, configStr, "peer0.nb.internal")
	assert.Contains(t, configStr, "peer1.nb.internal")
}

func TestRenderPeerConfig(t *testing.T) {
	knownHosts := "/dev/null"
	if runtime.GOOS == "windows" {
		knownHosts = "NUL"
	}
	tmpl := "Match host \"100.125.1.1,peer1\" exec \"%s ssh detect %%h %%p\"\n" +
		"    PasswordAuthentication no\n" +
		"    KbdInteractiveAuthentication no\n" +
		"    ChallengeResponseAuthentication no\n" +
		"    PubkeyAuthentication no\n" +
		"    BatchMode no\n" +
		"    ProxyCommand %s ssh proxy %%h %%p\n" +
		"    StrictHostKeyChecking no\n" +
		"    UserKnownHostsFile " + knownHosts + "\n" +
		"    CheckHostIP no\n" +
		"    LogLevel ERROR\n\n"

	// A path with a space cannot be fixed on the Match line (ssh_config has no portable
	// nested quoting), so the block is dead. The output must say so in a comment, and
	// the ProxyCommand path is quoted so it works if the exec guard is ever dropped.
	spaceWarning := "# WARNING: the NetBird executable path contains a space, so OpenSSH skips this block\n" +
		"# and native ssh bypasses the NetBird proxy for these peers.\n"

	tests := []struct {
		name      string
		execPath  string
		proxyExec string
		prefix    string
	}{
		{"path without space", `C:\PROGRA~1\NetBird\netbird.exe`, `C:\PROGRA~1\NetBird\netbird.exe`, ""},
		{"path with space", `C:\Program Files\NetBird\netbird.exe`, `"C:\Program Files\NetBird\netbird.exe"`, spaceWarning},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := tt.prefix + fmt.Sprintf(tmpl, tt.execPath, tt.proxyExec)
			assert.Equal(t, want, renderPeerConfig("100.125.1.1,peer1", tt.execPath), "rendered config for %s", tt.execPath)
		})
	}
}
