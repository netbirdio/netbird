package config

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	nbssh "github.com/netbirdio/netbird/client/ssh"
	"github.com/netbirdio/netbird/shared/management/domain"
)

const (
	EnvDisableSSHConfig = "NB_DISABLE_SSH_CONFIG"

	EnvForceSSHConfig = "NB_FORCE_SSH_CONFIG"

	MaxPeersForSSHConfig = 200

	fileWriteTimeout = 2 * time.Second
)

var spacePathWarnOnce sync.Once

func isSSHConfigDisabled() bool {
	value := os.Getenv(EnvDisableSSHConfig)
	if value == "" {
		return false
	}

	disabled, err := strconv.ParseBool(value)
	if err != nil {
		return true
	}
	return disabled
}

func isSSHConfigForced() bool {
	value := os.Getenv(EnvForceSSHConfig)
	if value == "" {
		return false
	}

	forced, err := strconv.ParseBool(value)
	if err != nil {
		return true
	}
	return forced
}

// shouldGenerateSSHConfig checks if SSH config should be generated based on peer count
func shouldGenerateSSHConfig(peerCount int) bool {
	if isSSHConfigDisabled() {
		return false
	}

	if isSSHConfigForced() {
		return true
	}

	return peerCount <= MaxPeersForSSHConfig
}

// writeFileWithTimeout writes data to a file with a timeout
func writeFileWithTimeout(filename string, data []byte, perm os.FileMode) error {
	ctx, cancel := context.WithTimeout(context.Background(), fileWriteTimeout)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- os.WriteFile(filename, data, perm)
	}()

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return fmt.Errorf("file write timeout after %v: %s", fileWriteTimeout, filename)
	}
}

// Manager handles SSH client configuration for NetBird peers
type Manager struct {
	sshConfigDir  string
	sshConfigFile string
}

// PeerSSHInfo represents a peer's SSH configuration information
type PeerSSHInfo struct {
	Hostname string
	IP       netip.Addr
	IPv6     netip.Addr
	FQDN     string
}

// New creates a new SSH config manager
func New() *Manager {
	sshConfigDir := getSystemSSHConfigDir()
	return &Manager{
		sshConfigDir:  sshConfigDir,
		sshConfigFile: nbssh.NetBirdSSHConfigFile,
	}
}

// getSystemSSHConfigDir returns platform-specific SSH configuration directory
func getSystemSSHConfigDir() string {
	if runtime.GOOS == "windows" {
		return getWindowsSSHConfigDir()
	}
	return nbssh.UnixSSHConfigDir
}

func getWindowsSSHConfigDir() string {
	programData := os.Getenv("PROGRAMDATA")
	if programData == "" {
		programData = `C:\ProgramData`
	}
	return filepath.Join(programData, nbssh.WindowsSSHConfigDir)
}

// SetupSSHClientConfig creates SSH client configuration for NetBird peers
func (m *Manager) SetupSSHClientConfig(peers []PeerSSHInfo) error {
	if !shouldGenerateSSHConfig(len(peers)) {
		m.logSkipReason(len(peers))
		return nil
	}

	sshConfig, err := m.buildSSHConfig(peers)
	if err != nil {
		return fmt.Errorf("build SSH config: %w", err)
	}
	return m.writeSSHConfig(sshConfig)
}

func (m *Manager) logSkipReason(peerCount int) {
	if isSSHConfigDisabled() {
		log.Debugf("SSH config management disabled via %s", EnvDisableSSHConfig)
	} else {
		log.Infof("SSH config generation skipped: too many peers (%d > %d). Use %s=true to force.",
			peerCount, MaxPeersForSSHConfig, EnvForceSSHConfig)
	}
}

func (m *Manager) buildSSHConfig(peers []PeerSSHInfo) (string, error) {
	sshConfig := m.buildConfigHeader()

	var allHostPatterns []string
	for _, peer := range peers {
		hostPatterns := m.buildHostPatterns(peer)
		allHostPatterns = append(allHostPatterns, hostPatterns...)
	}

	if len(allHostPatterns) > 0 {
		peerConfig, err := m.buildPeerConfig(allHostPatterns)
		if err != nil {
			return "", err
		}
		sshConfig += peerConfig
	}

	return sshConfig, nil
}

func (m *Manager) buildConfigHeader() string {
	return "# NetBird SSH client configuration\n" +
		"# Generated automatically - do not edit manually\n" +
		"#\n" +
		"# To disable SSH config management, use:\n" +
		"#   netbird service reconfigure --service-env NB_DISABLE_SSH_CONFIG=true\n" +
		"#\n\n"
}

func (m *Manager) buildPeerConfig(allHostPatterns []string) (string, error) {
	uniquePatterns := make(map[string]bool)
	var deduplicatedPatterns []string
	for _, pattern := range allHostPatterns {
		if !uniquePatterns[pattern] {
			uniquePatterns[pattern] = true
			deduplicatedPatterns = append(deduplicatedPatterns, pattern)
		}
	}

	execPath, err := m.getNetBirdExecutablePath()
	if err != nil {
		return "", fmt.Errorf("get NetBird executable path: %w", err)
	}

	return renderPeerConfig(strings.Join(deduplicatedPatterns, ","), execPath), nil
}

func renderPeerConfig(hostList, execPath string) string {
	proxyExec := execPath
	var config string
	if strings.Contains(execPath, " ") {
		proxyExec = `"` + execPath + `"`
		config = "# WARNING: the NetBird executable path contains a space, so OpenSSH skips this block\n" +
			"# and native ssh bypasses the NetBird proxy for these peers.\n"
	}

	config += fmt.Sprintf("Match host \"%s\" exec \"%s ssh detect %%h %%p\"\n", hostList, execPath)
	config += "    PasswordAuthentication no\n"
	config += "    KbdInteractiveAuthentication no\n"
	config += "    ChallengeResponseAuthentication no\n"
	config += "    PubkeyAuthentication no\n"
	config += "    BatchMode no\n"
	config += fmt.Sprintf("    ProxyCommand %s ssh proxy %%h %%p\n", proxyExec)
	config += "    StrictHostKeyChecking no\n"

	if runtime.GOOS == "windows" {
		config += "    UserKnownHostsFile NUL\n"
	} else {
		config += "    UserKnownHostsFile /dev/null\n"
	}

	config += "    CheckHostIP no\n"
	config += "    LogLevel ERROR\n\n"

	return config
}

func (m *Manager) buildHostPatterns(peer PeerSSHInfo) []string {
	var hostPatterns []string
	if peer.IP.IsValid() {
		hostPatterns = append(hostPatterns, peer.IP.String())
	}
	if peer.IPv6.IsValid() {
		hostPatterns = append(hostPatterns, peer.IPv6.String())
	}
	// Peer FQDNs and hostnames originate from remote peers, so they must be
	// validated as plain DNS names before being embedded in the ssh_config
	// "Match host" pattern list. This prevents injection of arbitrary
	// ssh_config directives via embedded quotes, whitespace, newlines, the
	// comma pattern separator, or the "*"/"?" pattern metacharacters.
	if domain.IsValidDomainNoWildcard(peer.FQDN) {
		hostPatterns = append(hostPatterns, peer.FQDN)
	} else if peer.FQDN != "" {
		log.Warnf("skipping peer FQDN with invalid characters in SSH config: %q", peer.FQDN)
	}
	if peer.Hostname != peer.FQDN && domain.IsValidDomainNoWildcard(peer.Hostname) {
		hostPatterns = append(hostPatterns, peer.Hostname)
	} else if peer.Hostname != "" && peer.Hostname != peer.FQDN {
		log.Warnf("skipping peer hostname with invalid characters in SSH config: %q", peer.Hostname)
	}
	return hostPatterns
}

// writeMu serializes config writes. They share one temporary file name, and managers are
// created per call, so the lock cannot live on the Manager.
var writeMu sync.Mutex

func (m *Manager) writeSSHConfig(sshConfig string) error {
	writeMu.Lock()
	defer writeMu.Unlock()

	sshConfigPath := filepath.Join(m.sshConfigDir, m.sshConfigFile)

	if err := os.MkdirAll(m.sshConfigDir, 0755); err != nil {
		return fmt.Errorf("create SSH config directory %s: %w", m.sshConfigDir, err)
	}

	// A fixed temporary name lets SELinux policy label the file by name; a random one would
	// only get the generic config label.
	tmpPath := sshConfigPath + ".tmp"
	if err := os.Remove(tmpPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove stale temp SSH config %s: %w", tmpPath, err)
	}
	tmp, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return fmt.Errorf("create temp SSH config %s: %w", tmpPath, err)
	}
	defer func() {
		if err := os.Remove(tmpPath); err != nil && !os.IsNotExist(err) {
			log.Debugf("remove temp SSH config %s: %v", tmpPath, err)
		}
	}()
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp SSH config %s: %w", tmpPath, err)
	}

	if err := writeFileWithTimeout(tmpPath, []byte(sshConfig), 0644); err != nil {
		return fmt.Errorf("write SSH config file %s: %w", tmpPath, err)
	}

	if err := os.Chmod(tmpPath, 0644); err != nil {
		return fmt.Errorf("chmod SSH config file %s: %w", tmpPath, err)
	}

	if err := os.Rename(tmpPath, sshConfigPath); err != nil {
		return fmt.Errorf("rename SSH config %s -> %s: %w", tmpPath, sshConfigPath, err)
	}

	log.Infof("Created NetBird SSH client config: %s", sshConfigPath)
	return nil
}

// RemoveSSHClientConfig removes NetBird SSH configuration
func (m *Manager) RemoveSSHClientConfig() error {
	sshConfigPath := filepath.Join(m.sshConfigDir, m.sshConfigFile)
	err := os.Remove(sshConfigPath)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove SSH config %s: %w", sshConfigPath, err)
	}
	if err == nil {
		log.Infof("Removed NetBird SSH config: %s", sshConfigPath)
	}
	return nil
}

func (m *Manager) getNetBirdExecutablePath() (string, error) {
	execPath, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("retrieve executable path: %w", err)
	}

	if realPath, err := filepath.EvalSymlinks(execPath); err != nil {
		log.Debugf("symlink resolution failed: %v", err)
	} else {
		execPath = realPath
	}

	if !strings.Contains(execPath, " ") {
		return execPath, nil
	}

	if shortPath, err := shortExecPath(execPath); err != nil {
		log.Debugf("short path resolution for %s failed: %v", execPath, err)
	} else {
		execPath = shortPath
	}

	if strings.Contains(execPath, " ") {
		spacePathWarnOnce.Do(func() {
			log.Errorf("NetBird executable path %s contains a space and has no usable 8.3 short name; native OpenSSH will bypass the NetBird proxy for peers", execPath)
		})
	}

	return execPath, nil
}

// GetSSHConfigDir returns the SSH config directory path
func (m *Manager) GetSSHConfigDir() string {
	return m.sshConfigDir
}

// GetSSHConfigFile returns the SSH config file name
func (m *Manager) GetSSHConfigFile() string {
	return m.sshConfigFile
}
