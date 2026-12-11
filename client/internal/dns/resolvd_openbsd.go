package dns

import (
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal/statemanager"
)

// resolvdConfigurator wraps the file configurator with a resolvd(8) proposal.
// resolvd rebuilds resolv.conf after every direct write and lists nameservers
// of other interfaces above netbird's; announcing the nameserver for the
// overlay interface with route(8) sorts netbird's first instead.
type resolvdConfigurator struct {
	*fileConfigurator
	wgInterface string
}

// newDefaultHostManager returns the manager used when no system DNS manager
// matched, which on OpenBSD is always the case.
func newDefaultHostManager(wgInterface string) (restoreHostManager, error) {
	fc, err := newFileConfigurator()
	if err != nil {
		return nil, err
	}
	fc.wgIface = wgInterface
	return &resolvdConfigurator{fileConfigurator: fc, wgInterface: wgInterface}, nil
}

func (r *resolvdConfigurator) string() string {
	return "file+resolvd"
}

func (r *resolvdConfigurator) applyDNSConfig(config HostDNSConfig, stateManager *statemanager.Manager) error {
	if err := r.fileConfigurator.applyDNSConfig(config, stateManager); err != nil {
		return err
	}

	// resolvd rebuilds resolv.conf after every write and orders nameservers by
	// its own proposals, so the repair watcher would fight it one rewrite per
	// second whenever the proposal is not in place. resolvd restores the file
	// after outside writes itself, so the watcher only stays on without it.
	if resolvdRunning() {
		r.fileConfigurator.repair.stopWatchFileChanges()
	}

	r.proposeWithRetry(config.ServerIP)
	return nil
}

func resolvdRunning() bool {
	return exec.Command("pgrep", "-x", "resolvd").Run() == nil
}

// proposeWithRetry retries transient proposal failures, then logs. The failure
// must not fail the apply: that would skip the server's fallback registration
// and leave public queries unanswered, which is worse than resolvd listing
// another resolver first.
func (r *resolvdConfigurator) proposeWithRetry(ip netip.Addr) {
	var err error
	for attempt := 0; ; attempt++ {
		if err = r.propose(ip); err == nil {
			return
		}
		if attempt == 2 {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	log.Warnf("failed to announce nameserver to resolvd: %v", err)
}

func (r *resolvdConfigurator) restoreHostDNS() error {
	if err := r.withdraw(); err != nil {
		log.Warnf("failed to withdraw nameserver proposal from resolvd: %v", err)
	}
	return r.fileConfigurator.restoreHostDNS()
}

func (r *resolvdConfigurator) restoreUncleanShutdownDNS(storedDNSAddress netip.Addr) error {
	// The interface usually died with the daemon and resolvd dropped the
	// proposal with it, so a failed withdraw is expected noise.
	if r.wgInterface != "" {
		if err := r.withdraw(); err != nil {
			log.Debugf("withdraw nameserver proposal from resolvd: %v", err)
		}
	}

	resolvConf, err := parseDefaultResolvConf()
	if err != nil {
		return fmt.Errorf("parse current resolv.conf: %w", err)
	}

	// resolvd reorders the file after a crash, so netbird's nameserver is no
	// longer first while its stale block is still present. Restore whenever
	// the stored nameserver appears at all; resolvd rebuilds on top of the
	// restored file right away. A file without it was rewritten by someone
	// else entirely and is left alone.
	if len(resolvConf.nameServers) == 0 || slices.Contains(resolvConf.nameServers, storedDNSAddress) {
		return restoreResolvConfFile()
	}

	log.Infof("restoring unclean shutdown: stored nameserver %s not present in current resolv.conf, not restoring", storedDNSAddress)
	return nil
}

// propose announces ip as the interface's nameserver over the routing socket.
func (r *resolvdConfigurator) propose(ip netip.Addr) error {
	if out, err := exec.Command("route", "nameserver", r.wgInterface, ip.String()).CombinedOutput(); err != nil {
		return fmt.Errorf("route nameserver %s %s: %s: %w", r.wgInterface, ip, out, err)
	}
	return nil
}

// withdraw clears the interface's nameserver proposal.
func (r *resolvdConfigurator) withdraw() error {
	if out, err := exec.Command("route", "nameserver", r.wgInterface).CombinedOutput(); err != nil {
		return fmt.Errorf("route nameserver %s: %s: %w", r.wgInterface, out, err)
	}
	return nil
}
