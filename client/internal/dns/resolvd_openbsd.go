package dns

import (
	"fmt"
	"net/netip"
	"os/exec"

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
	return &resolvdConfigurator{fileConfigurator: fc, wgInterface: wgInterface}, nil
}

func (r *resolvdConfigurator) string() string {
	return "file+resolvd"
}

func (r *resolvdConfigurator) applyDNSConfig(config HostDNSConfig, stateManager *statemanager.Manager) error {
	if err := r.fileConfigurator.applyDNSConfig(config, stateManager); err != nil {
		return err
	}

	// The embedded file configurator stores the shutdown state without the
	// interface, which the unclean-shutdown withdraw needs.
	state := &ShutdownState{ManagerType: fileManager, DNSAddress: config.ServerIP, WgIface: r.wgInterface}
	if err := stateManager.UpdateState(state); err != nil {
		log.Warnf("failed to update shutdown state: %v", err)
	}

	if err := r.propose(config.ServerIP); err != nil {
		log.Warnf("failed to announce nameserver to resolvd: %v", err)
	}
	return nil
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
	return r.fileConfigurator.restoreUncleanShutdownDNS(storedDNSAddress)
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
