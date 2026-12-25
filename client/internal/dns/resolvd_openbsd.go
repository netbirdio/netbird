package dns

import (
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"sync"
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

	// mu serializes the apply, restore and reconcile paths, which all touch
	// the embedded file configurator and the fields below.
	mu            sync.Mutex
	lastConfig    HostDNSConfig
	stateManager  *statemanager.Manager
	watcherOff    bool
	reconcileStop chan struct{}
	reconcileDone chan struct{}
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
	r.mu.Lock()
	defer r.mu.Unlock()

	if err := r.fileConfigurator.applyDNSConfig(config, stateManager); err != nil {
		return err
	}
	r.lastConfig, r.stateManager = config, stateManager

	// resolvd rebuilds resolv.conf after every write and orders nameservers by
	// its own proposals, so the repair watcher would fight it one rewrite per
	// second whenever the proposal is not in place. resolvd restores the file
	// after outside writes itself, so the watcher only stays on without it.
	r.watcherOff = false
	if resolvdRunning() {
		r.fileConfigurator.repair.stopWatchFileChanges()
		r.watcherOff = true
	}

	r.startReconciler()
	r.proposeWithRetry(config.ServerIP)
	return nil
}

// startReconciler launches the resolvd lifecycle watch once. The caller holds mu.
func (r *resolvdConfigurator) startReconciler() {
	if r.reconcileStop != nil {
		return
	}
	stop, done := make(chan struct{}), make(chan struct{})
	r.reconcileStop, r.reconcileDone = stop, done
	go r.reconcileLoop(stop, done)
}

// reconcileLoop hands the resolv.conf watcher back and forth as resolvd stops
// or starts after the apply: without resolvd nothing restores the file after a
// clobber, and with it the watcher would fight its rebuilds. A config change
// does not reach here since the server skips re-applies on an unchanged hash.
func (r *resolvdConfigurator) reconcileLoop(stop, done chan struct{}) {
	defer close(done)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			r.reconcile()
		}
	}
}

func (r *resolvdConfigurator) reconcile() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.reconcileStop == nil {
		return
	}

	running := resolvdRunning()
	switch {
	case running && !r.watcherOff:
		r.fileConfigurator.repair.stopWatchFileChanges()
		r.watcherOff = true
		r.proposeWithRetry(r.lastConfig.ServerIP)
	case !running && r.watcherOff:
		// The re-apply rewrites the file and restarts the watcher.
		if err := r.fileConfigurator.applyDNSConfig(r.lastConfig, r.stateManager); err != nil {
			log.Warnf("failed to reapply dns config after resolvd stopped: %v", err)
			return
		}
		r.watcherOff = false
	}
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
	r.mu.Lock()
	stop, done := r.reconcileStop, r.reconcileDone
	r.reconcileStop, r.reconcileDone = nil, nil
	r.mu.Unlock()
	if stop != nil {
		close(stop)
		<-done
	}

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
