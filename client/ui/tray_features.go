//go:build !android && !ios && !freebsd && !js

package main

import (
	"context"
	"time"

	log "github.com/sirupsen/logrus"
)

const restrictionsRefreshTimeout = 10 * time.Second

// refreshRestrictions re-reads the operator-disabled UI flags and re-gates the
// menu. Must run on every config_changed event: the daemon re-applies its MDM
// policy on each engine spawn.
func (t *Tray) refreshRestrictions() {
	t.refreshMu.Lock()
	defer t.refreshMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), restrictionsRefreshTimeout)
	defer cancel()

	r, err := t.svc.Settings.GetRestrictions(ctx)
	if err != nil {
		log.Debugf("get restrictions: %v", err)
		return
	}
	clientRoutesDisabled, routesErr := t.svc.Settings.ClientRoutesDisabled(ctx)
	if routesErr != nil {
		log.Debugf("get client routes state: %v", routesErr)
	}
	t.featureMu.Lock()
	if routesErr != nil {
		clientRoutesDisabled = t.clientRoutesDisabled
	}
	prevEffective := t.effectiveClientRoutesDisabledLocked()
	changed := t.disableProfiles != r.Features.DisableProfiles ||
		t.disableNetworks != r.Features.DisableNetworks ||
		t.lockNetworks != r.Features.LockNetworks
	t.disableProfiles = r.Features.DisableProfiles
	t.disableNetworks = r.Features.DisableNetworks
	t.lockNetworks = r.Features.LockNetworks
	t.clientRoutesDisabled = clientRoutesDisabled
	changed = changed || prevEffective != t.effectiveClientRoutesDisabledLocked()
	t.featureMu.Unlock()
	// relayoutMenu rebuilds the whole tree, so skip the no-op refresh (common case).
	if changed {
		t.relayoutMenu()
	}
}

// featuresDisabled returns the cached flags under featureMu. networks reports
// that the networks are hidden, which lockNetworks overrides.
func (t *Tray) featuresDisabled() (profiles, networks, clientRoutes bool) {
	t.featureMu.Lock()
	defer t.featureMu.Unlock()
	return t.disableProfiles, t.disableNetworks && !t.lockNetworks, t.effectiveClientRoutesDisabledLocked()
}

// networkSelectionLocked reports whether no exit node row may change the selection.
func (t *Tray) networkSelectionLocked() bool {
	t.featureMu.Lock()
	defer t.featureMu.Unlock()
	return t.disableNetworks || t.lockNetworks || t.effectiveClientRoutesDisabledLocked()
}

func (t *Tray) applyRunningClientRoutes(running *bool) bool {
	t.featureMu.Lock()
	defer t.featureMu.Unlock()
	prev := t.effectiveClientRoutesDisabledLocked()
	t.runningClientRoutesDisabled = running
	return prev != t.effectiveClientRoutesDisabledLocked()
}

func (t *Tray) effectiveClientRoutesDisabledLocked() bool {
	if t.runningClientRoutesDisabled != nil {
		return *t.runningClientRoutesDisabled
	}
	return t.clientRoutesDisabled
}
