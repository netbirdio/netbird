package routemanager

import (
	"context"
	"maps"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/routeselector"
	"github.com/netbirdio/netbird/client/internal/statemanager"
	"github.com/netbirdio/netbird/route"
)

// saveDeselection writes a state file in which the user turned netID off, as a
// client does after a Deselect made before the administrator locked the selection.
func saveDeselection(t *testing.T, statePath string, netID route.NetID) {
	t.Helper()

	sm := statemanager.New(statePath)
	sm.RegisterState((*SelectorState)(nil))

	rs := routeselector.NewRouteSelector()
	require.NoError(t, rs.DeselectRoutes([]route.NetID{netID}, []route.NetID{netID}))
	require.NoError(t, sm.UpdateState((*SelectorState)(rs)))
	require.NoError(t, sm.PersistState(context.Background()))
}

// savedSelection reads back the selection stored in the state file, nil when there is none.
func savedSelection(t *testing.T, statePath string) *SelectorState {
	t.Helper()

	sm := statemanager.New(statePath)
	var state *SelectorState
	sm.RegisterState(state)
	require.NoError(t, sm.LoadState(state))

	saved, _ := sm.GetState(state).(*SelectorState)
	return saved
}

func TestInitSelector_SavedSelection(t *testing.T) {
	t.Run("locked selection ignores and drops the saved deselection", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		saveDeselection(t, statePath, "net1")

		m := &DefaultManager{stateManager: statemanager.New(statePath), selectionLocked: true}
		selector := m.initSelector()

		assert.True(t, selector.IsSelected("net1"),
			"a network the user turned off before the lock must follow the management default")

		require.NoError(t, m.stateManager.PersistState(context.Background()))
		assert.Nil(t, savedSelection(t, statePath),
			"the saved selection must be gone from the state file, so it does not come back on unlock")
	})

	t.Run("unlocked selection restores the saved deselection", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		saveDeselection(t, statePath, "net1")

		m := &DefaultManager{stateManager: statemanager.New(statePath)}
		selector := m.initSelector()

		assert.False(t, selector.IsSelected("net1"), "the user's saved deselection must be restored")
	})

	t.Run("unlock after a locked run starts from the management default", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		saveDeselection(t, statePath, "net1")

		locked := &DefaultManager{stateManager: statemanager.New(statePath), selectionLocked: true}
		locked.initSelector()
		require.NoError(t, locked.stateManager.PersistState(context.Background()))

		unlocked := &DefaultManager{stateManager: statemanager.New(statePath)}
		selector := unlocked.initSelector()

		assert.True(t, selector.IsSelected("net1"),
			"after the lock is lifted the dropped deselection must not come back")
	})
}

func TestUpdateRouteSelectorFromManagement_LockedFollowsAutoApply(t *testing.T) {
	// Under a lock the client never stores a user choice, so the exit node it picked
	// on an earlier network map must not count as one when Auto Apply changes.
	m := &DefaultManager{routeSelector: routeselector.NewRouteSelector(), selectionLocked: true}

	autoApplied := exitNodeRoutes("exit1", false)
	m.updateRouteSelectorFromManagement(autoApplied)
	require.True(t, m.routeSelector.IsSelected("exit1"), "auto-apply exit node should be selected")

	notAutoApplied := exitNodeRoutes("exit1", true)
	m.updateRouteSelectorFromManagement(notAutoApplied)
	assert.False(t, m.routeSelector.IsSelected("exit1"),
		"turning Auto Apply off must deselect the exit node on the next network map")
	assert.Empty(t, m.routeSelector.FilterSelectedExitNodes(notAutoApplied),
		"the exit node must not be routed once Auto Apply is off")

	m.updateRouteSelectorFromManagement(autoApplied)
	assert.True(t, m.routeSelector.IsSelected("exit1"),
		"turning Auto Apply back on must select the exit node on the next network map")
}

func TestUpdateRouteSelectorFromManagement_LockedMovesV6PairWithAutoApply(t *testing.T) {
	// The ::/0 partner of an exit node must switch together with its v4 base on the
	// same network map, or one address family keeps using the old exit choice.
	const (
		v4ID = route.NetID("exit1")
		v6ID = route.NetID("exit1-v6")
	)
	exitPair := func(skipAutoApply bool) route.HAMap {
		return route.HAMap{
			"exit1|0.0.0.0/0": {{NetID: v4ID, Network: netip.MustParsePrefix("0.0.0.0/0"), SkipAutoApply: skipAutoApply}},
			"exit1-v6|::/0":   {{NetID: v6ID, Network: netip.MustParsePrefix("::/0"), SkipAutoApply: skipAutoApply}},
		}
	}
	m := &DefaultManager{routeSelector: routeselector.NewRouteSelector(), selectionLocked: true}

	m.updateRouteSelectorFromManagement(exitPair(false))
	require.True(t, m.routeSelector.IsSelected(v4ID), "auto-apply exit node should be selected")
	require.True(t, m.routeSelector.IsSelected(v6ID), "the v6 pair should be selected with its base")

	off := exitPair(true)
	m.updateRouteSelectorFromManagement(off)
	assert.False(t, m.routeSelector.IsSelected(v6ID),
		"turning Auto Apply off must deselect the v6 pair on the same network map")
	assert.Empty(t, m.routeSelector.FilterSelectedExitNodes(off),
		"neither address family may stay routed through the exit node once Auto Apply is off")

	on := exitPair(false)
	m.updateRouteSelectorFromManagement(on)
	assert.True(t, m.routeSelector.IsSelected(v6ID),
		"turning Auto Apply back on must select the v6 pair on the same network map")
	assert.Len(t, m.routeSelector.FilterSelectedExitNodes(on), 2,
		"both address families must be routed through the exit node once Auto Apply is on")
}

func TestUpdateRouteSelectorFromManagement_LockedMovesV6PairToNewExit(t *testing.T) {
	// Auto Apply moves from exit A to exit B: both address families must leave A and
	// land on B on the same network map, never one on each exit.
	exits := func(autoApplyA, autoApplyB bool) route.HAMap {
		pair := func(id string, autoApply bool) route.HAMap {
			return route.HAMap{
				route.HAUniqueID(id + "|0.0.0.0/0"): {{NetID: route.NetID(id), Network: netip.MustParsePrefix("0.0.0.0/0"), SkipAutoApply: !autoApply}},
				route.HAUniqueID(id + "-v6|::/0"):   {{NetID: route.NetID(id + "-v6"), Network: netip.MustParsePrefix("::/0"), SkipAutoApply: !autoApply}},
			}
		}
		routes := pair("exitA", autoApplyA)
		maps.Copy(routes, pair("exitB", autoApplyB))
		return routes
	}
	m := &DefaultManager{routeSelector: routeselector.NewRouteSelector(), selectionLocked: true}

	m.updateRouteSelectorFromManagement(exits(true, false))
	require.True(t, m.routeSelector.IsSelected("exitA-v6"), "exit A's v6 pair should start selected")

	moved := exits(false, true)
	m.updateRouteSelectorFromManagement(moved)
	assert.False(t, m.routeSelector.IsSelected("exitA-v6"), "exit A's v6 pair must be deselected when Auto Apply moves to B")
	assert.True(t, m.routeSelector.IsSelected("exitB-v6"), "exit B's v6 pair must be selected when Auto Apply moves to B")

	routed := m.routeSelector.FilterSelectedExitNodes(moved)
	assert.Len(t, routed, 2, "exactly exit B's v4 and v6 routes must be routed")
	for id := range routed {
		assert.Contains(t, string(id), "exitB", "no route of exit A may stay routed after the move")
	}
}
