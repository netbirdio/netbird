package routemanager

import (
	"context"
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
