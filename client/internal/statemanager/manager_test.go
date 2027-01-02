package statemanager

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testState struct {
	Value string `json:"value"`
}

func (s *testState) Name() string { return "test_state" }

func TestInMemoryManagerNeverTouchesDisk(t *testing.T) {
	// Run from an empty directory, so a write to a relative or empty path
	// would leave a file behind here.
	dir := t.TempDir()
	t.Chdir(dir)

	m := NewInMemory()
	m.RegisterState(&testState{})
	require.NoError(t, m.UpdateState(&testState{Value: "kept"}))
	require.NoError(t, m.PersistState(context.Background()), "persisting in memory must succeed")

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries, "an in-memory manager must not write a state file")

	assert.Equal(t, &testState{Value: "kept"}, m.GetState(&testState{}), "the state must still be held in memory")
	assert.NoError(t, m.LoadState(&testState{}), "loading with nothing on disk must succeed")

	names, err := m.GetSavedStateNames()
	require.NoError(t, err)
	assert.Empty(t, names, "an in-memory manager has no saved states")
}

// An empty path is a misconfiguration rather than a request for memory: the
// in-memory manager has its own constructor, so a path that resolved to
// nothing must surface instead of silently discarding every write.
func TestManagerWithoutAPathFailsToPersist(t *testing.T) {
	m := New("")
	m.RegisterState(&testState{})
	require.NoError(t, m.UpdateState(&testState{Value: "kept"}))

	assert.Error(t, m.PersistState(context.Background()),
		"an empty path must report that it cannot persist, not quietly drop the state")
}

func TestManagerPersistsToItsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")

	m := New(path)
	m.RegisterState(&testState{})
	require.NoError(t, m.UpdateState(&testState{Value: "kept"}))
	require.NoError(t, m.PersistState(context.Background()))

	names, err := New(path).GetSavedStateNames()
	require.NoError(t, err)
	assert.Equal(t, []string{"test_state"}, names, "a manager with a path must write its state there")
}

// retainingState keeps part of itself from Cleanup by reporting
// ErrStateRetained, and records what Cleanup left.
type retainingState struct {
	Live  []string `json:"live,omitempty"`
	Stale []string `json:"stale,omitempty"`
}

func (s *retainingState) Name() string { return "retaining_state" }

func (s *retainingState) Cleanup() error {
	s.Stale = nil
	if len(s.Live) > 0 {
		return Retained("it is live")
	}
	return nil
}

// A state that is still in use is kept as Cleanup left it, written back to the
// file, and not reported as a failed cleanup.
func TestPerformCleanupKeepsRetainedState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"retaining_state":{"live":["a"],"stale":["b"]}}`), 0o600))

	m := New(path)
	m.RegisterState(&retainingState{})
	require.NoError(t, m.PerformCleanup(), "a retained state is not a cleanup failure")
	require.NoError(t, m.PersistState(context.Background()))

	reloaded := New(path)
	reloaded.RegisterState(&retainingState{})
	require.NoError(t, reloaded.LoadState(&retainingState{}))
	assert.Equal(t, &retainingState{Live: []string{"a"}}, reloaded.GetState(&retainingState{}),
		"the part in use must be kept and the cleaned part dropped")
}

// otherState is a second registered state, standing in for DNS or firewall
// records that sit next to the one being cleaned.
type otherState struct {
	Value string `json:"value"`
}

func (s *otherState) Name() string { return "other_state" }

// Cleaning or deleting one state by name rewrites the file. The other saved
// states, registered or not, must come back as they were rather than as null.
func TestSingleStateOperationsKeepTheOtherStates(t *testing.T) {
	const saved = `{"retaining_state":{"stale":["b"]},"other_state":{"value":"dns"},"unregistered":{"x":1}}`
	for name, op := range map[string]func(*Manager) error{
		"cleanup": func(m *Manager) error { return m.CleanupStateByName("retaining_state") },
		"delete":  func(m *Manager) error { return m.DeleteStateByName("retaining_state") },
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			require.NoError(t, os.WriteFile(path, []byte(saved), 0o600))

			m := New(path)
			m.RegisterState(&retainingState{})
			m.RegisterState(&otherState{})
			require.NoError(t, op(m))
			require.NoError(t, m.PersistState(context.Background()))

			reloaded := New(path)
			reloaded.RegisterState(&otherState{})
			require.NoError(t, reloaded.LoadState(&otherState{}))
			assert.Equal(t, &otherState{Value: "dns"}, reloaded.GetState(&otherState{}),
				"a registered state next to the cleaned one must survive")
			names, err := reloaded.GetSavedStateNames()
			require.NoError(t, err)
			assert.ElementsMatch(t, []string{"other_state", "unregistered"}, names,
				"only the cleaned state may be dropped")
		})
	}
}

// Cleaning a state by name that is still in use tells the caller it was kept,
// rather than reporting it cleaned, and leaves it in the file.
func TestCleanupStateByNameReportsARetainedState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"retaining_state":{"live":["a"]}}`), 0o600))

	m := New(path)
	m.RegisterState(&retainingState{})
	err := m.CleanupStateByName("retaining_state")
	require.ErrorIs(t, err, ErrStateRetained, "a kept state must be reported as kept")
	assert.EqualError(t, err, "kept because it is live", "the reason must reach the caller")
	require.NoError(t, m.PersistState(context.Background()))

	names, err := New(path).GetSavedStateNames()
	require.NoError(t, err)
	assert.Equal(t, []string{"retaining_state"}, names, "a kept state must stay in the file")
}

// Deleting one state and then acting on another before persisting must not
// bring the deleted state back from the file.
func TestDeletedStateStaysDeletedAcrossSingleStateOperations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"retaining_state":{"stale":["b"]},"other_state":{"value":"dns"}}`), 0o600))

	m := New(path)
	m.RegisterState(&retainingState{})
	m.RegisterState(&otherState{})
	require.NoError(t, m.DeleteStateByName("other_state"))
	require.NoError(t, m.CleanupStateByName("retaining_state"))
	require.NoError(t, m.PersistState(context.Background()))

	names, err := New(path).GetSavedStateNames()
	require.NoError(t, err)
	assert.Empty(t, names, "the deleted state must not be written back")
}

// failingState drops its done part in Cleanup and then fails, as a cleanup
// that got part way does.
type failingState struct {
	Done  []string `json:"done,omitempty"`
	Stale []string `json:"stale,omitempty"`
}

func (s *failingState) Name() string { return "failing_state" }

func (s *failingState) Cleanup() error {
	s.Done = nil
	return errors.New("could not stop the rest")
}

// A cleanup that fails part way keeps the state, reduced by what it did get
// done, rather than the state as it was before.
func TestFailedCleanupKeepsTheReducedState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"failing_state":{"done":["a"],"stale":["b"]}}`), 0o600))

	m := New(path)
	m.RegisterState(&failingState{})
	require.Error(t, m.PerformCleanup(), "the failure is reported")
	require.NoError(t, m.PersistState(context.Background()))

	reloaded := New(path)
	reloaded.RegisterState(&failingState{})
	require.NoError(t, reloaded.LoadState(&failingState{}))
	assert.Equal(t, &failingState{Stale: []string{"b"}}, reloaded.GetState(&failingState{}),
		"the part already cleaned must not come back")
}

// A record that cannot be decoded is written back as it was when another
// state's cleanup fails and the reduced state is saved.
func TestFailedCleanupKeepsAnUndecodableRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	const corrupt = `{"value":["not","a","string"]}`
	require.NoError(t, os.WriteFile(path,
		[]byte(`{"failing_state":{"done":["a"],"stale":["b"]},"test_state":`+corrupt+`}`), 0o600))

	m := New(path)
	m.RegisterState(&failingState{})
	m.RegisterState(&testState{})
	require.Error(t, m.PerformCleanup())
	require.NoError(t, m.PersistState(context.Background()))

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(data), `"test_state":`+corrupt, "the undecodable record must survive")
}
