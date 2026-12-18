package peer

import (
	"context"
	"testing"
	"time"

	"github.com/netbirdio/ice/v4"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	icemaker "github.com/netbirdio/netbird/client/internal/peer/ice"
)

// newConnectedAgents returns two real ICE agents with a selected host pair
// between them, plus a worker that owns the first one.
func newConnectedAgents(t *testing.T) (*WorkerICE, *icemaker.ThreadSafeAgent, *icemaker.ThreadSafeAgent) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	stunTurn := &icemaker.StunTurn{}
	stunTurn.Store(nil)
	// Loopback candidates keep the test independent of the host's interfaces.
	newAgent := func(ufrag, pwd string) *icemaker.ThreadSafeAgent {
		agent, err := ice.NewAgent(&ice.AgentConfig{
			NetworkTypes:    []ice.NetworkType{ice.NetworkTypeUDP4},
			CandidateTypes:  []ice.CandidateType{ice.CandidateTypeHost},
			IncludeLoopback: true,
			LocalUfrag:      ufrag,
			LocalPwd:        pwd,
		})
		require.NoError(t, err, "ICE agent must be created")
		return &icemaker.ThreadSafeAgent{Agent: agent}
	}

	ufragA, pwdA, err := icemaker.GenerateICECredentials()
	require.NoError(t, err, "credentials for agent A")
	ufragB, pwdB, err := icemaker.GenerateICECredentials()
	require.NoError(t, err, "credentials for agent B")

	agentA := newAgent(ufragA, pwdA)
	agentB := newAgent(ufragB, pwdB)
	t.Cleanup(func() {
		_ = agentA.Close()
		_ = agentB.Close()
	})

	exchange := func(from, to *icemaker.ThreadSafeAgent) {
		require.NoError(t, from.OnCandidate(func(c ice.Candidate) {
			if c == nil {
				return
			}
			remote, err := ice.UnmarshalCandidate(c.Marshal())
			if err != nil {
				return
			}
			_ = to.AddRemoteCandidate(remote)
		}), "candidate hook")
	}
	exchange(agentA, agentB)
	exchange(agentB, agentA)
	require.NoError(t, agentA.GatherCandidates(), "gather A")
	require.NoError(t, agentB.GatherCandidates(), "gather B")

	dialCtx, dialCancel := context.WithTimeout(ctx, 10*time.Second)
	defer dialCancel()
	errCh := make(chan error, 1)
	go func() {
		_, err := agentB.Accept(dialCtx, ufragA, pwdA)
		errCh <- err
	}()
	_, err = agentA.Dial(dialCtx, ufragB, pwdB)
	require.NoError(t, err, "agent A must connect")
	require.NoError(t, <-errCh, "agent B must accept")

	w, err := NewWorkerICE(ctx, log.WithField("test", t.Name()), connConf, nil,
		NewSignaler(stubSignalClient{}, wgtypes.Key{}), nil, nil, false)
	require.NoError(t, err, "worker setup must succeed")
	w.muxAgent.Lock()
	w.agent = agentA
	w.agentDialerCancel = func() {}
	w.muxAgent.Unlock()

	return w, agentA, agentB
}

func (w *WorkerICE) currentAgent() *icemaker.ThreadSafeAgent {
	w.muxAgent.Lock()
	defer w.muxAgent.Unlock()
	return w.agent
}

// A remote that stops answering must get its agent closed within a few probe
// intervals, long before pion's own disconnected timeout.
func TestWorkerICE_ConfirmPathAlive_ClosesSilentPath(t *testing.T) {
	w, _, agentB := newConnectedAgents(t)

	require.NoError(t, agentB.Close(), "remote goes away")

	done := make(chan struct{})
	go func() {
		defer close(done)
		w.ConfirmPathAlive("test")
	}()

	select {
	case <-done:
	case <-time.After(iceProbeSilence + 3*time.Second):
		t.Fatal("probe must give up on a silent path well before the ICE disconnected timeout")
	}
	assert.Nil(t, w.currentAgent(), "the silent path's agent must be closed and released")
}

// A remote that keeps answering must be left alone for the whole window.
func TestWorkerICE_ConfirmPathAlive_KeepsAnsweringPath(t *testing.T) {
	w, agentA, _ := newConnectedAgents(t)

	done := make(chan struct{})
	go func() {
		defer close(done)
		w.ConfirmPathAlive("test")
	}()

	select {
	case <-done:
		t.Fatal("probe must keep watching a path that answers")
	case <-time.After(iceProbeSilence + 2*time.Second):
	}
	assert.Same(t, agentA, w.currentAgent(), "an answering path must keep its agent")

	// ConfirmPathAlive stops with the worker context, installed by the helper cleanup.
	w.Close()
}

// A probe that is already running absorbs further hints.
func TestWorkerICE_ConfirmPathAlive_SecondCallReturnsAtOnce(t *testing.T) {
	w, _, _ := newConnectedAgents(t)

	w.probing.Store(true)
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.ConfirmPathAlive("test")
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("a second probe must return immediately")
	}
	assert.True(t, w.probing.Load(), "the running probe's flag must stay set")
}

// Without an agent there is nothing to probe.
func TestWorkerICE_ConfirmPathAlive_NoAgent(t *testing.T) {
	w := newTestWorkerICE(t)

	w.ConfirmPathAlive("test")

	assert.False(t, w.probing.Load(), "the flag must be released when there is nothing to probe")
}
