package peer

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/netbirdio/ice/v4"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/internal/peer/conntype"
	icemaker "github.com/netbirdio/netbird/client/internal/peer/ice"
	relayClient "github.com/netbirdio/netbird/shared/relay/client"
)

// isLoopbackInterface keeps gathering off the host's other interfaces, whose
// number and reachability would otherwise decide how long connecting takes.
func isLoopbackInterface(name string) bool {
	iface, err := net.InterfaceByName(name)
	return err == nil && iface.Flags&net.FlagLoopback != 0
}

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
			InterfaceFilter: isLoopbackInterface,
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

// A remote that keeps answering must be left alone for the whole window, and
// the probe must end by itself once the window is over.
func TestWorkerICE_ConfirmPathAlive_KeepsAnsweringPath(t *testing.T) {
	w, agentA, _ := newConnectedAgents(t)

	done := make(chan struct{})
	go func() {
		defer close(done)
		w.ConfirmPathAlive("test")
	}()

	select {
	case <-done:
	case <-time.After(iceSuspectWindow + 3*time.Second):
		t.Fatal("probe must end when its window is over")
	}
	assert.Same(t, agentA, w.currentAgent(), "an answering path must keep its agent for the whole window")
}

// A probe that is already running absorbs further hints and extends its window.
func TestWorkerICE_ConfirmPathAlive_SecondCallReturnsAtOnce(t *testing.T) {
	w, agentA, _ := newConnectedAgents(t)

	w.probeMu.Lock()
	w.probeAgent = agentA
	w.probeDeadline = time.Time{}
	w.probeMu.Unlock()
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
	w.probeMu.Lock()
	defer w.probeMu.Unlock()
	assert.Same(t, agentA, w.probeAgent, "the running probe must keep its claim")
	assert.True(t, w.probeDeadline.After(time.Now()),
		"a later hint must push the running probe's deadline into the future")
}

// Without an agent there is nothing to probe.
func TestWorkerICE_ConfirmPathAlive_NoAgent(t *testing.T) {
	w := newTestWorkerICE(t)

	w.ConfirmPathAlive("test")

	w.probeMu.Lock()
	defer w.probeMu.Unlock()
	assert.Nil(t, w.probeAgent, "nothing must be claimed when there is nothing to probe")
}

// A probe left over from a replaced agent must not absorb a hint for the new one.
func TestWorkerICE_ConfirmPathAlive_HintForNewAgentStartsProbe(t *testing.T) {
	w, _, agentB := newConnectedAgents(t)

	w.probeMu.Lock()
	w.probeAgent = &icemaker.ThreadSafeAgent{}
	w.probeMu.Unlock()
	require.NoError(t, agentB.Close(), "remote goes away")

	w.ConfirmPathAlive("test")

	assert.Nil(t, w.currentAgent(), "the current agent must be probed despite the older claim")
}

// A remote that shuts down can report a relay connection that is already
// superseded, so that report has to probe the ICE path too. On a relayed peer
// there is no ICE path to probe, and losing our own relay says nothing about the
// remote.
func TestConn_RelayDisconnectProbesActiveICEPath(t *testing.T) {
	for _, tc := range []struct {
		name     string
		priority conntype.ConnPriority
		cause    error
		closed   bool
	}{
		{name: "ICE active", priority: conntype.ICEP2P, cause: relayClient.ErrPeerDisconnected, closed: true},
		{name: "relay active", priority: conntype.Relay, cause: relayClient.ErrPeerDisconnected, closed: false},
		{name: "own relay lost", priority: conntype.ICEP2P, cause: relayClient.ErrServerDisconnected, closed: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, agentA, agentB := newConnectedAgents(t)
			require.NoError(t, agentB.Close(), "remote goes away")

			conn := &Conn{
				Log:                 log.WithField("test", t.Name()),
				ctx:                 context.Background(),
				workerICE:           w,
				currentConnPriority: tc.priority,
			}
			conn.handleRelayClosed(&relayClient.Conn{}, tc.cause)

			if !tc.closed {
				assert.Never(t, func() bool { return w.currentAgent() != agentA },
					2*iceProbeSilence, 50*time.Millisecond, "the ICE agent must be kept")
				return
			}
			assert.Eventually(t, func() bool { return w.currentAgent() == nil },
				iceProbeSilence+3*time.Second, 50*time.Millisecond, "the silent ICE path must be closed")
		})
	}
}
