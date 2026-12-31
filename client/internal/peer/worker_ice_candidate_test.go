package peer

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/netbirdio/ice/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	icemaker "github.com/netbirdio/netbird/client/internal/peer/ice"
	"github.com/netbirdio/netbird/client/internal/peer/worker"
)

// TestWorkerICE_CandidateBeforeAgentIsKept covers the ordering where the remote's
// candidates are delivered while our answer is still being signalled, so they reach
// the worker before the offer that creates the agent does.
func TestWorkerICE_CandidateBeforeAgentIsKept(t *testing.T) {
	w := newTestWorkerICE(t)
	t.Cleanup(w.Close)
	w.dialFunc = parkDial

	offer := candidateTestOffer("remote-session")
	w.OnRemoteCandidate(hostCandidate(t, "192.0.2.10"), nil, time.Now())
	w.OnNewOffer(offer)
	require.True(t, w.InProgress(), "the offer must start ICE")

	requireRemoteCandidate(t, currentAgent(w), "192.0.2.10")
}

func hostCandidate(t *testing.T, address string) ice.Candidate {
	t.Helper()
	candidate, err := ice.NewCandidateHost(&ice.CandidateHostConfig{
		Network:   "udp",
		Address:   address,
		Port:      51820,
		Component: ice.ComponentRTP,
	})
	require.NoError(t, err, "candidate setup must succeed")
	return candidate
}

// candidateTestOffer returns an offer that arrives now, so only candidates delivered
// after this call belong to it.
func candidateTestOffer(session string) *OfferAnswer {
	remoteSession := ICESessionID(session)
	return &OfferAnswer{
		IceCredentials: IceCredentials{UFrag: "remoteufrag", Pwd: "remote-password-long-enough"},
		SessionID:      &remoteSession,
		received:       time.Now(),
	}
}

func currentAgent(w *WorkerICE) *icemaker.ThreadSafeAgent {
	w.muxAgent.Lock()
	defer w.muxAgent.Unlock()
	return w.agent
}

func requireRemoteCandidate(t *testing.T, agent *icemaker.ThreadSafeAgent, address string) {
	t.Helper()
	require.Eventually(t, func() bool {
		remote, err := agent.GetRemoteCandidates()
		if err != nil {
			return false
		}
		return slices.ContainsFunc(remote, func(c ice.Candidate) bool { return c.Address() == address })
	}, 2*time.Second, 20*time.Millisecond, "the candidate must reach the agent")
}

// TestWorkerICE_CandidateBeforeRenegotiationReachesNewAgent covers a restarted remote
// whose candidates are delivered while the old agent is still in place.
func TestWorkerICE_CandidateBeforeRenegotiationReachesNewAgent(t *testing.T) {
	w := newTestWorkerICE(t)
	t.Cleanup(w.Close)
	w.dialFunc = parkDial

	w.OnNewOffer(candidateTestOffer("remote-first"))
	restarted := candidateTestOffer("remote-restarted")
	w.OnRemoteCandidate(hostCandidate(t, "192.0.2.20"), nil, time.Now())
	w.OnNewOffer(restarted)

	requireRemoteCandidate(t, currentAgent(w), "192.0.2.20")
}

// TestWorkerICE_CandidatesSurviveAgentClose covers a local teardown of the agent, on
// a connection that stays open, after the restarted remote has sent its candidates.
func TestWorkerICE_CandidatesSurviveAgentClose(t *testing.T) {
	w := newTestWorkerICE(t)
	t.Cleanup(w.Close)
	w.dialFunc = parkDial

	w.OnNewOffer(candidateTestOffer("remote-first"))
	restarted := candidateTestOffer("remote-restarted")
	w.OnRemoteCandidate(hostCandidate(t, "192.0.2.30"), nil, time.Now())
	w.Close()
	w.OnNewOffer(restarted)

	requireRemoteCandidate(t, currentAgent(w), "192.0.2.30")
}

// TestWorkerICE_CandidateOutlivesSlowSignalling ages the offer and the candidate that
// followed it by the time an answer can take to send when the first attempts time out.
func TestWorkerICE_CandidateOutlivesSlowSignalling(t *testing.T) {
	w := newTestWorkerICE(t)
	t.Cleanup(w.Close)
	w.dialFunc = parkDial

	offer := candidateTestOffer("remote-session")
	offer.received = time.Now().Add(-46 * time.Second)
	w.OnRemoteCandidate(hostCandidate(t, "192.0.2.50"), nil, time.Now().Add(-45*time.Second))
	w.OnNewOffer(offer)

	requireRemoteCandidate(t, currentAgent(w), "192.0.2.50")
}

// TestWorkerICE_CandidateOfPreviousNegotiationIsNotReplayed covers a retry shortly
// after a failed attempt. The candidate of that attempt would use up its checks before
// the remote is ready, and the agent ignores the copy the remote signals again.
// Candidates are delivered on their own goroutine, so an old one can also be delivered
// after the new offer has arrived.
func TestWorkerICE_CandidateOfPreviousNegotiationIsNotReplayed(t *testing.T) {
	w := newTestWorkerICE(t)
	t.Cleanup(w.Close)
	w.dialFunc = parkDial

	w.OnNewOffer(candidateTestOffer("remote-first"))
	retry := candidateTestOffer("remote-retry")
	retry.received = time.Now()
	beforeRetry := retry.received.Add(-time.Second)
	w.OnRemoteCandidate(hostCandidate(t, "192.0.2.70"), nil, beforeRetry)
	w.OnRemoteCandidate(hostCandidate(t, "192.0.2.71"), nil, retry.received.Add(time.Second))
	w.OnRemoteCandidate(hostCandidate(t, "192.0.2.72"), nil, beforeRetry)
	w.OnNewOffer(retry)

	agent := currentAgent(w)
	requireRemoteCandidate(t, agent, "192.0.2.71")
	require.Never(t, func() bool {
		remote, err := agent.GetRemoteCandidates()
		return err != nil || slices.ContainsFunc(remote, func(c ice.Candidate) bool { return c.Address() == "192.0.2.70" || c.Address() == "192.0.2.72" })
	}, 200*time.Millisecond, 20*time.Millisecond, "a candidate older than the offer must not be replayed")
}

// TestHandshaker_StampsArrival checks that an offer and an answer carry the time they
// arrived, which decides the candidates replayed into the agent they create.
func TestHandshaker_StampsArrival(t *testing.T) {
	h := &Handshaker{
		remoteOffersCh: make(chan OfferAnswer, 1),
		remoteAnswerCh: make(chan OfferAnswer, 1),
	}

	before := time.Now()
	h.OnRemoteOffer(OfferAnswer{})
	h.OnRemoteAnswer(OfferAnswer{})
	after := time.Now()

	for name, msg := range map[string]OfferAnswer{"offer": <-h.remoteOffersCh, "answer": <-h.remoteAnswerCh} {
		assert.False(t, msg.received.Before(before) || msg.received.After(after), "the %s must carry its arrival time", name)
	}
}

func TestWorkerICE_HeldCandidatesAreBounded(t *testing.T) {
	w := newTestWorkerICE(t)
	t.Cleanup(w.Close)

	for range maxRecentCandidates + 5 {
		w.OnRemoteCandidate(hostCandidate(t, "192.0.2.40"), nil, time.Now())
	}

	w.muxAgent.Lock()
	defer w.muxAgent.Unlock()
	assert.Len(t, w.recentCandidates, maxRecentCandidates, "held candidates must be capped")
}

func TestConn_Close_DropsHeldCandidates(t *testing.T) {
	var disconnected []string
	conn := newWGTimeoutTestConn(true, &disconnected)
	conn.config.WgConfig.WgInterface = &stubWGIface{}
	conn.endpointUpdater = NewEndpointUpdater(conn.Log, conn.config.WgConfig, false)
	conn.workerRelay = &WorkerRelay{}
	conn.workerICE = newTestWorkerICE(t)
	conn.ctx, conn.ctxCancel = context.WithCancel(context.Background())
	conn.workerICE.ctx = conn.ctx
	conn.opened = true
	conn.statusICE = worker.NewAtomicStatus()
	conn.statusRelay = worker.NewAtomicStatus()
	conn.statusRecorder = NewRecorder("https://mgm")
	conn.workerICE.OnRemoteCandidate(hostCandidate(t, "192.0.2.60"), nil, time.Now())

	conn.Close(false)
	// Candidates are delivered on their own goroutine, so one can still arrive late.
	conn.workerICE.OnRemoteCandidate(hostCandidate(t, "192.0.2.61"), nil, time.Now())

	conn.workerICE.muxAgent.Lock()
	defer conn.workerICE.muxAgent.Unlock()
	assert.Empty(t, conn.workerICE.recentCandidates, "a closed connection must release its candidates")
}

// TestHandshaker_UnreadMessagesOfOneSessionKeepFirstArrival covers a remote that sends
// its offer again, or an offer next to its answer, while an earlier message of the same
// session is still unread. The candidates it signalled in between belong to that session.
func TestHandshaker_UnreadMessagesOfOneSessionKeepFirstArrival(t *testing.T) {
	first, second := ICESessionID("first"), ICESessionID("second")

	tests := []struct {
		name      string
		deliver   func(h *Handshaker, between func())
		wantFirst bool
	}{
		{
			name: "offer sent again",
			deliver: func(h *Handshaker, between func()) {
				h.OnRemoteOffer(OfferAnswer{SessionID: &first})
				between()
				h.OnRemoteOffer(OfferAnswer{SessionID: &first})
			},
			wantFirst: true,
		},
		{
			name: "offer after an answer",
			deliver: func(h *Handshaker, between func()) {
				h.OnRemoteAnswer(OfferAnswer{SessionID: &first})
				between()
				h.OnRemoteOffer(OfferAnswer{SessionID: &first})
			},
			wantFirst: true,
		},
		{
			name: "offer of a new session",
			deliver: func(h *Handshaker, between func()) {
				h.OnRemoteOffer(OfferAnswer{SessionID: &first})
				between()
				h.OnRemoteOffer(OfferAnswer{SessionID: &second})
			},
		},
		{
			name: "offer after the earlier one was read",
			deliver: func(h *Handshaker, between func()) {
				h.OnRemoteOffer(OfferAnswer{SessionID: &first})
				<-h.remoteOffersCh
				between()
				h.OnRemoteOffer(OfferAnswer{SessionID: &first})
			},
		},
		{
			name: "offer sent again after an answer of another session",
			deliver: func(h *Handshaker, between func()) {
				h.OnRemoteOffer(OfferAnswer{SessionID: &first})
				between()
				h.OnRemoteAnswer(OfferAnswer{SessionID: &second})
				h.OnRemoteOffer(OfferAnswer{SessionID: &first})
			},
			wantFirst: true,
		},
		{
			name: "offer after its answer was read while another session is unread",
			deliver: func(h *Handshaker, between func()) {
				h.OnRemoteOffer(OfferAnswer{SessionID: &first})
				h.OnRemoteAnswer(OfferAnswer{SessionID: &second})
				<-h.remoteAnswerCh
				between()
				h.OnRemoteOffer(OfferAnswer{SessionID: &second})
			},
		},
		{
			name: "remote without session IDs",
			deliver: func(h *Handshaker, between func()) {
				h.OnRemoteOffer(OfferAnswer{})
				between()
				h.OnRemoteOffer(OfferAnswer{})
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newTestHandshaker(t)
			var candidateArrival time.Time
			tt.deliver(h, func() {
				// Keep the arrivals apart on platforms with a coarse clock.
				time.Sleep(50 * time.Millisecond)
				candidateArrival = time.Now()
				time.Sleep(50 * time.Millisecond)
			})

			offer := <-h.remoteOffersCh
			assert.Equal(t, tt.wantFirst, offer.received.Before(candidateArrival), "the offer must carry the arrival that decides whether the candidate is replayed")
		})
	}
}
