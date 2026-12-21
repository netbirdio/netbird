// Package signalsession runs the Signal message version 2 session between this peer
// and every remote peer that also speaks it. The two peers agree a session with a
// HELLO exchange, each drawing a random nonce, and every body after that carries both
// nonces and a sequence number inside its encryption. A body that does not fit the
// session, or repeats a sequence number, is dropped before the engine sees it, so
// whoever controls Signal delivery can neither replay nor reflect one.
package signalsession

import (
	"crypto/rand"
	"encoding/binary"
	"time"

	sProto "github.com/netbirdio/netbird/shared/signal/proto"
)

// proposalInterval spaces the HELLOs proposing a session to one peer, so bodies
// replayed outside the session cannot make this peer flood Signal or rekey without
// pause. Confirmations are not limited: they only answer this peer's own proposal.
const proposalInterval = time.Second

// verdict is what the receive rules decide for a body.
type verdict int

const (
	// drop discards the body.
	drop verdict = iota
	// deliver hands the body to the engine.
	deliver
)

// peerSession is the session state with one remote peer. A zero nonce means none.
type peerSession struct {
	// mine and theirs are the nonces of the agreed session.
	mine   uint64
	theirs uint64
	// pending is the nonce this side proposed for the next session, kept until the
	// remote peer echoes it.
	pending uint64
	// sendSeq is the last sequence number sent, recvSeq the last one accepted.
	sendSeq uint64
	recvSeq uint64
	// waiting is the freshest OFFER sent while there was no session, sent once one is
	// agreed. A newer OFFER replaces it, so the peer never gets a stale one.
	waiting *sProto.Message
	// lastReply and lastOpen are when this side last answered a body outside the
	// session with a proposal, and last proposed one to send a message.
	lastReply time.Time
	lastOpen  time.Time
}

// allow reports whether a proposal last sent at *last may go again at now, and
// records it when it may.
func allow(last *time.Time, now time.Time) bool {
	if !last.IsZero() && now.Sub(*last) < proposalInterval {
		return false
	}
	*last = now
	return true
}

// established reports whether the two peers agreed a session.
func (s *peerSession) established() bool {
	return s.mine != 0
}

// stamp puts the session nonces and the next sequence number on body. It reports
// false when there is no session to send in.
func (s *peerSession) stamp(body *sProto.Body) bool {
	if !s.established() {
		return false
	}
	s.sendSeq++
	body.SessionNonce = ptr(s.mine)
	body.EchoNonce = ptr(s.theirs)
	body.Seq = ptr(s.sendSeq)
	return true
}

// propose returns the nonce this side proposes for a new session, drawing one when
// none is pending, so repeated HELLOs keep proposing the same session.
func (s *peerSession) propose(newNonce func() uint64) uint64 {
	if s.pending == 0 {
		s.pending = newNonce()
	}
	return s.pending
}

// receive applies the session rules to body and returns the verdict, plus the HELLO
// to answer with, or nil:
//  1. A body echoing the pending nonce switches to the new session. A HELLO is then
//     confirmed with an empty HELLO in that session; any other body is also checked
//     as rule 2 would.
//  2. A body in the current session is delivered when its sequence number is above
//     the last one accepted. A HELLO in it confirms what is already agreed.
//  3. Anything else is dropped and answered with a HELLO proposing a new session to
//     the nonce the body carried.
//
// Each side switches only on its own rule 1.
func (s *peerSession) receive(body *sProto.Body, newNonce func() uint64) (verdict, *sProto.Body) {
	their, echo := body.GetSessionNonce(), body.GetEchoNonce()
	isHello := body.GetType() == sProto.Body_HELLO

	if s.pending != 0 && echo == s.pending && their != 0 {
		s.mine, s.theirs, s.pending = s.pending, their, 0
		s.sendSeq, s.recvSeq = 0, 0
		if isHello {
			return drop, hello(s.mine, s.theirs)
		}
		return s.acceptSeq(body.GetSeq()), nil
	}

	if s.established() && echo == s.mine && their == s.theirs {
		if isHello {
			return drop, nil
		}
		return s.acceptSeq(body.GetSeq()), nil
	}

	return drop, hello(s.propose(newNonce), their)
}

// acceptSeq delivers a sequence number above the last one accepted, and drops a
// repeated or older one.
func (s *peerSession) acceptSeq(seq uint64) verdict {
	if seq <= s.recvSeq {
		return drop
	}
	s.recvSeq = seq
	return deliver
}

// hello builds a HELLO body proposing or confirming the session mine to theirs.
func hello(mine, theirs uint64) *sProto.Body {
	return &sProto.Body{
		Type:         sProto.Body_HELLO,
		SessionNonce: ptr(mine),
		EchoNonce:    ptr(theirs),
	}
}

// randomNonce draws a non-zero session nonce.
func randomNonce() uint64 {
	var b [8]byte
	for {
		// crypto/rand.Read never returns an error since Go 1.24.
		_, _ = rand.Read(b[:])
		if n := binary.BigEndian.Uint64(b[:]); n != 0 {
			return n
		}
	}
}

func ptr(v uint64) *uint64 {
	return &v
}
