package filedrop

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"

	log "github.com/sirupsen/logrus"
)

// ErrStorage indicates the receiver could not stage payload data locally.
var ErrStorage = errors.New("storage failure")

type senderIdentity struct {
	key  PeerKey
	name string
}

// receiver implements the transfer protocol independent of any transport. Every
// operation takes the already-authenticated sender identity and returns domain
// errors for the transport to map.
type receiver struct {
	policy        *PolicyStore
	resolver      PeerResolver
	notifier      Notifier
	offers        *OfferStore
	sink          Sink
	partialMaxAge time.Duration
	idleTimeout   time.Duration
	stallTimeout  time.Duration

	needsDestination bool
}

func newReceiver(cfg ServerConfig, sink Sink, maxAge time.Duration) *receiver {
	return &receiver{
		policy:        cfg.Policy,
		resolver:      cfg.Resolver,
		notifier:      cfg.Notifier,
		offers:        NewOfferStore(cfg.OfferTTL),
		sink:          sink,
		partialMaxAge: maxAge,
		idleTimeout:   uploadIdleTimeout,
		stallTimeout:  uploadStallTimeout,
	}
}

// identify maps a source overlay address to a known peer, refusing unknown ones.
func (r *receiver) identify(addr netip.Addr) (senderIdentity, bool) {
	key, name, ok := r.resolver.ResolvePeer(addr.Unmap())
	if !ok {
		return senderIdentity{}, false
	}
	return senderIdentity{key: key, name: name}, true
}

func (r *receiver) submitOffer(sender senderIdentity, req OfferRequest) (Offer, error) {
	if err := req.Manifest.validate(); err != nil {
		return Offer{}, fmt.Errorf("%w: %s", ErrInvalidOffer, err)
	}

	mode := r.policy.Evaluate(sender.key)
	if mode == ModeOff {
		return Offer{}, ErrRefused
	}

	if r.lacksDestination(req.Manifest) {
		log.Warn("file drop offer refused: no destination folder is configured")
		return Offer{}, ErrNoDestination
	}

	if r.offers.LiveCount(sender.key) >= MaxSenderOffers {
		return Offer{}, fmt.Errorf("%w: %d offers already open", ErrRefused, MaxSenderOffers)
	}

	senderName := sender.name
	if senderName == "" {
		senderName = req.SenderName
	}

	decision := DecisionPending
	if mode == ModeAutoAccept {
		decision = DecisionAccepted
	}

	offer := r.offers.Add(sender.key, senderName, req.Manifest, decision)
	if err := r.sink.Prepare(offer.ID); err != nil {
		r.offers.Remove(offer.ID)
		log.Errorf("prepare staging for offer: %v", err)
		return Offer{}, fmt.Errorf("%w: prepare staging", ErrStorage)
	}

	r.notifyOffer(offer)

	if offer.Decision == DecisionAccepted {
		if completed, done := r.offers.Complete(offer.ID); done {
			if err := r.notifyCompleted(completed); err != nil {
				return Offer{}, err
			}
		}
	}
	return offer, nil
}

func (r *receiver) lacksDestination(m Manifest) bool {
	return r.needsDestination && m.FileCount() > 0 && r.policy.DestinationDir() == ""
}

func (r *receiver) awaitDecision(ctx context.Context, sender senderIdentity, id OfferID) (Offer, error) {
	return r.offers.Await(ctx, sender.key, id)
}

func (r *receiver) withdraw(sender senderIdentity, id OfferID) error {
	offer, ok := r.offers.Get(sender.key, id)
	if !ok {
		return ErrOfferNotFound
	}

	// A completed offer has already been handed to delivery: discarding it
	// here would take a payload the sender was told had arrived.
	if offer.State == StateCompleted {
		return fmt.Errorf("%w: offer already completed", ErrNotAccepted)
	}

	r.offers.SetState(id, StateCancelled)
	r.offers.Remove(id)
	r.sink.Remove(id)

	offer.State = StateCancelled
	r.notifyWithdrawn(offer)
	return nil
}

func (r *receiver) receivedBytes(sender senderIdentity, id OfferID, index int) (int64, bool, error) {
	complete, path, err := r.offers.fileStatus(sender.key, id, index)
	if err != nil || complete || path == "" {
		return 0, complete, err
	}

	received, err := r.sink.Received(id, index, path)
	if err != nil {
		log.Debugf("probe staged file: %v", err)
		return 0, false, fmt.Errorf("%w: read staged size", ErrStorage)
	}
	return received, false, nil
}

func (r *receiver) upload(sender senderIdentity, id OfferID, req uploadRequest, body io.Reader) error {
	offer, base, err := r.offers.beginUpload(sender.key, id, req)
	if err != nil {
		return err
	}

	received, err := r.stage(sender, offer, base, req, body)

	offer, allFiles, ok := r.offers.endUpload(id, received, err == nil)
	if !ok {
		return ErrOfferNotFound
	}

	// A withdrawn offer is an answer, not a failure: the state it moved to is
	// the one the user chose, and the partial file is already gone.
	if errors.Is(err, ErrNotAccepted) || errors.Is(err, ErrInvalidOffer) {
		return err
	}

	r.notifyProgress(offer)

	if err != nil {
		return r.failUpload(offer, req.index, err)
	}

	if !allFiles {
		return nil
	}
	return r.complete(offer)
}

func (r *receiver) failUpload(offer Offer, index int, err error) error {
	r.offers.SetState(offer.ID, StateFailed)
	r.notifyFailed(offer, err)
	log.Warnf("file drop receive %s from %s: stage file %d: %v", offer.ID, offer.SenderName, index, err)

	if !errors.Is(err, ErrDelivery) {
		return fmt.Errorf("%w: stage payload", ErrStorage)
	}

	r.offers.Remove(offer.ID)
	r.sink.Remove(offer.ID)
	return ErrDelivery
}

func (r *receiver) stage(sender senderIdentity, offer Offer, base int64, req uploadRequest, body io.Reader) (int64, error) {
	if req.offset > 0 {
		staged, err := r.sink.Received(offer.ID, req.index, req.path)
		if err != nil {
			return 0, fmt.Errorf("read staged size: %w", err)
		}
		if req.offset > staged {
			return staged, fmt.Errorf("%w: offset past the staged bytes", ErrInvalidOffer)
		}
	}

	// The decision is read once, at the top, but a whole file goes into this
	// one request: a receiver that declines halfway through would otherwise be
	// streamed the rest of it, into a file it has already thrown away. The
	// policy is re-read alongside it, so blocking the sender mid-transfer stops
	// the bytes too rather than only refusing its next offer.
	watched := &acceptedReader{
		r: body,
		accepted: func() bool {
			if r.policy.Evaluate(sender.key) == ModeOff {
				return false
			}
			current, ok := r.offers.Get(sender.key, offer.ID)
			return ok && current.Decision == DecisionAccepted
		},
	}

	// Write drains the whole body before returning, so without a reader in
	// between the only progress the receiver would ever report is the finished
	// file. Reports are thinned the same way the sender thins its own.
	staged := &progressReader{
		r:     watched,
		sent:  req.offset,
		total: req.size,
		report: func(sent int64) {
			r.offers.SetProgress(offer.ID, base+sent)
			offer.Transferred = base + sent
			r.notifyProgress(offer)
		},
	}

	return r.sink.Write(offer.ID, req.index, req.path, req.offset, staged, req.size)
}

func (r *receiver) complete(offer Offer) error {
	completed, ok := r.offers.Complete(offer.ID)
	if ok {
		return r.notifyCompleted(completed)
	}

	err := fmt.Errorf("%w: received bytes do not match the announced size", ErrInvalidOffer)
	r.offers.SetState(offer.ID, StateFailed)
	r.notifyFailed(offer, err)
	return err
}

// expireOverdue reclaims offers past their decision deadline, offers whose
// sender went quiet, and stale partial files.
func (r *receiver) expireOverdue() {
	for _, offer := range r.offers.ExpireOverdue() {
		r.sink.Remove(offer.ID)
		r.notifyFailed(offer, ErrExpired)
	}
	for _, offer := range r.offers.expireIdle(r.idleTimeout) {
		r.abandon(offer, ErrStalled)
	}
	r.sink.Cleanup(r.partialMaxAge, time.Now())
}

func (r *receiver) close() {
	for _, offer := range r.offers.List() {
		r.offers.Remove(offer.ID)

		switch {
		case offer.State == StateCompleted:
		case offer.Decision == DecisionPending:
			r.sink.Remove(offer.ID)
			offer.State = StateCancelled
			r.notifyWithdrawn(offer)
		default:
			r.abandon(offer, ErrReceiverStopped)
		}
	}
}

func (r *receiver) abandon(offer Offer, reason error) {
	r.sink.Remove(offer.ID)
	if offer.State.terminal() {
		return
	}
	offer.State = StateFailed
	r.notifyFailed(offer, reason)
}

// acceptedReader stops a staged copy as soon as the offer behind it stops being
// accepted. The check runs on the same cadence as progress rather than on every
// read: it takes the offer store's lock, and a request that keeps going for one
// more chunk after a decline costs nothing.
type acceptedReader struct {
	r        io.Reader
	accepted func() bool
	last     time.Time
}

func (a *acceptedReader) Read(b []byte) (int, error) {
	now := time.Now()
	if now.Sub(a.last) >= progressInterval {
		a.last = now
		if !a.accepted() {
			return 0, ErrNotAccepted
		}
	}
	return a.r.Read(b)
}

func (r *receiver) notifyOffer(offer Offer) {
	if r.notifier != nil {
		r.notifier.OnOffer(offer)
	}
}

func (r *receiver) notifyProgress(offer Offer) {
	if r.notifier != nil {
		r.notifier.OnProgress(offer)
	}
}

func (r *receiver) notifyCompleted(offer Offer) error {
	if r.notifier == nil {
		return nil
	}
	if err := r.notifier.OnCompleted(offer); err != nil {
		log.Errorf("file drop receive %s: %v", offer.ID, err)
		r.offers.Remove(offer.ID)
		return ErrDelivery
	}
	return nil
}

func (r *receiver) notifyFailed(offer Offer, err error) {
	if r.notifier != nil {
		r.notifier.OnFailed(offer, err)
	}
}

func (r *receiver) notifyWithdrawn(offer Offer) {
	if r.notifier != nil {
		r.notifier.OnWithdrawn(offer)
	}
}
