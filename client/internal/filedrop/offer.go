package filedrop

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Offer is one incoming transfer as tracked by the receiver.
type Offer struct {
	ID          OfferID
	Sender      PeerKey
	SenderName  string
	Manifest    Manifest
	Decision    Decision
	State       State
	CreatedAt   time.Time
	ExpiresAt   time.Time
	Transferred int64
}

type uploadRequest struct {
	index  int
	path   string
	offset int64
	size   int64
}

type stagedFile struct {
	path string
	size int64
}

type uploadState struct {
	filesDone int
	bytesDone int64
	current   *stagedFile
	lastTop   string
	tops      int
	busy      bool
}

type offerEntry struct {
	offer      Offer
	decided    chan struct{}
	upload     uploadState
	lastActive time.Time
}

// OfferStore tracks incoming offers and their decisions.
type OfferStore struct {
	mu      sync.RWMutex
	offers  map[OfferID]*offerEntry
	ttl     time.Duration
	newID   func() OfferID
	nowFunc func() time.Time
}

// NewOfferStore returns an empty store using ttl as the decision deadline.
func NewOfferStore(ttl time.Duration) *OfferStore {
	if ttl <= 0 {
		ttl = DefaultOfferTTL
	}
	return &OfferStore{
		offers:  make(map[OfferID]*offerEntry),
		ttl:     ttl,
		newID:   func() OfferID { return OfferID(uuid.NewString()) },
		nowFunc: time.Now,
	}
}

// Add registers a new offer with the given initial decision and returns its snapshot.
func (s *OfferStore) Add(sender PeerKey, senderName string, manifest Manifest, decision Decision) Offer {
	now := s.nowFunc()

	entry := &offerEntry{
		offer: Offer{
			ID:         s.newID(),
			Sender:     sender,
			SenderName: senderName,
			Manifest:   manifest,
			Decision:   decision,
			State:      stateForDecision(decision),
			CreatedAt:  now,
			ExpiresAt:  now.Add(s.ttl),
		},
		decided:    make(chan struct{}),
		lastActive: now,
	}
	if decision != DecisionPending {
		close(entry.decided)
	}

	s.mu.Lock()
	s.offers[entry.offer.ID] = entry
	s.mu.Unlock()

	return entry.offer
}

// Get returns a snapshot of one offer belonging to sender.
func (s *OfferStore) Get(sender PeerKey, id OfferID) (Offer, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entry, ok := s.offers[id]
	if !ok || entry.offer.Sender != sender {
		return Offer{}, false
	}
	return entry.offer, true
}

// LiveCount reports how many of one sender's offers are still open, so a
// sender cannot keep adding to the ones already awaiting a decision.
func (s *OfferStore) LiveCount(sender PeerKey) int {
	s.mu.RLock()
	defer s.mu.RUnlock()

	n := 0
	for _, entry := range s.offers {
		if entry.offer.Sender == sender && !entry.offer.State.terminal() {
			n++
		}
	}
	return n
}

// List returns snapshots of every tracked offer.
func (s *OfferStore) List() []Offer {
	s.mu.RLock()
	defer s.mu.RUnlock()

	offers := make([]Offer, 0, len(s.offers))
	for _, entry := range s.offers {
		offers = append(offers, entry.offer)
	}
	return offers
}

// Decide records the receiver's answer; a made decision is final.
func (s *OfferStore) Decide(id OfferID, decision Decision) (Offer, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.offers[id]
	if !ok || entry.offer.Decision != DecisionPending {
		return Offer{}, false
	}

	entry.offer.Decision = decision
	entry.offer.State = stateForDecision(decision)
	if decision == DecisionAccepted && entry.offer.awaitsNoUpload() {
		entry.offer.State = StateCompleted
	}
	entry.lastActive = s.nowFunc()
	close(entry.decided)

	return entry.offer, true
}

// Revoke withdraws consent for an offer whatever it has already answered, so an
// upload in flight can be stopped. Decide only moves an offer out of Pending: a
// transfer that is already running has no way back through it.
func (s *OfferStore) Revoke(id OfferID) (Offer, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.offers[id]
	if !ok {
		return Offer{}, false
	}

	// An offer still waiting has a reader parked on its channel; one that was
	// answered has already had it closed, and closing twice would panic.
	if entry.offer.Decision == DecisionPending {
		close(entry.decided)
	}

	entry.offer.Decision = DecisionDeclined
	entry.offer.State = StateCancelled

	return entry.offer, true
}

// Await blocks until a decision, expiry, or ctx cancellation.
func (s *OfferStore) Await(ctx context.Context, sender PeerKey, id OfferID) (Offer, error) {
	s.mu.RLock()
	entry, ok := s.offers[id]
	if ok && entry.offer.Sender != sender {
		ok = false
	}
	var decided chan struct{}
	var expiresAt time.Time
	if ok {
		decided = entry.decided
		expiresAt = entry.offer.ExpiresAt
	}
	s.mu.RUnlock()

	if !ok {
		return Offer{}, ErrOfferNotFound
	}

	timer := time.NewTimer(time.Until(expiresAt))
	defer timer.Stop()

	select {
	case <-decided:
	case <-timer.C:
		s.Decide(id, DecisionExpired)
	case <-ctx.Done():
		offer, _ := s.Get(sender, id)
		return offer, ctx.Err()
	}

	offer, ok := s.Get(sender, id)
	if !ok {
		return Offer{}, ErrOfferNotFound
	}
	return offer, nil
}

// SetProgress records how many bytes of the offer are staged in all.
func (s *OfferStore) SetProgress(id OfferID, transferred int64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.offers[id]
	if !ok {
		return
	}
	entry.offer.Transferred = transferred
	if entry.offer.State == StatePending {
		entry.offer.State = StateTransferring
	}
}

// SetState overrides the transfer state, for completion and failure reporting.
func (s *OfferStore) SetState(id OfferID, state State) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if entry, ok := s.offers[id]; ok {
		entry.offer.State = state
	}
}

// Remove drops an offer from the store.
func (s *OfferStore) Remove(id OfferID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.offers, id)
}

// ExpireOverdue marks every pending offer past its deadline as expired and returns them.
func (s *OfferStore) ExpireOverdue() []Offer {
	now := s.nowFunc()

	s.mu.Lock()
	defer s.mu.Unlock()

	var expired []Offer
	for _, entry := range s.offers {
		if entry.offer.Decision != DecisionPending || now.Before(entry.offer.ExpiresAt) {
			continue
		}
		entry.offer.Decision = DecisionExpired
		entry.offer.State = StateExpired
		close(entry.decided)
		expired = append(expired, entry.offer)
	}
	return expired
}

// Complete marks an offer completed once every file reached its announced size.
func (s *OfferStore) expireIdle(idle time.Duration) []Offer {
	now := s.nowFunc()

	s.mu.Lock()
	defer s.mu.Unlock()

	var stalled []Offer
	for id, entry := range s.offers {
		if entry.offer.Decision != DecisionAccepted || entry.offer.State == StateCompleted {
			continue
		}
		if entry.upload.busy || now.Sub(entry.lastActive) < idle {
			continue
		}
		stalled = append(stalled, entry.offer)
		delete(s.offers, id)
	}
	return stalled
}

func (s *OfferStore) Complete(id OfferID) (Offer, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.offers[id]
	if !ok || entry.offer.State == StateCompleted {
		return Offer{}, false
	}

	if !entry.fullyStaged() {
		return Offer{}, false
	}

	entry.offer.State = StateCompleted
	return entry.offer, true
}

func (s *OfferStore) beginUpload(sender PeerKey, id OfferID, req uploadRequest) (Offer, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.offers[id]
	if !ok || entry.offer.Sender != sender {
		return Offer{}, 0, ErrOfferNotFound
	}
	if entry.offer.Decision != DecisionAccepted {
		return Offer{}, 0, ErrNotAccepted
	}
	if entry.upload.busy {
		return Offer{}, 0, ErrUploadBusy
	}
	if err := entry.checkUpload(req); err != nil {
		return Offer{}, 0, fmt.Errorf("%w: %s", ErrInvalidOffer, err)
	}

	entry.startFile(req)
	entry.upload.busy = true
	entry.lastActive = s.nowFunc()
	return entry.offer, entry.upload.bytesDone, nil
}

func (s *OfferStore) endUpload(id OfferID, received int64, staged bool) (Offer, bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.offers[id]
	if !ok {
		return Offer{}, false, false
	}

	up := &entry.upload
	up.busy = false
	entry.lastActive = s.nowFunc()

	current := int64(0)
	if cur := up.current; cur != nil {
		if staged && received >= cur.size {
			up.filesDone++
			up.bytesDone += cur.size
			up.current = nil
		} else {
			current = received
		}
	}

	entry.offer.Transferred = up.bytesDone + current
	return entry.offer, up.filesDone >= entry.offer.Manifest.FileCount(), true
}

func (s *OfferStore) fileStatus(sender PeerKey, id OfferID, index int) (bool, string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entry, ok := s.offers[id]
	if !ok || entry.offer.Sender != sender || index < 0 || index >= entry.offer.Manifest.FileCount() {
		return false, "", ErrOfferNotFound
	}

	switch {
	case index < entry.upload.filesDone:
		return true, "", nil
	case index > entry.upload.filesDone:
		return false, "", fmt.Errorf("%w: file %d is not next", ErrInvalidOffer, index)
	case entry.upload.current != nil:
		return false, entry.upload.current.path, nil
	default:
		return false, "", nil
	}
}

func (e *offerEntry) checkUpload(req uploadRequest) error {
	m := e.offer.Manifest
	up := e.upload

	if up.filesDone >= m.FileCount() {
		return fmt.Errorf("no file left to receive")
	}
	if req.index != up.filesDone {
		return fmt.Errorf("expected file %d, got %d", up.filesDone, req.index)
	}
	if !validRelPath(req.path) {
		return fmt.Errorf("invalid file path")
	}
	if err := validateFileSize(req.size); err != nil {
		return err
	}
	if req.offset < 0 || req.offset > req.size {
		return fmt.Errorf("offset out of range")
	}
	if up.bytesDone > m.TotalSize()-req.size {
		return fmt.Errorf("upload exceeds the announced size")
	}

	if cur := up.current; cur != nil {
		if cur.path != req.path || cur.size != req.size {
			return fmt.Errorf("upload does not match the file in progress")
		}
		return nil
	}
	if req.offset != 0 {
		return fmt.Errorf("no file in progress to resume")
	}
	return e.checkNewFile(req.path, req.size)
}

func (e *offerEntry) checkNewFile(path string, size int64) error {
	m := e.offer.Manifest
	if m.Kind == KindFile {
		if path != m.File.Name || size != m.File.Size {
			return fmt.Errorf("upload does not match the announced file")
		}
		return nil
	}

	top := topEntry(path)
	if top == e.upload.lastTop {
		return nil
	}
	n := e.upload.tops + 1
	if n > m.Files.EntryCount {
		return fmt.Errorf("upload has more entries than announced")
	}
	if n == 1 && top != m.Files.FirstEntry {
		return fmt.Errorf("upload entry was not announced")
	}
	return nil
}

func (e *offerEntry) startFile(req uploadRequest) {
	if e.upload.current != nil {
		return
	}
	if top := topEntry(req.path); top != e.upload.lastTop {
		e.upload.lastTop = top
		e.upload.tops++
	}
	e.upload.current = &stagedFile{path: req.path, size: req.size}
}

func (e *offerEntry) fullyStaged() bool {
	m := e.offer.Manifest
	return e.upload.filesDone >= m.FileCount() && e.upload.bytesDone == m.TotalSize()
}

func (o Offer) awaitsNoUpload() bool {
	return o.Manifest.FileCount() == 0
}

func stateForDecision(d Decision) State {
	switch d {
	case DecisionAccepted:
		return StateTransferring
	case DecisionDeclined:
		return StateDeclined
	case DecisionExpired:
		return StateExpired
	default:
		return StatePending
	}
}
