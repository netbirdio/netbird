package filedrop

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Port is the file drop port over the tunnel. It stays fixed whatever the
// receiver ends up binding locally: a receiver that cannot take this port binds
// another one and redirects this port to it, so senders never negotiate.
const Port uint16 = 22042

// EnvPort overrides the local listen port; the tunnel-side port stays Port.
const EnvPort = "NB_FILEDROP_PORT"

// HeaderReceivedBytes carries the receiver's confirmed byte count in a HEAD response.
const HeaderReceivedBytes = "Netbird-Received-Bytes"

// DefaultOfferTTL bounds how long an offer waits for the receiver's decision.
const DefaultOfferTTL = 5 * time.Minute

// MaxOfferFiles bounds the number of files a single offer may announce.
const MaxOfferFiles = 100_000

// MaxInlineTextSize bounds an inline text snippet, which is held in memory.
const MaxInlineTextSize = 64 * 1024

// MaxEntryNames bounds how many top-level names a files offer lists.
const MaxEntryNames = 5

// HeaderPath carries the path-escaped relative path of an uploaded file.
const HeaderPath = "Netbird-Path"

// HeaderFileComplete marks, in a HEAD response, a file the receiver already has whole.
const HeaderFileComplete = "Netbird-File-Complete"

// MaxFileSize bounds one announced payload, and MaxOfferSize the whole offer.
// Every announced byte is staged in the spool before it is delivered, so
// without these one peer decides how much of the receiver's disk to consume.
const (
	MaxFileSize  int64 = 100 << 30
	MaxOfferSize int64 = 200 << 30
)

// MaxSenderOffers bounds how many offers one sender may have outstanding, so a
// peer cannot flood the offer store or the consent prompts behind it.
const MaxSenderOffers = 16

const (
	maxOfferBodySize      = 1 << 20
	maxPathBytes          = 4096
	maxPathComponentBytes = 255
)

const (
	pathOffers      = "/v1/offers"
	pathOffersSlash = pathOffers + "/"

	segmentFiles = "files"
)

// The decisions an offer can carry. Pending is the only non-final one.
const (
	DecisionPending Decision = iota
	DecisionAccepted
	DecisionDeclined
	DecisionExpired
)

// The receiving modes a profile can be in.
const (
	ModeOff Mode = iota
	ModeAsk
	ModeAutoAccept
)

// The kinds of content an offer can announce.
const (
	KindText  Kind = "text"
	KindFile  Kind = "file"
	KindFiles Kind = "files"
)

// The states a transfer moves through.
const (
	StatePending State = iota
	StateTransferring
	StateCompleted
	StateDeclined
	StateExpired
	StateCancelled
	StateFailed
)

var (
	ErrOfferNotFound = errors.New("offer not found")
	ErrRefused       = errors.New("offer refused by receiver")
	ErrDeclined      = errors.New("offer declined")
	ErrExpired       = errors.New("offer expired")
	ErrNotAccepted   = errors.New("offer not accepted")
	ErrUnknownPeer   = errors.New("unknown peer")
	ErrInvalidOffer  = errors.New("invalid offer")
	ErrUploadBusy    = errors.New("another upload of this offer is in progress")

	ErrSourceUnavailable = errors.New("source file unavailable")
)

// OfferID identifies a single transfer offer on the receiving peer.
type OfferID string

// PeerKey is the remote peer's public key, used as the identity for per-sender policy.
type PeerKey string

// Decision is the receiver's answer to an offer.
type Decision uint8

// Mode is the receiver's profile-local policy for incoming offers.
type Mode uint8

// Kind tells what an offer carries: inline text, one file, or several files and folders.
type Kind string

// State is the lifecycle state of a transfer, on either side.
type State uint8

// FileMeta describes one file to upload under its slash-separated relative path.
type FileMeta struct {
	Path        string
	Size        int64
	ContentType string
}

// TextContent is the inline content of a text offer.
type TextContent struct {
	Content string `json:"content"`
	Secret  bool   `json:"secret,omitempty"`
}

// FileSummary announces a single loose file.
type FileSummary struct {
	Name        string `json:"name"`
	Size        int64  `json:"size"`
	ContentType string `json:"contentType,omitempty"`
}

// FilesSummary announces several files, folders, or both, naming only the first entries.
type FilesSummary struct {
	Entries    []string `json:"entries"`
	EntryCount int      `json:"entryCount"`
	FileCount  int      `json:"fileCount"`
	TotalSize  int64    `json:"totalSize"`
}

// Manifest is what an offer announces: one kind and its summary.
type Manifest struct {
	Kind  Kind         `json:"kind"`
	Text  TextContent  `json:"text,omitzero"`
	File  FileSummary  `json:"file,omitzero"`
	Files FilesSummary `json:"files,omitzero"`
}

// OfferRequest is the JSON body of POST /v1/offers. It carries metadata only.
type OfferRequest struct {
	SenderName string `json:"senderName,omitempty"`
	Manifest
}

// OfferResponse is returned for an offer and for every poll of its status.
type OfferResponse struct {
	ID       OfferID  `json:"id"`
	Decision Decision `json:"decision"`
}

// String implements fmt.Stringer.
func (d Decision) String() string {
	switch d {
	case DecisionPending:
		return "pending"
	case DecisionAccepted:
		return "accepted"
	case DecisionDeclined:
		return "declined"
	case DecisionExpired:
		return "expired"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(d))
	}
}

func (d Decision) valid() bool {
	switch d {
	case DecisionPending, DecisionAccepted, DecisionDeclined, DecisionExpired:
		return true
	default:
		return false
	}
}

// String implements fmt.Stringer.
func (m Mode) String() string {
	switch m {
	case ModeOff:
		return "off"
	case ModeAsk:
		return "ask"
	case ModeAutoAccept:
		return "auto"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(m))
	}
}

func (m Mode) valid() bool {
	switch m {
	case ModeOff, ModeAsk, ModeAutoAccept:
		return true
	default:
		return false
	}
}

func (k Kind) valid() bool {
	return k == KindText || k == KindFile || k == KindFiles
}

// FileCount is the number of files the offer uploads; text uploads none.
func (m Manifest) FileCount() int {
	switch m.Kind {
	case KindFile:
		return 1
	case KindFiles:
		return m.Files.FileCount
	default:
		return 0
	}
}

// TotalSize is the number of bytes the offer uploads.
func (m Manifest) TotalSize() int64 {
	switch m.Kind {
	case KindFile:
		return m.File.Size
	case KindFiles:
		return m.Files.TotalSize
	default:
		return 0
	}
}

// Redacted returns the manifest without the content of a secret text.
func (m Manifest) Redacted() Manifest {
	if m.Kind == KindText && m.Text.Secret {
		m.Text.Content = ""
	}
	return m
}

func (m Manifest) clone() Manifest {
	m.Files.Entries = slices.Clone(m.Files.Entries)
	return m
}

func (m Manifest) validate() error {
	if !m.onlyKindSet() {
		return fmt.Errorf("offer of kind %q carries another kind's summary", m.Kind)
	}

	switch m.Kind {
	case KindText:
		return m.Text.validate()
	case KindFile:
		return m.File.validate()
	case KindFiles:
		return m.Files.validate()
	default:
		return fmt.Errorf("unknown offer kind %q", m.Kind)
	}
}

func (m Manifest) onlyKindSet() bool {
	textSet := m.Text != TextContent{}
	fileSet := m.File != FileSummary{}
	filesSet := !m.Files.zero()

	switch m.Kind {
	case KindText:
		return !fileSet && !filesSet
	case KindFile:
		return !textSet && !filesSet
	case KindFiles:
		return !textSet && !fileSet
	default:
		return true
	}
}

func (t TextContent) validate() error {
	if t.Content == "" {
		return fmt.Errorf("empty text")
	}
	if len(t.Content) > MaxInlineTextSize {
		return fmt.Errorf("inline text exceeds %d bytes", MaxInlineTextSize)
	}
	return nil
}

func (f FileSummary) validate() error {
	if !validEntryName(f.Name) {
		return fmt.Errorf("invalid file name")
	}
	return validateFileSize(f.Size)
}

func (f FilesSummary) validate() error {
	if f.EntryCount < 1 {
		return fmt.Errorf("offer announces no entries")
	}
	if f.FileCount < f.EntryCount {
		return fmt.Errorf("offer announces %d files for %d entries", f.FileCount, f.EntryCount)
	}
	if f.FileCount > MaxOfferFiles {
		return fmt.Errorf("offer announces more than %d files", MaxOfferFiles)
	}
	if len(f.Entries) != min(f.EntryCount, MaxEntryNames) {
		return fmt.Errorf("offer names %d of %d entries", len(f.Entries), f.EntryCount)
	}
	for _, name := range f.Entries {
		if !validEntryName(name) {
			return fmt.Errorf("invalid entry name")
		}
	}
	if f.TotalSize < 0 {
		return fmt.Errorf("negative total size")
	}
	if f.TotalSize > MaxOfferSize {
		return fmt.Errorf("offer exceeds the %d byte limit", MaxOfferSize)
	}
	return nil
}

func (f FilesSummary) zero() bool {
	return len(f.Entries) == 0 && f.EntryCount == 0 && f.FileCount == 0 && f.TotalSize == 0
}

// String implements fmt.Stringer.
func (s State) String() string {
	switch s {
	case StatePending:
		return "pending"
	case StateTransferring:
		return "transferring"
	case StateCompleted:
		return "completed"
	case StateDeclined:
		return "declined"
	case StateExpired:
		return "expired"
	case StateCancelled:
		return "cancelled"
	case StateFailed:
		return "failed"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(s))
	}
}

func (s State) terminal() bool {
	switch s {
	case StateCompleted, StateDeclined, StateExpired, StateCancelled, StateFailed:
		return true
	default:
		return false
	}
}

func validateFileSize(size int64) error {
	if size < 0 {
		return fmt.Errorf("negative file size")
	}
	if size > MaxFileSize {
		return fmt.Errorf("file %d bytes exceeds the %d byte limit", size, MaxFileSize)
	}
	return nil
}

func validEntryName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > maxPathComponentBytes {
		return false
	}
	return !strings.ContainsAny(name, "/\\\x00")
}

func validRelPath(path string) bool {
	if len(path) > maxPathBytes {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if !validEntryName(part) {
			return false
		}
	}
	return true
}

func topEntry(path string) string {
	top, _, _ := strings.Cut(path, "/")
	return top
}
