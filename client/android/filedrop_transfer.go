//go:build android

package android

import (
	"strings"
	"time"

	"github.com/netbirdio/netbird/client/internal/filedrop"
)

// The file drop receiving modes exported via gomobile.
const (
	FileDropModeOff        = int(filedrop.ModeOff)
	FileDropModeAsk        = int(filedrop.ModeAsk)
	FileDropModeAutoAccept = int(filedrop.ModeAutoAccept)
)

// The per-sender rules exported via gomobile.
const (
	FileDropRuleDefault      = int(filedrop.SenderRuleDefault)
	FileDropRuleAlwaysAccept = int(filedrop.SenderRuleAlwaysAccept)
	FileDropRuleBlock        = int(filedrop.SenderRuleBlock)
)

// The transfer states exported via gomobile.
const (
	FileDropStatePending      = int(filedrop.StatePending)
	FileDropStateTransferring = int(filedrop.StateTransferring)
	FileDropStateCompleted    = int(filedrop.StateCompleted)
	FileDropStateDeclined     = int(filedrop.StateDeclined)
	FileDropStateExpired      = int(filedrop.StateExpired)
	FileDropStateCancelled    = int(filedrop.StateCancelled)
	FileDropStateFailed       = int(filedrop.StateFailed)
)

// The transfer kinds exported via gomobile.
const (
	FileDropKindText  = string(filedrop.KindText)
	FileDropKindFile  = string(filedrop.KindFile)
	FileDropKindFiles = string(filedrop.KindFiles)
)

// The failure reasons exported via gomobile.
const (
	FileDropReasonNone        = int(filedrop.ReasonNone)
	FileDropReasonUnreachable = int(filedrop.ReasonUnreachable)
)

// The event kinds delivered to a FileDropListener.
const (
	FileDropEventOffer     = int(filedrop.EventOffer)
	FileDropEventCompleted = int(filedrop.EventCompleted)
	FileDropEventFailed    = int(filedrop.EventFailed)
	FileDropEventWithdrawn = int(filedrop.EventWithdrawn)
	FileDropEventProgress  = int(filedrop.EventProgress)
)

// FileDropListener receives transfer events. Calls arrive on background
// goroutines, so implementations must post to the UI thread themselves.
type FileDropListener interface {
	OnFileDropEvent(kind int, transfer *FileDropTransfer)
}

// FileDropTransfer is one history entry.
type FileDropTransfer struct {
	ID          string
	Outgoing    bool
	PeerKey     string
	PeerName    string
	State       int
	Transferred int64
	TotalSize   int64
	// Unix milliseconds, so the platform layer can render the time in the
	// user's own locale and zone rather than parsing a preformatted string.
	CreatedAtMillis int64
	UpdatedAtMillis int64
	// Kind is one of the FileDropKind constants.
	Kind string
	// IsText marks a transfer that is an inline text rather than files, so the
	// UI can drop the size and offer a copy action instead.
	IsText bool
	// Text is empty for a secret text after an engine restart.
	Text   string
	Secret bool
	// EntryCount counts the top-level files and folders, FileCount every file.
	EntryCount int
	FileCount  int
	Error      string
	Reason     int

	firstEntry     string
	deliveredPaths []string
}

// FileDropTransferArray wraps transfers for gomobile compatibility.
type FileDropTransferArray struct {
	items []*FileDropTransfer
}

// Entries returns the name of the first top-level entry; EntryCount tells how many there are.
func (t *FileDropTransfer) Entries() string {
	return t.firstEntry
}

// DeliveredPaths returns the delivered file paths joined by newlines, so the
// platform layer can move them into user-visible storage.
func (t *FileDropTransfer) DeliveredPaths() string {
	return strings.Join(t.deliveredPaths, "\n")
}

// Length returns the number of transfers.
func (a *FileDropTransferArray) Length() int {
	return len(a.items)
}

// Get returns the transfer at index i, or nil when out of range.
func (a *FileDropTransferArray) Get(i int) *FileDropTransfer {
	if i < 0 || i >= len(a.items) {
		return nil
	}
	return a.items[i]
}

func toFileDropTransfer(t filedrop.Transfer) *FileDropTransfer {
	m := t.Manifest
	out := &FileDropTransfer{
		ID:              string(t.ID),
		Outgoing:        t.Direction == filedrop.DirectionSent,
		PeerKey:         string(t.PeerKey),
		PeerName:        t.PeerName,
		State:           int(t.State),
		Transferred:     t.Transferred,
		TotalSize:       t.TotalSize(),
		CreatedAtMillis: unixMillis(t.CreatedAt),
		UpdatedAtMillis: unixMillis(t.UpdatedAt),
		Kind:            string(m.Kind),
		IsText:          m.Kind == filedrop.KindText,
		Error:           t.Error,
		Reason:          int(t.Reason),
		deliveredPaths:  t.DeliveredPaths,
	}

	switch m.Kind {
	case filedrop.KindText:
		out.Text = m.Text.Content
		out.Secret = m.Text.Secret
	case filedrop.KindFile:
		out.firstEntry = m.File.Name
		out.EntryCount = 1
		out.FileCount = 1
	case filedrop.KindFiles:
		out.firstEntry = m.Files.FirstEntry
		out.EntryCount = m.Files.EntryCount
		out.FileCount = m.Files.FileCount
	}
	return out
}

// unixMillis renders a timestamp for the platform layer, mapping the zero time
// to 0 so it reads as "unknown" rather than as 1970.
func unixMillis(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}
