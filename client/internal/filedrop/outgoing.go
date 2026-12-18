package filedrop

import (
	"fmt"
	"strings"
)

// Outgoing is one send: a text or files.
type Outgoing struct {
	Text    string
	Secret  bool
	Files   []Payload
	Sources []string
}

// Manifest builds the offer that announces the send.
func (o Outgoing) Manifest() (Manifest, error) {
	m, err := o.manifest()
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: %s", ErrInvalidOffer, err)
	}
	if err := m.validate(); err != nil {
		return Manifest{}, fmt.Errorf("%w: %s", ErrInvalidOffer, err)
	}
	return m, nil
}

func (o Outgoing) manifest() (Manifest, error) {
	if len(o.Files) == 0 {
		return Manifest{Kind: KindText, Text: TextContent{Content: o.Text, Secret: o.Secret}}, nil
	}
	if o.Text != "" || o.Secret {
		return Manifest{}, fmt.Errorf("text and files cannot be sent together")
	}
	if len(o.Files) > MaxOfferFiles {
		return Manifest{}, fmt.Errorf("more than %d files", MaxOfferFiles)
	}

	if len(o.Files) == 1 && !strings.Contains(o.Files[0].Meta.Path, "/") {
		meta := o.Files[0].Meta
		return Manifest{
			Kind: KindFile,
			File: FileSummary{Name: meta.Path, Size: meta.Size, ContentType: meta.ContentType},
		}, nil
	}
	return filesManifest(o.Files)
}

func filesManifest(files []Payload) (Manifest, error) {
	summary := FilesSummary{FileCount: len(files)}
	paths := make(map[string]struct{}, len(files))
	tops := make(map[string]struct{})
	lastTop := ""

	for _, p := range files {
		meta := p.Meta
		if !validRelPath(meta.Path) {
			return Manifest{}, fmt.Errorf("invalid file path %q", meta.Path)
		}
		if _, dup := paths[meta.Path]; dup {
			return Manifest{}, fmt.Errorf("%q is sent twice", meta.Path)
		}
		paths[meta.Path] = struct{}{}

		if err := validateFileSize(meta.Size); err != nil {
			return Manifest{}, fmt.Errorf("%s: %w", meta.Path, err)
		}
		if summary.TotalSize > MaxOfferSize-meta.Size {
			return Manifest{}, fmt.Errorf("files exceed the %d byte limit", MaxOfferSize)
		}
		summary.TotalSize += meta.Size

		top := topEntry(meta.Path)
		if top == lastTop {
			continue
		}
		if _, again := tops[top]; again {
			return Manifest{}, fmt.Errorf("files of %q are not sent together", top)
		}
		tops[top] = struct{}{}
		lastTop = top

		summary.EntryCount++
		if len(summary.Entries) < MaxEntryNames {
			summary.Entries = append(summary.Entries, top)
		}
	}

	return Manifest{Kind: KindFiles, Files: summary}, nil
}
