//go:build ios

package NetBirdSDK

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/netbirdio/netbird/client/internal/filedrop"
)

// FileDropPayloads collects the items of one outgoing transfer.
type FileDropPayloads struct {
	items []filedrop.Payload
}

// NewFileDropPayloads returns an empty payload list to fill before sending.
func NewFileDropPayloads() *FileDropPayloads {
	return &FileDropPayloads{}
}

// AddFile appends the local file at source under path, its slash-separated place in the send.
func (p *FileDropPayloads) AddFile(path string, size int64, contentType, source string) error {
	if path == "" {
		return errors.New("file path is required")
	}
	if source == "" {
		return fmt.Errorf("file %s has no source", path)
	}

	p.items = append(p.items, filedrop.Payload{
		Meta: filedrop.FileMeta{
			Path:        path,
			Size:        size,
			ContentType: contentType,
		},
		Open: func(offset int64) (io.ReadCloser, error) {
			f, err := os.Open(source)
			if err != nil {
				return nil, err
			}
			if offset > 0 {
				if _, err := f.Seek(offset, io.SeekStart); err != nil {
					_ = f.Close()
					return nil, err
				}
			}
			return f, nil
		},
	})
	return nil
}

// Length returns the number of items.
func (p *FileDropPayloads) Length() int {
	return len(p.items)
}
