//go:build android

package android

import (
	"errors"
	"fmt"
	"io"

	"github.com/netbirdio/netbird/client/internal/filedrop"
)

// FileSource opens the bytes of one outgoing item. Android hands out content URIs
// rather than paths, so the platform layer owns opening and seeking.
type FileSource interface {
	// Open returns a stream positioned at offset. It is called once per attempt,
	// and again from the start when a transfer resumes.
	Open(offset int64) (SourceStream, error)
}

// SourceStream is the readable half of a FileSource.
//
// It returns each chunk instead of filling a caller-supplied buffer: gomobile
// copies a []byte argument into a fresh Java array and never copies it back, so
// a fill-my-buffer method would hand back the right length with no data. Only
// the return value crosses the bridge intact.
type SourceStream interface {
	// NextChunk returns up to maxBytes bytes. An empty result means end of stream.
	NextChunk(maxBytes int) ([]byte, error)
	Close() error
}

type sourceStreamReader struct {
	stream SourceStream
	buf    []byte
	eof    bool
}

// FileDropPayloads collects the items of one outgoing transfer.
type FileDropPayloads struct {
	items []filedrop.Payload
}

// NewFileDropPayloads returns an empty payload list to fill before sending.
func NewFileDropPayloads() *FileDropPayloads {
	return &FileDropPayloads{}
}

// AddFile appends a file at path, its slash-separated place in the send; a bare name is a loose file.
func (p *FileDropPayloads) AddFile(path string, size int64, contentType string, source FileSource) error {
	if path == "" {
		return errors.New("file path is required")
	}
	if source == nil {
		return fmt.Errorf("file %s has no source", path)
	}

	p.items = append(p.items, filedrop.Payload{
		Meta: filedrop.FileMeta{
			Path:        path,
			Size:        size,
			ContentType: contentType,
		},
		Open: func(offset int64) (io.ReadCloser, error) {
			stream, err := source.Open(offset)
			if err != nil {
				return nil, err
			}
			if stream == nil {
				return nil, fmt.Errorf("no stream for %s", path)
			}
			return &sourceStreamReader{stream: stream}, nil
		},
	})
	return nil
}

// Length returns the number of items.
func (p *FileDropPayloads) Length() int {
	return len(p.items)
}

func (r *sourceStreamReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	for len(r.buf) == 0 {
		if r.eof {
			return 0, io.EOF
		}
		chunk, err := r.stream.NextChunk(len(p))
		if err != nil {
			return 0, err
		}
		if len(chunk) == 0 {
			r.eof = true
			return 0, io.EOF
		}
		r.buf = chunk
	}

	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (r *sourceStreamReader) Close() error {
	return r.stream.Close()
}
