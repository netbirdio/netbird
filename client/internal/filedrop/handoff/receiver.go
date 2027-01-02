package handoff

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"os"
	"path"
	"sync"
	"time"

	"github.com/netbirdio/netbird/client/internal/filedrop"
	"github.com/netbirdio/netbird/client/internal/ipcauth"
)

type batchResult struct {
	reply batchReply
	files []*os.File
}

type session struct {
	conn    net.Conn
	caller  ipcauth.Identity
	files   []Entry
	replies chan batchResult
	gone    chan struct{}
	goneErr error
	mu      sync.Mutex
	first   int
	batch   []*os.File
	loaded  bool
	closed  bool
}

type sourceReader struct {
	r    io.Reader
	gone <-chan struct{}
}

// Receive reads the file list from the sender's channel at addr and returns payloads that fetch each file from it.
func Receive(caller ipcauth.Identity, addr string) ([]filedrop.Payload, []string, error) {
	conn, err := dial(caller, addr)
	if err != nil {
		return nil, nil, err
	}
	ready := false
	defer func() {
		if !ready {
			closeConn(conn)
		}
	}()

	if err := conn.SetDeadline(time.Now().Add(connectTimeout)); err != nil {
		return nil, nil, fmt.Errorf("set handoff deadline: %w", err)
	}
	var l listing
	if err := readFrame(conn, maxListingBytes, &l); err != nil {
		return nil, nil, fmt.Errorf("read file list: %w", err)
	}
	if err := validateListing(l); err != nil {
		return nil, nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, nil, fmt.Errorf("clear handoff deadline: %w", err)
	}

	s := &session{
		conn:    conn,
		caller:  caller,
		files:   l.Files,
		replies: make(chan batchResult, 1),
		gone:    make(chan struct{}),
	}
	go s.watch()

	ready = true
	return s.payloads(), l.Sources, nil
}

func (s *session) payloads() []filedrop.Payload {
	payloads := make([]filedrop.Payload, len(s.files))
	for i, f := range s.files {
		payloads[i] = filedrop.Payload{
			Meta: filedrop.FileMeta{
				Path:        f.Path,
				Size:        f.Size,
				ContentType: mime.TypeByExtension(path.Ext(f.Path)),
			},
			Open: func(offset int64) (io.ReadCloser, error) {
				return s.open(i, offset)
			},
			Release: s.close,
		}
	}
	return payloads
}

func (s *session) watch() {
	defer close(s.gone)
	for {
		result, err := s.readReply()
		if err != nil {
			s.goneErr = err
			return
		}
		select {
		case s.replies <- result:
		default:
			closeFiles(result.files)
			s.goneErr = errors.New("sender answered a batch nobody asked for")
			return
		}
	}
}

func (s *session) open(index int, offset int64) (io.ReadCloser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil, fmt.Errorf("%w: handoff closed", filedrop.ErrSourceUnavailable)
	}
	first := index - index%batchSize
	if !s.loaded || s.first != first {
		if err := s.load(first); err != nil {
			return nil, fmt.Errorf("%w: %v", filedrop.ErrSourceUnavailable, err)
		}
	}

	r, err := s.reader(index, offset)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", filedrop.ErrSourceUnavailable, err)
	}
	return r, nil
}

func (s *session) load(first int) error {
	s.releaseBatch()

	if err := s.conn.SetWriteDeadline(time.Now().Add(exchangeTimeout)); err != nil {
		return fmt.Errorf("set handoff deadline: %w", err)
	}
	if err := writeFrame(s.conn, batchRequest{First: first}); err != nil {
		return err
	}

	timer := time.NewTimer(exchangeTimeout)
	defer timer.Stop()

	select {
	case result := <-s.replies:
		if err := checkBatch(result, first, min(batchSize, len(s.files)-first)); err != nil {
			closeFiles(result.files)
			return err
		}
		s.first, s.batch, s.loaded = first, result.files, true
		return nil
	case <-s.gone:
		return fmt.Errorf("sender left: %w", s.goneErr)
	case <-timer.C:
		return errors.New("sender did not answer")
	}
}

func (s *session) close() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return
	}
	s.closed = true
	s.releaseBatch()
	closeConn(s.conn)

	<-s.gone
	select {
	case result := <-s.replies:
		closeFiles(result.files)
	default:
	}
}

func (s *session) releaseBatch() {
	closeFiles(s.batch)
	s.batch, s.loaded = nil, false
}

func (r sourceReader) Read(p []byte) (int, error) {
	select {
	case <-r.gone:
		return 0, fmt.Errorf("%w: sender left", filedrop.ErrSourceUnavailable)
	default:
	}
	return r.r.Read(p)
}

func checkBatch(result batchResult, first, count int) error {
	if err := checkReply(result.reply, first, count); err != nil {
		return err
	}
	if passesFiles && len(result.files) != count {
		return fmt.Errorf("batch carries %d files for %d", len(result.files), count)
	}
	return nil
}
