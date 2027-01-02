package handoff

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

// Sender serves the files of one send to the daemon over a channel only the user and the daemon can reach.
type Sender struct {
	ln      net.Listener
	addr    string
	cleanup func()
	listing []byte
	files   []Entry
	closeLn sync.Once
	mu      sync.Mutex
	conn    net.Conn
	closed  bool
}

// NewSender opens the handoff channel for sel; Addr names it to the daemon.
func NewSender(sel Selection) (*Sender, error) {
	frame, err := encodeFrame(listing{Files: sel.Files, Sources: sel.Sources})
	if err != nil {
		return nil, fmt.Errorf("too many files or paths too long to send at once: %w", err)
	}

	ln, addr, cleanup, err := listen()
	if err != nil {
		return nil, err
	}
	return &Sender{
		ln:      ln,
		addr:    addr,
		cleanup: cleanup,
		listing: frame,
		files:   sel.Files,
	}, nil
}

// Addr is the channel to put into the send request.
func (s *Sender) Addr() string {
	return s.addr
}

// Serve hands the files to the daemon until it closes the channel, ctx ends, or Close is called.
func (s *Sender) Serve(ctx context.Context) error {
	conn, err := s.accept(ctx)
	if err != nil {
		return err
	}
	defer closeConn(conn)
	stop := context.AfterFunc(ctx, func() { closeConn(conn) })
	defer stop()

	peer, err := peerIdentity(conn)
	if err != nil {
		return fmt.Errorf("handoff peer identity: %w", err)
	}
	if err := trustedDaemon(peer); err != nil {
		return err
	}

	if err := conn.SetWriteDeadline(time.Now().Add(exchangeTimeout)); err != nil {
		return fmt.Errorf("set handoff deadline: %w", err)
	}
	if _, err := conn.Write(s.listing); err != nil {
		return fmt.Errorf("send file list: %w", err)
	}

	for {
		var req batchRequest
		if err := readFrame(conn, maxRequestBytes, &req); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("read batch request: %w", err)
		}
		if err := conn.SetWriteDeadline(time.Now().Add(exchangeTimeout)); err != nil {
			return fmt.Errorf("set handoff deadline: %w", err)
		}
		if err := s.serveBatch(conn, req); err != nil {
			return err
		}
	}
}

// Close stops serving and removes the channel.
func (s *Sender) Close() {
	s.closeListener()

	s.mu.Lock()
	s.closed = true
	conn := s.conn
	s.mu.Unlock()

	if conn != nil {
		closeConn(conn)
	}
}

func (s *Sender) accept(ctx context.Context) (net.Conn, error) {
	timer := time.AfterFunc(connectTimeout, s.closeListener)
	defer timer.Stop()
	stop := context.AfterFunc(ctx, s.closeListener)
	defer stop()

	conn, err := s.ln.Accept()
	s.closeListener()
	if err != nil {
		return nil, fmt.Errorf("accept handoff: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		closeConn(conn)
		return nil, net.ErrClosed
	}
	s.conn = conn
	return conn, nil
}

func (s *Sender) batch(req batchRequest) ([]Entry, error) {
	if req.First < 0 || req.First >= len(s.files) || req.First%batchSize != 0 {
		return nil, fmt.Errorf("batch from %d is outside the %d files", req.First, len(s.files))
	}
	return s.files[req.First:min(req.First+batchSize, len(s.files))], nil
}

func (s *Sender) closeListener() {
	s.closeLn.Do(func() {
		if err := s.ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Debugf("close file drop handoff listener: %v", err)
		}
		s.cleanup()
	})
}
