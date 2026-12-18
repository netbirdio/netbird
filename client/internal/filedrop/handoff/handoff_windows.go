//go:build windows

package handoff

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"

	"github.com/netbirdio/netbird/client/internal/ipcauth"
)

const (
	pipePrefix     = `\\.\pipe\netbird-filedrop-`
	pipeNonceBytes = 16
	passesFiles    = false
)

type limitedFile struct {
	io.Reader
	io.Closer
}

func (s *Sender) serveBatch(conn net.Conn, req batchRequest) error {
	entries, err := s.batch(req)
	if err != nil {
		return err
	}
	return writeFrame(conn, batchReply{First: req.First, Count: len(entries)})
}

func (s *session) readReply() (batchResult, error) {
	var reply batchReply
	if err := readFrame(s.conn, maxReplyBytes, &reply); err != nil {
		return batchResult{}, fmt.Errorf("read batch: %w", err)
	}
	return batchResult{reply: reply}, nil
}

func (s *session) reader(index int, offset int64) (io.ReadCloser, error) {
	want := s.files[index]
	f, err := ipcauth.OpenOwnedFile(s.caller, want.Local)
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			closeFiles([]*os.File{f})
		}
	}()

	if err := checkSource(f, want, offset); err != nil {
		return nil, err
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, fmt.Errorf("seek %s: %w", want.Path, err)
	}

	ready = true
	return limitedFile{Reader: sourceReader{r: io.LimitReader(f, want.Size-offset), gone: s.gone}, Closer: f}, nil
}

func listen() (net.Listener, string, func(), error) {
	self, err := ipcauth.CurrentProcessIdentity()
	if err != nil {
		return nil, "", nil, fmt.Errorf("own identity: %w", err)
	}
	if self.SID == "" {
		return nil, "", nil, errors.New("own identity has no SID")
	}

	nonce := make([]byte, pipeNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return nil, "", nil, fmt.Errorf("pipe name: %w", err)
	}
	addr := pipePrefix + hex.EncodeToString(nonce)

	sddl := "D:P(A;;GA;;;SY)(A;;GA;;;" + self.SID + ")"
	ln, err := winio.ListenPipe(addr, &winio.PipeConfig{SecurityDescriptor: sddl})
	if err != nil {
		return nil, "", nil, fmt.Errorf("listen on handoff pipe: %w", err)
	}
	return ln, addr, func() {}, nil
}

func dial(caller ipcauth.Identity, addr string) (net.Conn, error) {
	if !validPipeName(addr) {
		return nil, errors.New("handoff channel is not a file drop pipe")
	}

	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	access := uint32(windows.GENERIC_READ | windows.GENERIC_WRITE)
	conn, err := winio.DialPipeAccessImpLevel(ctx, addr, access, winio.PipeImpLevelIdentification)
	if err != nil {
		return nil, fmt.Errorf("dial handoff pipe: %w", err)
	}
	ready := false
	defer func() {
		if !ready {
			closeConn(conn)
		}
	}()

	if err := ipcauth.PipeServedBy(conn, caller); err != nil {
		return nil, err
	}

	ready = true
	return conn, nil
}

func peerIdentity(conn net.Conn) (ipcauth.Identity, error) {
	return ipcauth.ConnIdentity(conn)
}

func validPipeName(addr string) bool {
	nonce, ok := strings.CutPrefix(addr, pipePrefix)
	if !ok || len(nonce) != pipeNonceBytes*2 {
		return false
	}
	_, err := hex.DecodeString(nonce)
	return err == nil
}
