//go:build linux || darwin || freebsd

package handoff

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/netbirdio/netbird/client/internal/ipcauth"
)

const passesFiles = true

func (s *Sender) serveBatch(conn net.Conn, req batchRequest) error {
	entries, err := s.batch(req)
	if err != nil {
		return err
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("handoff connection is %T, not a unix socket", conn)
	}

	files, openErr := openEntries(entries)
	defer closeFiles(files)

	reply := batchReply{First: req.First, Count: len(entries)}
	var oob []byte
	if openErr != nil {
		reply = batchReply{First: req.First, Error: openErr.Error()}
	} else {
		fds := make([]int, 0, len(files))
		for _, f := range files {
			fds = append(fds, int(f.Fd()))
		}
		oob = unix.UnixRights(fds...)
	}

	frame, err := encodeFrame(reply)
	if err != nil {
		return err
	}
	n, _, err := uc.WriteMsgUnix(frame, oob, nil)
	if err != nil {
		return fmt.Errorf("send batch: %w", err)
	}
	if n < len(frame) {
		if _, err := uc.Write(frame[n:]); err != nil {
			return fmt.Errorf("send batch: %w", err)
		}
	}
	return openErr
}

func (s *session) readReply() (batchResult, error) {
	uc, ok := s.conn.(*net.UnixConn)
	if !ok {
		return batchResult{}, fmt.Errorf("handoff connection is %T, not a unix socket", s.conn)
	}

	var header [frameHeaderBytes]byte
	oob := make([]byte, unix.CmsgSpace(batchSize*4))
	n, oobn, flags, _, err := uc.ReadMsgUnix(header[:], oob)
	if err != nil {
		return batchResult{}, fmt.Errorf("read batch: %w", err)
	}
	files, err := parseRights(oob[:oobn])
	if err != nil {
		return batchResult{}, err
	}
	ready := false
	defer func() {
		if !ready {
			closeFiles(files)
		}
	}()

	if flags&unix.MSG_CTRUNC != 0 {
		return batchResult{}, fmt.Errorf("batch carries more than %d files", batchSize)
	}
	if _, err := io.ReadFull(uc, header[n:]); err != nil {
		return batchResult{}, fmt.Errorf("read batch: %w", err)
	}
	var reply batchReply
	if err := readFrameBody(uc, header, maxReplyBytes, &reply); err != nil {
		return batchResult{}, err
	}

	ready = true
	return batchResult{reply: reply, files: files}, nil
}

func (s *session) reader(index int, offset int64) (io.ReadCloser, error) {
	f := s.batch[index-s.first]
	want := s.files[index]
	if err := checkSource(f, want, offset); err != nil {
		return nil, err
	}
	return io.NopCloser(sourceReader{r: io.NewSectionReader(f, offset, want.Size-offset), gone: s.gone}), nil
}

func listen() (net.Listener, string, func(), error) {
	dir, err := os.MkdirTemp("", "nbfd-")
	if err != nil {
		return nil, "", nil, fmt.Errorf("create handoff dir: %w", err)
	}
	cleanup := func() {
		if err := os.RemoveAll(dir); err != nil {
			log.Debugf("remove file drop handoff dir: %v", err)
		}
	}

	addr := filepath.Join(dir, "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: addr, Net: "unix"})
	if err != nil {
		cleanup()
		return nil, "", nil, fmt.Errorf("listen on handoff socket: %w", err)
	}
	return ln, addr, cleanup, nil
}

func dial(caller ipcauth.Identity, addr string) (net.Conn, error) {
	if !filepath.IsAbs(addr) {
		return nil, errors.New("handoff socket must be an absolute path")
	}

	conn, err := net.DialTimeout("unix", addr, connectTimeout)
	if err != nil {
		return nil, fmt.Errorf("dial handoff socket: %w", err)
	}
	ready := false
	defer func() {
		if !ready {
			closeConn(conn)
		}
	}()

	peer, err := ipcauth.PeerIdentity(conn)
	if err != nil {
		return nil, fmt.Errorf("handoff peer identity: %w", err)
	}
	if !peer.SameUser(caller) {
		return nil, fmt.Errorf("handoff socket is served by %s, not by the caller", peer)
	}

	ready = true
	return conn, nil
}

func peerIdentity(conn net.Conn) (ipcauth.Identity, error) {
	return ipcauth.PeerIdentity(conn)
}

func openEntries(entries []Entry) ([]*os.File, error) {
	files := make([]*os.File, 0, len(entries))
	ready := false
	defer func() {
		if !ready {
			closeFiles(files)
		}
	}()

	for _, e := range entries {
		f, err := openEntry(e.Local)
		if err != nil {
			return nil, err
		}
		files = append(files, f)
	}

	ready = true
	return files, nil
}

func openEntry(local string) (*os.File, error) {
	f, err := os.OpenFile(local, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			closeFiles([]*os.File{f})
		}
	}()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", local, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is no longer a regular file", local)
	}

	ready = true
	return f, nil
}

func parseRights(oob []byte) ([]*os.File, error) {
	if len(oob) == 0 {
		return nil, nil
	}
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, fmt.Errorf("parse batch control message: %w", err)
	}

	var files []*os.File
	for _, msg := range msgs {
		fds, err := unix.ParseUnixRights(&msg)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			unix.CloseOnExec(fd)
			files = append(files, os.NewFile(uintptr(fd), "handoff"))
		}
	}
	return files, nil
}
