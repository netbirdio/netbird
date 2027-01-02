// Package handoff carries the files of a send from the sending user's process to
// the daemon: the sender lists the files as the user, and the daemon fetches
// them from the sender in batches while the transfer runs.
package handoff

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal/filedrop"
	"github.com/netbirdio/netbird/client/internal/ipcauth"
)

const (
	batchSize        = 64
	frameHeaderBytes = 4
	maxListingBytes  = 64 << 20
	maxRequestBytes  = 1024
	maxReplyBytes    = 4096
	connectTimeout   = 30 * time.Second
	exchangeTimeout  = 30 * time.Second
)

// Entry is one file of a send: its path inside the offer, its local path, and its size.
type Entry struct {
	Path  string `json:"path"`
	Local string `json:"local"`
	Size  int64  `json:"size"`
}

type listing struct {
	Files   []Entry  `json:"files"`
	Sources []string `json:"sources"`
}

type batchRequest struct {
	First int `json:"first"`
}

type batchReply struct {
	First int    `json:"first"`
	Count int    `json:"count"`
	Error string `json:"error,omitempty"`
}

func encodeFrame(v any) ([]byte, error) {
	body, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("encode frame: %w", err)
	}
	if len(body) > maxListingBytes {
		return nil, fmt.Errorf("frame of %d bytes exceeds %d", len(body), maxListingBytes)
	}
	frame := make([]byte, frameHeaderBytes, frameHeaderBytes+len(body))
	binary.BigEndian.PutUint32(frame, uint32(len(body)))
	return append(frame, body...), nil
}

func writeFrame(w io.Writer, v any) error {
	frame, err := encodeFrame(v)
	if err != nil {
		return err
	}
	if _, err := w.Write(frame); err != nil {
		return fmt.Errorf("write frame: %w", err)
	}
	return nil
}

func readFrame(r io.Reader, limit int, v any) error {
	var header [frameHeaderBytes]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}
	return readFrameBody(r, header, limit, v)
}

func readFrameBody(r io.Reader, header [frameHeaderBytes]byte, limit int, v any) error {
	size := binary.BigEndian.Uint32(header[:])
	if uint64(size) > uint64(limit) {
		return fmt.Errorf("frame of %d bytes exceeds %d", size, limit)
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(r, body); err != nil {
		return fmt.Errorf("read frame: %w", err)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("decode frame: %w", err)
	}
	return nil
}

func validateListing(l listing) error {
	if len(l.Files) == 0 {
		return errors.New("handoff lists no files")
	}
	if len(l.Files) > filedrop.MaxOfferFiles || len(l.Sources) > filedrop.MaxOfferFiles {
		return fmt.Errorf("handoff lists more than %d files", filedrop.MaxOfferFiles)
	}
	for _, f := range l.Files {
		if f.Size < 0 {
			return fmt.Errorf("%s has a negative size", f.Path)
		}
		if !filepath.IsAbs(f.Local) {
			return fmt.Errorf("%s has no absolute local path", f.Path)
		}
	}
	return nil
}

func checkReply(reply batchReply, first, count int) error {
	if reply.Error != "" {
		return fmt.Errorf("sender: %s", reply.Error)
	}
	if reply.First != first || reply.Count != count {
		return fmt.Errorf("sender answered %d files from %d, asked for %d from %d", reply.Count, reply.First, count, first)
	}
	return nil
}

func checkSource(f *os.File, want Entry, offset int64) error {
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", want.Path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", want.Path)
	}
	if info.Size() != want.Size {
		return fmt.Errorf("%s changed since it was listed", want.Path)
	}
	if offset < 0 || offset > want.Size {
		return fmt.Errorf("offset %d outside %s", offset, want.Path)
	}
	return nil
}

func trustedDaemon(peer ipcauth.Identity) error {
	self, err := ipcauth.CurrentProcessIdentity()
	if err != nil {
		return fmt.Errorf("own identity: %w", err)
	}
	if peer.IsPrivileged() || peer.SameUser(self) {
		return nil
	}
	return fmt.Errorf("handoff reached by %s, not by the daemon", peer)
}

func closeConn(conn net.Conn) {
	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Debugf("close file drop handoff connection: %v", err)
	}
}

func closeFiles(files []*os.File) {
	for _, f := range files {
		if err := f.Close(); err != nil {
			log.Debugf("close file drop handoff file: %v", err)
		}
	}
}
