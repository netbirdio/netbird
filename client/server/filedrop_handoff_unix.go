//go:build linux || darwin || freebsd

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/netbirdio/netbird/client/internal/filedrop"
	"github.com/netbirdio/netbird/client/internal/ipcauth"
)

const (
	fileDropHandoffTimeout   = 10 * time.Second
	fileDropHandoffMaxFiles  = 64
	fileDropHandoffMaxHeader = 64 * 1024
)

type fileDropHandoffHeader struct {
	Names []string `json:"names"`
}

func receiveFileDropHandoff(caller ipcauth.Identity, socketPath string) ([]filedrop.Payload, error) {
	if !filepath.IsAbs(socketPath) {
		return nil, errors.New("handoff socket must be an absolute path")
	}

	conn, err := net.DialTimeout("unix", socketPath, fileDropHandoffTimeout)
	if err != nil {
		return nil, fmt.Errorf("dial handoff socket: %w", err)
	}
	defer func() {
		if err := conn.Close(); err != nil {
			log.Debugf("close file drop handoff connection: %v", err)
		}
	}()

	peer, err := ipcauth.PeerIdentity(conn)
	if err != nil {
		return nil, fmt.Errorf("handoff peer identity: %w", err)
	}
	if peer.UID != caller.UID {
		return nil, fmt.Errorf("handoff socket is served by uid %d, not the caller", peer.UID)
	}

	if err := conn.SetDeadline(time.Now().Add(fileDropHandoffTimeout)); err != nil {
		return nil, fmt.Errorf("set handoff deadline: %w", err)
	}

	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, fmt.Errorf("handoff connection is %T, not a unix socket", conn)
	}

	files, header, err := readFileDropHandoff(uc)
	if err != nil {
		return nil, err
	}

	payloads, err := handoffPayloads(files, header)
	if err != nil {
		closeHandoffFiles(files)
		return nil, err
	}
	return payloads, nil
}

func readFileDropHandoff(conn *net.UnixConn) ([]*os.File, fileDropHandoffHeader, error) {
	var header fileDropHandoffHeader

	buf := make([]byte, fileDropHandoffMaxHeader)
	oob := make([]byte, unix.CmsgSpace(fileDropHandoffMaxFiles*4))
	n, oobn, flags, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, header, fmt.Errorf("read handoff: %w", err)
	}

	files, err := handoffFiles(oob[:oobn])
	if err != nil {
		return nil, header, err
	}
	if flags&unix.MSG_CTRUNC != 0 {
		closeHandoffFiles(files)
		return nil, header, fmt.Errorf("handoff carries more than %d files", fileDropHandoffMaxFiles)
	}

	data := bytes.NewBuffer(buf[:n])
	rest := io.LimitReader(conn, int64(fileDropHandoffMaxHeader-n)+1)
	if _, err := data.ReadFrom(rest); err != nil {
		closeHandoffFiles(files)
		return nil, header, fmt.Errorf("read handoff header: %w", err)
	}
	if data.Len() > fileDropHandoffMaxHeader {
		closeHandoffFiles(files)
		return nil, header, errors.New("handoff header too large")
	}

	if err := json.Unmarshal(data.Bytes(), &header); err != nil {
		closeHandoffFiles(files)
		return nil, header, fmt.Errorf("parse handoff header: %w", err)
	}
	return files, header, nil
}

func handoffFiles(oob []byte) ([]*os.File, error) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, fmt.Errorf("parse handoff control message: %w", err)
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

func handoffPayloads(files []*os.File, header fileDropHandoffHeader) ([]filedrop.Payload, error) {
	if len(files) == 0 {
		return nil, errors.New("handoff carries no files")
	}
	if len(files) != len(header.Names) {
		return nil, fmt.Errorf("handoff carries %d files for %d names", len(files), len(header.Names))
	}

	payloads := make([]filedrop.Payload, 0, len(files))
	for i, f := range files {
		payload, err := handoffPayload(f, header.Names[i])
		if err != nil {
			return nil, err
		}
		payloads = append(payloads, payload)
	}
	return payloads, nil
}

func handoffPayload(f *os.File, name string) (filedrop.Payload, error) {
	name = filepath.Base(name)
	if name == "" || name == "." || name == string(filepath.Separator) {
		return filedrop.Payload{}, errors.New("handoff file has no name")
	}

	info, err := f.Stat()
	if err != nil {
		return filedrop.Payload{}, fmt.Errorf("stat %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return filedrop.Payload{}, fmt.Errorf("%s is not a regular file", name)
	}

	size := info.Size()
	var once sync.Once
	return filedrop.Payload{
		Meta: filedrop.FileMeta{
			Name:        name,
			Size:        size,
			ContentType: mime.TypeByExtension(filepath.Ext(name)),
		},
		Open: func(offset int64) (io.ReadCloser, error) {
			if offset < 0 || offset > size {
				return nil, fmt.Errorf("offset %d outside %s", offset, name)
			}
			return io.NopCloser(io.NewSectionReader(f, offset, size-offset)), nil
		},
		Release: func() {
			once.Do(func() {
				if err := f.Close(); err != nil {
					log.Debugf("close file drop handoff file %s: %v", name, err)
				}
			})
		},
	}, nil
}

func closeHandoffFiles(files []*os.File) {
	for _, f := range files {
		if err := f.Close(); err != nil {
			log.Debugf("close file drop handoff file: %v", err)
		}
	}
}
