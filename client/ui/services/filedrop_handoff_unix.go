//go:build (linux || darwin) && !android && !ios

package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/netbirdio/netbird/client/proto"
)

const fileDropHandoffTimeout = 30 * time.Second

type fileDropHandoffHeader struct {
	Names []string `json:"names"`
}

func sendFileDrop(ctx context.Context, cli proto.DaemonServiceClient, req *proto.FileDropSendRequest) (*proto.FileDropSendResponse, error) {
	if len(req.GetPaths()) == 0 {
		return cli.FileDropSend(ctx, req)
	}

	files, err := openFileDropFiles(req.GetPaths())
	if err != nil {
		return nil, err
	}
	defer closeFileDropFiles(files)

	dir, err := os.MkdirTemp("", "nbfd-")
	if err != nil {
		return nil, fmt.Errorf("create handoff dir: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			log.Debugf("remove file drop handoff dir: %v", err)
		}
	}()

	socket := filepath.Join(dir, "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("listen on handoff socket: %w", err)
	}

	served := make(chan error, 1)
	go func() {
		served <- serveFileDropHandoff(ln, files)
	}()

	resp, err := cli.FileDropSend(ctx, &proto.FileDropSendRequest{
		PeerKey:       req.GetPeerKey(),
		Text:          req.GetText(),
		HandoffSocket: socket,
	})

	if closeErr := ln.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
		log.Debugf("close file drop handoff listener: %v", closeErr)
	}
	if serveErr := <-served; serveErr != nil && !errors.Is(serveErr, net.ErrClosed) {
		log.Debugf("file drop handoff: %v", serveErr)
	}

	if err != nil {
		return nil, err
	}
	return resp, nil
}

func openFileDropFiles(paths []string) ([]*os.File, error) {
	files := make([]*os.File, 0, len(paths))
	for _, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			closeFileDropFiles(files)
			return nil, err
		}
		files = append(files, f)

		info, err := f.Stat()
		if err != nil {
			closeFileDropFiles(files)
			return nil, fmt.Errorf("stat %s: %w", path, err)
		}
		if !info.Mode().IsRegular() {
			closeFileDropFiles(files)
			return nil, fmt.Errorf("%s is not a regular file", path)
		}
	}
	return files, nil
}

func serveFileDropHandoff(ln *net.UnixListener, files []*os.File) error {
	if err := ln.SetDeadline(time.Now().Add(fileDropHandoffTimeout)); err != nil {
		return fmt.Errorf("set accept deadline: %w", err)
	}

	conn, err := ln.AcceptUnix()
	if err != nil {
		return err
	}
	defer func() {
		if err := conn.Close(); err != nil {
			log.Debugf("close file drop handoff connection: %v", err)
		}
	}()

	if err := conn.SetDeadline(time.Now().Add(fileDropHandoffTimeout)); err != nil {
		return fmt.Errorf("set handoff deadline: %w", err)
	}

	header := fileDropHandoffHeader{Names: make([]string, 0, len(files))}
	fds := make([]int, 0, len(files))
	for _, f := range files {
		header.Names = append(header.Names, filepath.Base(f.Name()))
		fds = append(fds, int(f.Fd()))
	}

	data, err := json.Marshal(header)
	if err != nil {
		return fmt.Errorf("encode handoff header: %w", err)
	}

	n, _, err := conn.WriteMsgUnix(data, unix.UnixRights(fds...), nil)
	if err != nil {
		return fmt.Errorf("send handoff: %w", err)
	}
	if n < len(data) {
		if _, err := conn.Write(data[n:]); err != nil {
			return fmt.Errorf("send handoff header: %w", err)
		}
	}
	return nil
}

func closeFileDropFiles(files []*os.File) {
	for _, f := range files {
		if err := f.Close(); err != nil {
			log.Debugf("close file drop file: %v", err)
		}
	}
}
