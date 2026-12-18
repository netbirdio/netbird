//go:build !android && !ios && !freebsd && !js

package services

import (
	"context"
	"errors"
	"net"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal/filedrop/handoff"
	"github.com/netbirdio/netbird/client/proto"
)

func sendFileDrop(ctx context.Context, cli proto.DaemonServiceClient, req *proto.FileDropSendRequest, paths []string) (*proto.FileDropSendResponse, error) {
	if len(paths) == 0 {
		return cli.FileDropSend(ctx, req)
	}

	sel, err := handoff.Collect(paths, true)
	if err != nil {
		return nil, err
	}
	for _, skipped := range sel.Skipped {
		log.Infof("file drop skips %s: not a regular file", skipped)
	}

	sender, err := handoff.NewSender(sel)
	if err != nil {
		return nil, err
	}
	served := make(chan error, 1)
	go func() {
		served <- sender.Serve(context.Background())
	}()

	req.HandoffSocket = sender.Addr()
	resp, err := cli.FileDropSend(ctx, req)
	if err != nil {
		sender.Close()
		logHandoffEnd(<-served)
		return nil, err
	}

	go func() {
		logHandoffEnd(<-served)
		sender.Close()
	}()
	return resp, nil
}

func logHandoffEnd(err error) {
	if err != nil && !errors.Is(err, net.ErrClosed) {
		log.Warnf("file drop handoff ended: %v", err)
	}
}
