//go:build windows

package services

import (
	"context"

	"github.com/netbirdio/netbird/client/proto"
)

func sendFileDrop(ctx context.Context, cli proto.DaemonServiceClient, req *proto.FileDropSendRequest) (*proto.FileDropSendResponse, error) {
	return cli.FileDropSend(ctx, req)
}
