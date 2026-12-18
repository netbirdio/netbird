package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/netbirdio/netbird/client/internal/filedrop"
	"github.com/netbirdio/netbird/client/internal/filedrop/handoff"
	"github.com/netbirdio/netbird/client/proto"
)

const (
	dropPollInterval  = 500 * time.Millisecond
	dropCancelTimeout = 5 * time.Second
)

type dropProgress struct {
	out   io.Writer
	tty   bool
	state string
	width int
}

func newDropProgress(out io.Writer) *dropProgress {
	tty := false
	if f, ok := out.(*os.File); ok {
		tty = term.IsTerminal(int(f.Fd()))
	}
	return &dropProgress{out: out, tty: tty}
}

func (p *dropProgress) show(t *proto.FileDropTransfer, peer string) {
	if dropFinished(t.GetState()) {
		line := ""
		if t.GetState() == proto.FileDropState_FILE_DROP_STATE_COMPLETED {
			line = fmt.Sprintf("Sent %s to %s.", dropSummary(t), peer)
		}
		p.finish(line)
		return
	}

	live, stateLine := dropProgressLines(t, peer)
	if p.tty {
		p.redraw(live)
		return
	}
	if state := dropStateName(t.GetState()); state != p.state {
		p.state = state
		fmt.Fprintln(p.out, stateLine)
	}
}

func (p *dropProgress) finish(line string) {
	if p.tty && p.width > 0 {
		fmt.Fprint(p.out, "\r"+strings.Repeat(" ", p.width)+"\r")
		p.width = 0
	}
	if line != "" {
		fmt.Fprintln(p.out, line)
	}
}

func (p *dropProgress) redraw(line string) {
	pad := strings.Repeat(" ", max(0, p.width-len(line)))
	fmt.Fprint(p.out, "\r"+line+pad)
	p.width = len(line)
}

func dropSend(cmd *cobra.Command, args []string) error {
	textSet := cmd.Flags().Changed("text")
	paths := args[1:]
	if err := checkDropSendArgs(textSet, paths); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	client, done, err := dropClient(cmd)
	if err != nil {
		return err
	}
	defer done()

	peers, err := listDropPeers(ctx, client)
	if err != nil {
		return err
	}
	peer, err := matchDropPeer(peers, args[0])
	if err != nil {
		return err
	}

	req := &proto.FileDropSendRequest{PeerKey: peer.GetPubKey()}
	if textSet {
		text, err := readDropText(dropText, cmd.InOrStdin())
		if err != nil {
			return err
		}
		req.Text, req.Secret = text, dropSecret
	} else {
		sender, err := startDropHandoff(cmd, paths)
		if err != nil {
			return err
		}
		defer sender.Close()
		req.HandoffSocket = sender.Addr()
	}

	resp, err := client.FileDropSend(ctx, req)
	if err != nil {
		return dropRPCError("send", err)
	}
	return watchDropSend(ctx, cmd, client, resp.GetTransferId(), dropPeerLabel(peer))
}

func checkDropSendArgs(textSet bool, paths []string) error {
	switch {
	case textSet && len(paths) > 0:
		return errors.New("--text cannot be sent together with files")
	case !textSet && len(paths) == 0:
		return errors.New("give files to send or --text")
	case dropSecret && !textSet:
		return errors.New("--secret applies to --text only")
	case dropRecursive && textSet:
		return errors.New("-r applies to files only")
	}
	return nil
}

func readDropText(value string, stdin io.Reader) (string, error) {
	text := value
	if value == "-" {
		data, err := io.ReadAll(io.LimitReader(stdin, filedrop.MaxInlineTextSize+1))
		if err != nil {
			return "", fmt.Errorf("read text from stdin: %w", err)
		}
		text = string(data)
	}
	if text == "" {
		return "", errors.New("the text is empty")
	}
	if len(text) > filedrop.MaxInlineTextSize {
		return "", fmt.Errorf("the text is larger than %d bytes", filedrop.MaxInlineTextSize)
	}
	return text, nil
}

func startDropHandoff(cmd *cobra.Command, args []string) (*handoff.Sender, error) {
	paths, err := expandDropPaths(args)
	if err != nil {
		return nil, err
	}
	sel, err := handoff.Collect(paths, dropRecursive)
	if err != nil {
		return nil, err
	}
	for _, skipped := range sel.Skipped {
		cmd.PrintErrf("Skipping %s: not a regular file\n", skipped)
	}

	sender, err := handoff.NewSender(sel)
	if err != nil {
		return nil, err
	}
	go func() {
		if err := sender.Serve(context.Background()); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Debugf("file drop handoff ended: %v", err)
		}
	}()
	return sender, nil
}

func expandDropPaths(args []string) ([]string, error) {
	paths := make([]string, 0, len(args))
	for _, arg := range args {
		if !strings.ContainsAny(arg, "*?[") {
			paths = append(paths, arg)
			continue
		}
		if _, err := os.Lstat(arg); err == nil {
			paths = append(paths, arg)
			continue
		}
		matches, err := filepath.Glob(arg)
		if err != nil {
			return nil, fmt.Errorf("pattern %s: %w", arg, err)
		}
		if len(matches) == 0 {
			return nil, fmt.Errorf("%s matches nothing", arg)
		}
		paths = append(paths, matches...)
	}
	return paths, nil
}

func watchDropSend(ctx context.Context, cmd *cobra.Command, client proto.DaemonServiceClient, id, peer string) error {
	progress := newDropProgress(cmd.OutOrStdout())
	ticker := time.NewTicker(dropPollInterval)
	defer ticker.Stop()

	for {
		transfers, err := listDropTransfers(ctx, client)
		if err != nil {
			if ctx.Err() != nil {
				return cancelDropSend(client, id, progress)
			}
			progress.finish("")
			return err
		}
		t := findDropTransfer(transfers, id)
		if t == nil {
			progress.finish("")
			return errors.New("the transfer was removed from the history")
		}

		progress.show(t, peer)
		if dropFinished(t.GetState()) {
			return dropSendOutcome(t, peer)
		}

		select {
		case <-ctx.Done():
			return cancelDropSend(client, id, progress)
		case <-ticker.C:
		}
	}
}

func cancelDropSend(client proto.DaemonServiceClient, id string, progress *dropProgress) error {
	progress.finish("")

	ctx, cancel := context.WithTimeout(context.Background(), dropCancelTimeout)
	defer cancel()
	if _, err := client.FileDropCancel(ctx, &proto.FileDropCancelRequest{TransferId: id}); err != nil {
		return dropRPCError("cancel", err)
	}
	return errors.New("transfer cancelled")
}

func dropProgressLines(t *proto.FileDropTransfer, peer string) (string, string) {
	if t.GetState() == proto.FileDropState_FILE_DROP_STATE_PENDING {
		line := fmt.Sprintf("Waiting for %s to accept...", peer)
		return line, line
	}

	total := t.GetTotalSize()
	pct := int64(100)
	if total > 0 {
		pct = t.GetTransferred() * 100 / total
	}
	live := fmt.Sprintf("%s: %s / %s (%d%%)", dropLabel(t), formatDropBytes(t.GetTransferred()), formatDropBytes(total), pct)
	return live, fmt.Sprintf("Sending %s to %s...", dropSummary(t), peer)
}

func dropSendOutcome(t *proto.FileDropTransfer, peer string) error {
	switch t.GetState() {
	case proto.FileDropState_FILE_DROP_STATE_COMPLETED:
		return nil
	case proto.FileDropState_FILE_DROP_STATE_DECLINED:
		return fmt.Errorf("%s declined the transfer", peer)
	case proto.FileDropState_FILE_DROP_STATE_EXPIRED:
		return fmt.Errorf("%s did not answer in time", peer)
	case proto.FileDropState_FILE_DROP_STATE_CANCELLED:
		return errors.New("transfer cancelled")
	}
	if msg := dropFailure(t); msg != "" {
		return fmt.Errorf("transfer failed: %s", msg)
	}
	return errors.New("transfer failed")
}
