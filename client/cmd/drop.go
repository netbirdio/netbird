package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/hashicorp/go-multierror"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"google.golang.org/grpc/status"

	nberrors "github.com/netbirdio/netbird/client/errors"
	"github.com/netbirdio/netbird/client/proto"
)

const (
	dropShortIDLen  = 8
	dropPreviewLen  = 40
	dropTimeLayout  = "2006-01-02 15:04"
	dropUnknownPeer = "unknown peer"
)

var (
	dropRecursive bool
	dropText      string
	dropSecret    bool
	dropAll       bool
	dropMode      string
	dropDest      string
)

var (
	dropStateNames = map[proto.FileDropState]string{
		proto.FileDropState_FILE_DROP_STATE_PENDING:      "pending",
		proto.FileDropState_FILE_DROP_STATE_TRANSFERRING: "transferring",
		proto.FileDropState_FILE_DROP_STATE_COMPLETED:    "completed",
		proto.FileDropState_FILE_DROP_STATE_DECLINED:     "declined",
		proto.FileDropState_FILE_DROP_STATE_EXPIRED:      "expired",
		proto.FileDropState_FILE_DROP_STATE_CANCELLED:    "cancelled",
		proto.FileDropState_FILE_DROP_STATE_FAILED:       "failed",
	}
	dropModeNames = map[proto.FileDropMode]string{
		proto.FileDropMode_FILE_DROP_MODE_OFF:  "off",
		proto.FileDropMode_FILE_DROP_MODE_ASK:  "ask",
		proto.FileDropMode_FILE_DROP_MODE_AUTO: "auto",
	}
	dropRuleNames = map[proto.FileDropRule]string{
		proto.FileDropRule_FILE_DROP_RULE_DEFAULT: "default",
		proto.FileDropRule_FILE_DROP_RULE_ALWAYS:  "always",
		proto.FileDropRule_FILE_DROP_RULE_BLOCK:   "block",
	}
)

var dropCmd = &cobra.Command{
	Use:   "drop",
	Short: "Send files and text to peers and manage transfers",
	Long:  "Send files, folders or a text to another peer over the NetBird network, and accept, reject or review transfers. Transfer IDs may be shortened to any unique prefix.",
}

var dropSendCmd = &cobra.Command{
	Use:   "send <peer> [path...]",
	Short: "Send files, folders or a text to a peer",
	Long: "Send files, folders (with -r) or a text to a peer named by its name, FQDN, IP or public key.\n" +
		"The command waits until the transfer ends and must keep running until then; Ctrl+C cancels the transfer.",
	Example: "  netbird drop send laptop report.pdf '*.png'\n" +
		"  netbird drop send laptop -r photos\n" +
		"  netbird drop send laptop --text \"see you at 5\"\n" +
		"  netbird drop send laptop --text - --secret < token.txt",
	Args: cobra.MinimumNArgs(1),
	RunE: dropSend,
}

var dropListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List transfers, newest first",
	Args:    cobra.NoArgs,
	RunE:    dropList,
}

var dropShowCmd = &cobra.Command{
	Use:   "show <id>",
	Short: "Show a transfer in detail, including a received text",
	Args:  cobra.ExactArgs(1),
	RunE:  dropShow,
}

var dropAcceptCmd = &cobra.Command{
	Use:   "accept <id...>|--all",
	Short: "Accept pending incoming transfers",
	RunE: func(cmd *cobra.Command, args []string) error {
		return dropDecide(cmd, args, true)
	},
}

var dropRejectCmd = &cobra.Command{
	Use:   "reject <id...>|--all",
	Short: "Reject pending incoming transfers",
	RunE: func(cmd *cobra.Command, args []string) error {
		return dropDecide(cmd, args, false)
	},
}

var dropCancelCmd = &cobra.Command{
	Use:   "cancel <id...>",
	Short: "Cancel transfers in either direction",
	Args:  cobra.MinimumNArgs(1),
	RunE:  dropCancel,
}

var dropRemoveCmd = &cobra.Command{
	Use:     "rm <id...>",
	Aliases: []string{"remove"},
	Short:   "Remove transfers from the history",
	Args:    cobra.MinimumNArgs(1),
	RunE:    dropRemove,
}

var dropSettingsCmd = &cobra.Command{
	Use:     "settings",
	Short:   "Show or change how incoming transfers are handled",
	Long:    "Without flags, prints the receiving mode, the destination folder and the per-peer rules.",
	Example: "  netbird drop settings\n  netbird drop settings --mode ask --dest ~/Downloads/NetBird",
	Args:    cobra.NoArgs,
	RunE:    dropSettings,
}

var dropRuleCmd = &cobra.Command{
	Use:   "rule <peer> always|block|default",
	Short: "Always accept or always block a peer, or return it to the mode",
	Args:  cobra.ExactArgs(2),
	RunE:  dropRule,
}

func init() {
	dropSendCmd.Flags().BoolVarP(&dropRecursive, "recursive", "r", false, "Send folders with their contents")
	dropSendCmd.Flags().StringVar(&dropText, "text", "", "Send this text instead of files; - reads it from stdin")
	dropSendCmd.Flags().BoolVar(&dropSecret, "secret", false, "Keep the text in memory only and mask it in the UI")
	dropAcceptCmd.Flags().BoolVar(&dropAll, "all", false, "Accept every pending incoming transfer")
	dropRejectCmd.Flags().BoolVar(&dropAll, "all", false, "Reject every pending incoming transfer")
	dropSettingsCmd.Flags().StringVar(&dropMode, "mode", "", "Receiving mode: off, ask or auto")
	dropSettingsCmd.Flags().StringVar(&dropDest, "dest", "", "Folder received files are saved to")

	dropCmd.AddCommand(dropSendCmd, dropListCmd, dropShowCmd, dropAcceptCmd, dropRejectCmd,
		dropCancelCmd, dropRemoveCmd, dropSettingsCmd, dropRuleCmd)
}

func dropList(cmd *cobra.Command, _ []string) error {
	client, done, err := dropClient(cmd)
	if err != nil {
		return err
	}
	defer done()

	transfers, err := listDropTransfers(cmd.Context(), client)
	if err != nil {
		return err
	}
	if len(transfers) == 0 {
		cmd.Println("No transfers.")
		return nil
	}

	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tDIRECTION\tSTATE\tPEER\tCONTENT\tFILES\tSIZE\tCREATED")
	for _, t := range transfers {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			shortDropID(t.GetId()),
			dropDirection(t),
			dropStateName(t.GetState()),
			dropPeerName(t),
			dropPreview(t),
			dropFileCount(t),
			dropSize(t),
			t.GetCreatedAt().AsTime().Local().Format(dropTimeLayout),
		)
	}
	return w.Flush()
}

func dropShow(cmd *cobra.Command, args []string) error {
	client, done, err := dropClient(cmd)
	if err != nil {
		return err
	}
	defer done()

	transfers, err := listDropTransfers(cmd.Context(), client)
	if err != nil {
		return err
	}
	id, err := resolveDropID(transfers, args[0])
	if err != nil {
		return err
	}
	t := findDropTransfer(transfers, id)

	out := cmd.OutOrStdout()
	if err := writeDropDetails(out, t); err != nil {
		return err
	}
	if t.GetKind() != proto.FileDropKind_FILE_DROP_KIND_TEXT {
		return nil
	}
	if t.GetText() == "" {
		fmt.Fprintln(out, "\nThe text is no longer available.")
		return nil
	}
	fmt.Fprintf(out, "\n%s\n", t.GetText())
	return nil
}

func dropDecide(cmd *cobra.Command, args []string, accept bool) error {
	if dropAll == (len(args) > 0) {
		return errors.New("give transfer IDs or --all")
	}

	client, done, err := dropClient(cmd)
	if err != nil {
		return err
	}
	defer done()

	transfers, err := listDropTransfers(cmd.Context(), client)
	if err != nil {
		return err
	}
	ids, err := dropDecisionTargets(transfers, args, dropAll)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		cmd.Println("No pending incoming transfers.")
		return nil
	}

	verb := "Rejected"
	if accept {
		verb = "Accepted"
	}
	return applyDrop(cmd, transfers, ids, verb, func(ctx context.Context, id string) error {
		_, err := client.FileDropDecide(ctx, &proto.FileDropDecideRequest{TransferId: id, Accept: accept})
		return err
	})
}

func dropCancel(cmd *cobra.Command, args []string) error {
	return dropEach(cmd, args, "Cancelled", func(ctx context.Context, client proto.DaemonServiceClient, id string) error {
		_, err := client.FileDropCancel(ctx, &proto.FileDropCancelRequest{TransferId: id})
		return err
	})
}

func dropRemove(cmd *cobra.Command, args []string) error {
	return dropEach(cmd, args, "Removed", func(ctx context.Context, client proto.DaemonServiceClient, id string) error {
		_, err := client.FileDropDeleteTransfer(ctx, &proto.FileDropDeleteTransferRequest{TransferId: id})
		return err
	})
}

func dropEach(cmd *cobra.Command, args []string, verb string, call func(context.Context, proto.DaemonServiceClient, string) error) error {
	client, done, err := dropClient(cmd)
	if err != nil {
		return err
	}
	defer done()

	transfers, err := listDropTransfers(cmd.Context(), client)
	if err != nil {
		return err
	}
	ids, err := resolveDropIDs(transfers, args)
	if err != nil {
		return err
	}
	return applyDrop(cmd, transfers, ids, verb, func(ctx context.Context, id string) error {
		return call(ctx, client, id)
	})
}

func dropSettings(cmd *cobra.Command, _ []string) error {
	client, done, err := dropClient(cmd)
	if err != nil {
		return err
	}
	defer done()

	settings, err := client.FileDropGetSettings(cmd.Context(), &proto.FileDropGetSettingsRequest{})
	if err != nil {
		return dropRPCError("read settings", err)
	}

	modeSet, destSet := cmd.Flags().Changed("mode"), cmd.Flags().Changed("dest")
	if !modeSet && !destSet {
		return writeDropSettings(cmd.OutOrStdout(), settings, dropPeerNames(cmd.Context(), client))
	}

	req := &proto.FileDropSetSettingsRequest{Mode: settings.GetMode(), DestinationDir: settings.GetDestinationDir()}
	if modeSet {
		mode, err := parseDropMode(dropMode)
		if err != nil {
			return err
		}
		req.Mode = mode
	}
	if destSet {
		dest, err := filepath.Abs(dropDest)
		if err != nil {
			return fmt.Errorf("resolve %s: %w", dropDest, err)
		}
		req.DestinationDir = dest
	}

	if _, err := client.FileDropSetSettings(cmd.Context(), req); err != nil {
		return dropRPCError("change settings", err)
	}
	cmd.Println("File drop settings updated.")
	return nil
}

func dropRule(cmd *cobra.Command, args []string) error {
	rule, err := parseDropRule(args[1])
	if err != nil {
		return err
	}

	client, done, err := dropClient(cmd)
	if err != nil {
		return err
	}
	defer done()

	peers, err := listDropPeers(cmd.Context(), client)
	if err != nil {
		return err
	}
	peer, err := matchDropPeer(peers, args[0])
	if err != nil {
		return err
	}

	req := &proto.FileDropSetPeerRuleRequest{PeerKey: peer.GetPubKey(), Rule: rule}
	if _, err := client.FileDropSetPeerRule(cmd.Context(), req); err != nil {
		return dropRPCError("set peer rule", err)
	}
	cmd.Printf("Rule for %s set to %s.\n", dropPeerLabel(peer), args[1])
	return nil
}

func applyDrop(cmd *cobra.Command, transfers []*proto.FileDropTransfer, ids []string, verb string, call func(context.Context, string) error) error {
	var merr *multierror.Error
	for _, id := range ids {
		if err := call(cmd.Context(), id); err != nil {
			merr = multierror.Append(merr, fmt.Errorf("%s: %s", shortDropID(id), status.Convert(err).Message()))
			continue
		}
		cmd.Printf("%s %s\n", verb, dropDescription(findDropTransfer(transfers, id), id))
	}
	return nberrors.FormatErrorOrNil(merr)
}

func dropClient(cmd *cobra.Command) (proto.DaemonServiceClient, func(), error) {
	conn, err := getClient(cmd)
	if err != nil {
		return nil, nil, err
	}
	done := func() {
		if err := conn.Close(); err != nil {
			log.Debugf("failed to close daemon connection: %v", err)
		}
	}
	return proto.NewDaemonServiceClient(conn), done, nil
}

func listDropTransfers(ctx context.Context, client proto.DaemonServiceClient) ([]*proto.FileDropTransfer, error) {
	resp, err := client.FileDropListTransfers(ctx, &proto.FileDropListTransfersRequest{})
	if err != nil {
		return nil, dropRPCError("list transfers", err)
	}
	return resp.GetTransfers(), nil
}

func listDropPeers(ctx context.Context, client proto.DaemonServiceClient) ([]*proto.PeerState, error) {
	resp, err := client.Status(ctx, &proto.StatusRequest{GetFullPeerStatus: true})
	if err != nil {
		return nil, dropRPCError("list peers", err)
	}
	return resp.GetFullStatus().GetPeers(), nil
}

func dropPeerNames(ctx context.Context, client proto.DaemonServiceClient) map[string]string {
	peers, err := listDropPeers(ctx, client)
	if err != nil {
		log.Debugf("failed to list peers for their names: %v", err)
		return nil
	}
	names := make(map[string]string, len(peers))
	for _, p := range peers {
		names[p.GetPubKey()] = dropPeerLabel(p)
	}
	return names
}

func writeDropSettings(out io.Writer, settings *proto.FileDropGetSettingsResponse, names map[string]string) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "Mode:\t%s\n", dropModeNames[settings.GetMode()])
	dest := settings.GetDestinationDir()
	if dest == "" {
		dest = "not set, incoming files are refused until one is set with --dest"
	}
	fmt.Fprintf(w, "Destination:\t%s\n", dest)

	rules := settings.GetPeerRules()
	if len(rules) == 0 {
		fmt.Fprintln(w, "Peer rules:\tnone")
		return w.Flush()
	}

	keys := make([]string, 0, len(rules))
	for key := range rules {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	fmt.Fprintln(w, "Peer rules:")
	for _, key := range keys {
		name := names[key]
		if name == "" {
			name = key
		}
		fmt.Fprintf(w, "  %s\t%s\n", name, dropRuleNames[rules[key]])
	}
	return w.Flush()
}

func writeDropDetails(out io.Writer, t *proto.FileDropTransfer) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "ID:\t%s\n", t.GetId())
	if t.GetOutgoing() {
		fmt.Fprintf(w, "Sent to:\t%s\n", dropPeerName(t))
	} else {
		fmt.Fprintf(w, "Received from:\t%s\n", dropPeerName(t))
	}
	fmt.Fprintf(w, "State:\t%s\n", dropStateName(t.GetState()))
	fmt.Fprintf(w, "Created:\t%s\n", t.GetCreatedAt().AsTime().Local().Format(dropTimeLayout))
	fmt.Fprintf(w, "Content:\t%s\n", dropSummary(t))
	if t.GetState() == proto.FileDropState_FILE_DROP_STATE_TRANSFERRING {
		fmt.Fprintf(w, "Progress:\t%s / %s\n", formatDropBytes(t.GetTransferred()), formatDropBytes(t.GetTotalSize()))
	}
	if msg := dropFailure(t); msg != "" {
		fmt.Fprintf(w, "Error:\t%s\n", msg)
	}
	writeDropPaths(w, "Sources:", t.GetSources())
	writeDropPaths(w, "Saved to:", t.GetDeliveredPaths())
	return w.Flush()
}

func writeDropPaths(w io.Writer, label string, paths []string) {
	for i, p := range paths {
		if i > 0 {
			label = ""
		}
		fmt.Fprintf(w, "%s\t%s\n", label, p)
	}
}

func dropDecisionTargets(transfers []*proto.FileDropTransfer, args []string, all bool) ([]string, error) {
	if !all {
		return resolveDropIDs(transfers, args)
	}
	var ids []string
	for _, t := range transfers {
		if !t.GetOutgoing() && t.GetState() == proto.FileDropState_FILE_DROP_STATE_PENDING {
			ids = append(ids, t.GetId())
		}
	}
	return ids, nil
}

func resolveDropIDs(transfers []*proto.FileDropTransfer, prefixes []string) ([]string, error) {
	ids := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		id, err := resolveDropID(transfers, prefix)
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func resolveDropID(transfers []*proto.FileDropTransfer, prefix string) (string, error) {
	if prefix == "" {
		return "", errors.New("empty transfer ID")
	}
	match := ""
	for _, t := range transfers {
		if !strings.HasPrefix(t.GetId(), prefix) {
			continue
		}
		if match != "" {
			return "", fmt.Errorf("%s matches more than one transfer, give more of its ID", prefix)
		}
		match = t.GetId()
	}
	if match == "" {
		return "", fmt.Errorf("no transfer %s", prefix)
	}
	return match, nil
}

func findDropTransfer(transfers []*proto.FileDropTransfer, id string) *proto.FileDropTransfer {
	for _, t := range transfers {
		if t.GetId() == id {
			return t
		}
	}
	return nil
}

func matchDropPeer(peers []*proto.PeerState, query string) (*proto.PeerState, error) {
	var found []*proto.PeerState
	for _, p := range peers {
		if p.GetPubKey() == query {
			return p, nil
		}
		if dropPeerMatches(p, query) {
			found = append(found, p)
		}
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("no peer matches %s", query)
	case 1:
		return found[0], nil
	default:
		return nil, fmt.Errorf("%s matches %d peers, use the FQDN, IP or key", query, len(found))
	}
}

func dropPeerMatches(p *proto.PeerState, query string) bool {
	if addr, err := netip.ParseAddr(query); err == nil {
		addr = addr.Unmap()
		return addr == dropPeerAddr(p.GetIP()) || addr == dropPeerAddr(p.GetIpv6())
	}

	name := strings.TrimSuffix(strings.ToLower(query), ".")
	fqdn := strings.TrimSuffix(strings.ToLower(p.GetFqdn()), ".")
	if fqdn == "" {
		return false
	}
	host, _, _ := strings.Cut(fqdn, ".")
	return name == fqdn || name == host
}

func dropPeerAddr(s string) netip.Addr {
	if prefix, err := netip.ParsePrefix(s); err == nil {
		return prefix.Addr().Unmap()
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap()
	}
	return netip.Addr{}
}

func dropPeerLabel(p *proto.PeerState) string {
	if fqdn := strings.TrimSuffix(p.GetFqdn(), "."); fqdn != "" {
		return fqdn
	}
	return p.GetPubKey()
}

func dropPeerName(t *proto.FileDropTransfer) string {
	if t.GetPeerName() != "" {
		return t.GetPeerName()
	}
	return dropUnknownPeer
}

func parseDropMode(s string) (proto.FileDropMode, error) {
	for mode, name := range dropModeNames {
		if name == s {
			return mode, nil
		}
	}
	return 0, fmt.Errorf("unknown mode %q, use off, ask or auto", s)
}

func parseDropRule(s string) (proto.FileDropRule, error) {
	for rule, name := range dropRuleNames {
		if name == s {
			return rule, nil
		}
	}
	return 0, fmt.Errorf("unknown rule %q, use always, block or default", s)
}

func shortDropID(id string) string {
	return id[:min(dropShortIDLen, len(id))]
}

func dropDirection(t *proto.FileDropTransfer) string {
	if t.GetOutgoing() {
		return "sent"
	}
	return "received"
}

func dropStateName(state proto.FileDropState) string {
	if name, ok := dropStateNames[state]; ok {
		return name
	}
	return state.String()
}

func dropFinished(state proto.FileDropState) bool {
	return state != proto.FileDropState_FILE_DROP_STATE_PENDING && state != proto.FileDropState_FILE_DROP_STATE_TRANSFERRING
}

func dropFailure(t *proto.FileDropTransfer) string {
	if t.GetReason() == proto.FileDropReason_FILE_DROP_REASON_UNREACHABLE {
		return "the peer could not be reached"
	}
	return t.GetError()
}

func dropLabel(t *proto.FileDropTransfer) string {
	if t.GetKind() == proto.FileDropKind_FILE_DROP_KIND_TEXT {
		if t.GetSecret() {
			return "a secret text"
		}
		return "a text"
	}

	names := t.GetEntries()
	if len(names) == 0 {
		return fmt.Sprintf("%d files", t.GetFileCount())
	}
	label := strings.Join(names, ", ")
	if more := int(t.GetEntryCount()) - len(names); more > 0 {
		label += fmt.Sprintf(" (+%d more)", more)
	}
	return label
}

func dropSummary(t *proto.FileDropTransfer) string {
	switch t.GetKind() {
	case proto.FileDropKind_FILE_DROP_KIND_TEXT:
		return dropLabel(t)
	case proto.FileDropKind_FILE_DROP_KIND_FILE:
		return fmt.Sprintf("%s, %s", dropLabel(t), formatDropBytes(t.GetTotalSize()))
	}
	files := "files"
	if t.GetFileCount() == 1 {
		files = "file"
	}
	return fmt.Sprintf("%s, %d %s, %s", dropLabel(t), t.GetFileCount(), files, formatDropBytes(t.GetTotalSize()))
}

func dropDescription(t *proto.FileDropTransfer, id string) string {
	if t == nil {
		return shortDropID(id)
	}
	peer := "from"
	if t.GetOutgoing() {
		peer = "to"
	}
	return fmt.Sprintf("%s: %s %s %s", shortDropID(id), dropSummary(t), peer, dropPeerName(t))
}

func dropPreview(t *proto.FileDropTransfer) string {
	if t.GetKind() != proto.FileDropKind_FILE_DROP_KIND_TEXT {
		return dropLabel(t)
	}
	if t.GetSecret() {
		return "(secret)"
	}
	text := strings.Join(strings.Fields(t.GetText()), " ")
	if text == "" {
		return "(text)"
	}
	if runes := []rune(text); len(runes) > dropPreviewLen {
		text = string(runes[:dropPreviewLen]) + "..."
	}
	return fmt.Sprintf("%q", text)
}

func dropFileCount(t *proto.FileDropTransfer) string {
	if t.GetKind() == proto.FileDropKind_FILE_DROP_KIND_TEXT {
		return "-"
	}
	return strconv.Itoa(int(t.GetFileCount()))
}

func dropSize(t *proto.FileDropTransfer) string {
	if t.GetKind() == proto.FileDropKind_FILE_DROP_KIND_TEXT {
		return "-"
	}
	return formatDropBytes(t.GetTotalSize())
}

func formatDropBytes(n int64) string {
	const unit = 1000
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "kMGTPE"[exp])
}

func dropRPCError(action string, err error) error {
	return fmt.Errorf("%s: %s", action, status.Convert(err).Message())
}
