package cmd

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal/certproof"
	"github.com/netbirdio/netbird/client/internal/securitykey"
)

var postureCmd = &cobra.Command{
	Use:    "posture",
	Short:  "Posture helpers invoked by the NetBird daemon",
	Hidden: true,
}

var postureCertProofCmd = &cobra.Command{
	Use:   "cert-proof",
	Short: "Answer certificate posture challenges from the calling user's keychain",
	Long: "Reads a certificate challenge set as JSON on stdin and writes the proofs as JSON on stdout.\n" +
		"The daemon launches this in the console user's desktop session, because a login keychain\n" +
		"cannot be reached from a root daemon. Not intended to be run by hand.",
	Hidden:       true,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		// Proofs travel on stdout, so every log line has to go elsewhere.
		log.SetOutput(cmd.ErrOrStderr())
		return certproof.RunHelper(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout())
	},
}

const (
	securityKeyRPIDFlag       = "rp-id"
	securityKeyCredentialFlag = "credential"

	securityKeyCommandTimeout = 30 * time.Second
)

var (
	securityKeyRPID       string
	securityKeyCredential string
)

var postureSecurityKeyCmd = &cobra.Command{
	Use:   "security-key",
	Short: "Show the plugged-in security keys and test whether one answers without a touch",
	Long: "Lists every FIDO device plugged into this computer with its CTAP information. With\n" +
		"--rp-id and --credential it also asks for an assertion with that credential without a\n" +
		"touch or PIN, as security key posture checks do. Talks to the devices only, not to the daemon.",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, cancel := context.WithTimeout(cmd.Context(), securityKeyCommandTimeout)
		defer cancel()

		devices, err := securitykey.Inspect(ctx)
		if err != nil {
			return fmt.Errorf("inspect security keys: %w", err)
		}
		out := cmd.OutOrStdout()
		if len(devices) == 0 {
			_, _ = fmt.Fprintln(out, "No security key found.")
		}
		for _, device := range devices {
			printSecurityKey(out, device)
		}
		if securityKeyCredential == "" {
			return nil
		}
		return testSecurityKey(ctx, out, securityKeyRPID, securityKeyCredential)
	},
}

func init() {
	flags := postureSecurityKeyCmd.Flags()
	flags.StringVar(&securityKeyRPID, securityKeyRPIDFlag, "", "relying party ID the test credential was registered for")
	flags.StringVar(&securityKeyCredential, securityKeyCredentialFlag, "", "ID of the credential to test, base64url encoded")
	postureSecurityKeyCmd.MarkFlagsRequiredTogether(securityKeyRPIDFlag, securityKeyCredentialFlag)
}

func printSecurityKey(out io.Writer, device securitykey.Device) {
	p := func(label, value string) { _, _ = fmt.Fprintf(out, "  %-16s %s\n", label+":", value) }
	_, _ = fmt.Fprintln(out, device.Path)
	p("product", device.Product)
	if device.Err != nil {
		p("error", device.Err.Error())
		return
	}
	p("CTAP versions", strings.Join(device.Versions, ", "))
	p("AAGUID", hex.EncodeToString(device.AAGUID))

	var options []string
	for _, name := range []string{"up", "uv", "clientPin", "alwaysUv", "rk", "plat"} {
		if value, ok := device.Options[name]; ok {
			options = append(options, fmt.Sprintf("%s=%t", name, value))
		}
	}
	p("options", strings.Join(options, " "))
}

// testSecurityKey asks the plugged-in keys for an assertion with the credential and
// prints the outcome.
func testSecurityKey(ctx context.Context, out io.Writer, rpID, credential string) error {
	id, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(credential, "="))
	if err != nil {
		return fmt.Errorf("decode --%s: %w", securityKeyCredentialFlag, err)
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("generate test nonce: %w", err)
	}

	proofs, err := securitykey.Collect(ctx, nonce, nil, []securitykey.Credential{{ID: id, RPID: rpID}})
	if err != nil {
		_, _ = fmt.Fprintf(out, "Test assertion error: %v\n", err)
	}
	if len(proofs) == 0 {
		_, _ = fmt.Fprintln(out, "Test assertion: FAILED, no security key signed with the credential.")
		return nil
	}
	for _, proof := range proofs {
		// The flags follow the 32 byte relying party ID hash.
		flags := proof.AuthenticatorData[32]
		_, _ = fmt.Fprintf(out, "Test assertion: OK (UP=%d UV=%d)\n", flags&0x01, flags>>2&0x01)
	}
	return nil
}
