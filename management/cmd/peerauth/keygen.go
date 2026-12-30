// Package peerauthcmd provides the peer auth commands of the management and combined binaries.
package peerauthcmd

import (
	"encoding/base64"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/netbirdio/netbird/shared/peerauth"
)

// NewKeygenCommand returns the command that creates Management's peer auth signing key.
func NewKeygenCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "peer-auth-keygen <file>",
		Short: "Create a peer auth signing key",
		Long: `Creates Management's ML-DSA-44 + Ed25519 peer auth signing key in a new file, and prints
its key ID and the public key Relay and Signal take in --peer-auth-public-keys.
An existing file is never replaced.`,
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			key, err := peerauth.CreateSigningKeyFile(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			pub := key.Public()
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "key id: %d\npublic key: %s\n",
				pub.ID(), base64.StdEncoding.EncodeToString(pub.Bytes()))
			return err
		},
	}
}
