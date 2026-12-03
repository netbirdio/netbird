package cmd

// The flag names map to NB_ENABLE_PQ_MLKEM and NB_PQ_MLKEM_STRICT in the CLI
// environment, the same variables the daemon reads.
const (
	enablePQMLKEMFlag = "enable-pq-mlkem"
	pqMLKEMStrictFlag = "pq-mlkem-strict"
)

var (
	pqMLKEMEnabled bool
	pqMLKEMStrict  bool
)

func init() {
	upCmd.PersistentFlags().BoolVar(&pqMLKEMEnabled, enablePQMLKEMFlag, false,
		"[Experimental] Enable the ML-KEM post-quantum key exchange. Peers that support it derive the WireGuard preshared key from a hybrid X25519 + ML-KEM-1024 exchange; "+
			"others connect classically unless strict mode is on. Turns Rosenpass off.\n"+
			"NB_ENABLE_PQ_MLKEM in the daemon environment overrides the saved value.")
	upCmd.PersistentFlags().BoolVar(&pqMLKEMStrict, pqMLKEMStrictFlag, false,
		"[Experimental] Block traffic to a peer until the ML-KEM key is established, so no peer is reached without post-quantum protection. "+
			"Applies only while ML-KEM is enabled, whether by --"+enablePQMLKEMFlag+", the saved profile, NB_ENABLE_PQ_MLKEM or MDM.\n"+
			"NB_PQ_MLKEM_STRICT in the daemon environment overrides the saved value.")
}
