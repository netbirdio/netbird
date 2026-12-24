# pqkem: post-quantum pre-shared keys for the NetBird interface

This package gives every pair of peers a shared secret that a quantum computer cannot
recover, and hands it to WireGuard® as its pre-shared key (PSK).

## The idea in one paragraph

WireGuard builds its session keys from two things: an X25519 key exchange it runs on
every handshake, and an optional 32-byte PSK it reads from its configuration. X25519 is
safe today, but a large quantum computer could break it. Someone who records the traffic
now could then decrypt it later ("harvest now, decrypt later"). A PSK is plain symmetric
key material, which quantum computers do not break. So if both peers hold a PSK that an
eavesdropper cannot know, the recorded traffic stays secret even after X25519 falls. The
hard part is agreeing on that PSK without meeting in person. This package does it with
ML-KEM, a key exchange designed to resist quantum attacks.

## Who does what

WireGuard never creates or changes a PSK by itself. It only reads the one configured for
the peer, at every handshake. NetBird is the only writer:

1. The two peers run the ML-KEM exchange (this package) and both derive the same 32 bytes.
2. NetBird writes those bytes as the peer's PSK, through netlink for kernel WireGuard and
   through UAPI for wireguard-go.
3. WireGuard's next handshake mixes the PSK into its own X25519 exchange. Traffic only ever
   flows after a handshake, so every packet sent once the PSK is in place is protected by
   both.

```text
WireGuard X25519 (ephemeral, every handshake) ──┐
                                                ├──> session keys for the tunnel
PSK from pqkem (ML-KEM + X25519) ───────────────┘
```

## The exchange

**First exchange, over Signal.** When two peers connect, the initiator sends an offer
(ML-KEM-1024 encapsulation key and an X25519 public key) inside the Signal offer, and the
responder answers inside the Signal answer (ML-KEM ciphertext and its X25519 public key).
One round trip, about 1.6 KB each way. Both sides derive the PSK before the WireGuard
handshake, so the tunnel starts with it.

**Rotations, inside the tunnel.** After that, the peers rotate the PSK over the data
path, inside the tunnel, so Signal is not involved. A
rotation is clocked by the WireGuard rekey (about every two minutes) and only runs when
the peer exchanged real traffic recently, so an idle tunnel stops rotating. Each rotation
message carries an HMAC keyed from the current PSK, and the new PSK also mixes in the
previous one, so the keys form a chain: a rotation is accepted only from the peer that
holds the current key, or for a short while after a switch the previous one, so a
retransmitted message is not lost.

**Key derivation.** The PSK is HKDF-SHA256 over `ML-KEM secret ‖ X25519 secret` (plus the
previous PSK on rotation, and the configured pre-shared key when there is one), bound to
the full transcript and both peer identities, so a key cannot be replayed to another pair
of peers. The combiner follows
`draft-ietf-tls-ecdhe-mlkem`, with ML-KEM-1024 instead of 768 for a wider margin.

## Why X25519 + ML-KEM, if WireGuard already does X25519?

The PSK is not only a WireGuard input: it is a secret NetBird derives, programs and builds
on, so it has to be sound on its own, independently of what consumes it. A hybrid makes
the PSK as hard to obtain as the stronger of two very different problems:

- **X25519** is classical and has been attacked for decades without a practical break,
  but it falls to a quantum computer.
- **ML-KEM** resists quantum attacks, but it is young (standardised in 2024): new
  cryptanalysis or an implementation flaw is a real risk.

Using ML-KEM alone would bet the PSK on the young algorithm. Concretely, the hybrid
matters because:

1. **The PSK authenticates the rotation chain.** Every rotation is keyed from the current
   PSK. If the PSK rested on ML-KEM alone, a future break of ML-KEM would let an attacker
   derive it and take over the rotations.
2. **The PSK exists before the tunnel does.** The first PSK is agreed over Signal and
   programmed before WireGuard's first handshake, so it must already stand as a complete
   secret at that point, not rely on a later step to be completed.
3. **The library knows nothing about WireGuard.** It outputs a hybrid secret that holds
   whatever consumes it, which is the standard hybrid construction
   (`draft-ietf-tls-ecdhe-mlkem`, the scheme TLS uses for post-quantum key exchange).
4. **It is cheap:** the X25519 half adds 32 bytes to each message and one Diffie-Hellman.

## What it protects, and what it does not

- **Protected:** confidentiality of the traffic against an attacker who records it today
  and owns a quantum computer later.
- **Not protected:** authentication against an attacker who has a quantum computer
  *during* the first exchange. The offer and answer ride Signal, which is authenticated
  with classical keys, so such an attacker could sit in the middle. ML-KEM does not
  authenticate anyone.
- **The opening window:** until the first post-quantum PSK is programmed, the tunnel has
  WireGuard's X25519 only. Whether traffic may flow in that window is the consumer's
  policy, not this package's.

## What was improved

This package is the successor to the Rosenpass integration and builds on what it showed:

- **Post-quantum from the first handshake.** The first exchange rides the Signal
  offer/answer NetBird already sends, so the first PSK is in place before WireGuard's
  first handshake.
- **No extra key material to distribute.** The exchange is bound to the peers' existing
  identity keys, so there is no second key pair per peer.
- **Rotation follows real use.** Rotations are clocked by the WireGuard rekey and pause
  while the tunnel is idle.
- **Standard building blocks only.** ML-KEM (FIPS 203), X25519 and HKDF-SHA256 from the Go
  standard library, combined as in `draft-ietf-tls-ecdhe-mlkem`.
