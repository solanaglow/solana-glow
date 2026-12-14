# Firedancer notes

Quantumglow vote wire format is defined in SIMD-0G02 and `glow-ax`.

- Hash: Keccak-256 (`sol_keccak256` analogue).
- Winternitz `w = 16` with checksum (`LEN = 67`). **Not** `solana-winternitz` 0.1.x.
- XMSS height 8, 256 leaves, binary keccak parent `H(left || right)`.
- Spent OTS indices persist across replay restarts.

Firedancer should consume `XmssSignature { index, ots.bytes, auth[8] }` without re-deriving a different tree shape. If Agave and Firedancer disagree on parent byte order, the cluster splits.

Glow Intelligence is not a Firedancer input.
