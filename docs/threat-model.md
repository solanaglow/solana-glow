# Threat model

## Adversaries

| Actor | Capability | Glow control |
|-------|------------|--------------|
| Cryptographically relevant quantum computer (CRQC) | Shor on Ed25519; Grover on hashes (not the binding constraint) | Recovery keys; Quantumglow OTS |
| Classical cryptanalysis of Falcon / ML-DSA | Lattice reduction, AI-boosted BKZ | Dual-scheme registry; agility disable |
| OTS reuse | Second message under one Winternitz key | Refuse replay; XMSS for retryable votes |
| Registry rebind | Bind attacker PQ key to victim address | Ed25519 proof-of-possession until PQ-only era |
| Intelligence poisoning | Fake “Falcon broken” feed | Intelligence is advisory; cannot disable schemes |
| Griefing votes | Cheap Ed25519 flood | Epoch quota; OTS is the counted path |

## Assets

- User lamports and SPL balances (address stability).
- Fork choice (vote authenticity).
- Epoch Merkle roots (integrity of the OTS forest).
- Seed phrases (HKDF domain separation).

## Non-goals

- Encrypting ledger data at rest (signatures, not confidentiality).
- Replacing Proof of History / tower semantics wholesale.
- Making Glow Intelligence a trusted oracle.

## Hash assumptions

Ax uses Keccak-256 (Solana syscall `sol_keccak256`). Collision resistance is assumed at 128-bit classical / Grover-reduced but still above “break Ed25519” urgency. SIMD-0G02 forbids SHA-256-only OTS on the vote path so verification stays on the keccak syscall.

## Hybrid period

Until the registry reports ≥ threshold of stake-weighted recovery keys (operator metric, not consensus), Ed25519 remains sufficient to move funds. After a governance “PQ-required” bit, `Rotate` and recovery spend paths require a live PQ scheme.
