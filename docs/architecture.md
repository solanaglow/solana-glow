# Solana Glow architecture

## Constraints

1. **Addresses do not change.** A Glow recovery key is metadata on an Ed25519 account, not a new address space.
2. **Consensus cannot wait on PQClean in the TPU hot path.** Votes use hash-based one-time signatures with on-chain Merkle commitments computed off the critical path.
3. **Intelligence has no fork-choice vote.** Monitors may page operators; they must not gate `replay`.
4. **Never verify Falcon or ML-DSA on the vote path.** Those schemes are registry/recovery only.

## Components

### Glow Key Registry

Native program. PDA: `["glow-registry", ed25519_pubkey]`.

Account (v1, Borsh):

| Field | Type | Meaning |
|-------|------|---------|
| `version` | u8 | layout version |
| `owner` | `[u8; 32]` | Ed25519 address |
| `schemes` | u32 | bitfield of `SchemeId` |
| `falcon512_pk` | `[u8; 897]` | optional, tagged by bit |
| `mldsa44_pk` | `[u8; 1312]` | optional |
| `rotation` | u32 | increment on rotate |
| `updated_slot` | u64 | last mutate |

Instructions: `Register`, `Rotate`, `Revoke`, `SetSchemeEnabled` (config authority only).

`Register` requires an Ed25519 signature over `glow-register-v1 || owner || scheme || pq_pk || recent_blockhash` so a stolen PQ key cannot bind itself without the classical key *until* Ed25519 is retired. After retirement, `Rotate` using the registered PQ key is the only path (SIMD-0G01 §5).

### Quantumglow

Validator-local:

1. At epoch boundary, derive `N` Winternitz OTS keys (target-sum DKKW25, Keccak-256).
2. Build a binary Merkle tree; publish the root in the epoch account (`QuantumglowEpoch`).
3. Serve batches of authenticating paths to voters (UDP, same constraints as tower/alpenglow vote traffic).
4. A vote is `(slot, hash, ots_index, ots_sig, merkle_path)`. Replay checks inclusion against the committed root and that `ots_index` is unused.

Ed25519 votes remain valid with a per-epoch quota (anti-grief: cheap spam must not exhaust OTS). Quota is in SIMD-0G02.

Prototype throughput target: **15k–18k TPS** with OTS verify ~35k CU equivalent on-chain; votes themselves are not user txs — CU is a costing analogue for replay.

### Agility

`SchemeId`:

| Id | Name |
|----|------|
| 0 | Ed25519 |
| 1 | Falcon-512 |
| 2 | ML-DSA-44 |
| 3 | Ax-Winternitz-OTS |
| 4 | Ax-XMSS-256 |

Config account `GlowAgility` holds enabled bits. Registry and Quantumglow **must** refuse disabled schemes. Governance updates the config; no instruction-data fork.

### Glow Intelligence

Three binaries, no on-chain state required:

- `glow-threat-monitor` — ingest cryptanalytic RSS / NIST / eprint; map to `SchemeId` risk.
- `glow-migration-assistant` — given an address, query registry, recommend register/rotate.
- `glow-anomaly` — flag double-use of OTS indices, sudden scheme flips, registry churn.

Optional: emit a memo instruction for audit logs. Never a vote.

### Glow Wallet

`glow-wallet-cli` uses `solana-sdk` for Ed25519, `glow-falcon` / `glow-mldsa` for PQ, and the registry client in `glow-sdk`. The agent (`glow-agent`) wraps the same crate for unattended migration within operator policy.
