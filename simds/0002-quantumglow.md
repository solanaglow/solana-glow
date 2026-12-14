---
simd: 0G02
title: Quantumglow consensus signatures
category: Core
status: Review
created: 2026-12-15
authors:
  - qkniep
  - bw-solana
---

# Summary

Replace the vote-path signature scheme for Solana consensus with **Quantumglow**: hash-based one-time (and few-time) signatures using DKKW25 Winternitz (Ax) and optional XMSS, with Merkle-committed epoch forests. Ed25519 votes remain with a per-epoch quota.

# Motivation

Lattice signatures are the right recovery keys for users (SIMD-0G01) but are the wrong hot-path primitive for 15k+ TPS votes. Hash-based OTS verify in ~35k CU-equivalent using `sol_keccak256`, matching `solana-winternitz` 0.3.

# Specification

## Epoch forest

At epoch `E`, each identity `I` derives Winternitz OTS keys `sk_0 … sk_{L-1}` from `HKDF-SHA256(ikm=vote_seed, info="glow-qg-ots-v1" || E || I)`.

`L = 256` for v1 (XMSS height 8). The Merkle tree is binary over `hash(pk_i)`. Root `R` is written to `QuantumglowEpoch` (gossip + accounts).

## Vote wire format

```
slot: u64
block_id: [u8; 32]
ots_index: u16
scheme: u8          // 3 = OTS, 4 = XMSS
sig: bytes          // 849 or 1037
merkle_path: 8 × 32
```

Replay:

1. Verify Winternitz/XMSS against `pk` reconstructed from the signature (as in `solana-winternitz` 0.3).
2. Recompute leaf and Merkle root; equal `R` for `(E, I)`.
3. Mark `ots_index` spent. Duplicate index → slash-equivalent invalid vote.

XMSS is required for any vote type that may be *retried* (same index, updated slot) because Winternitz is one-time.

## Ed25519 quota

`Q` Ed25519 votes per identity per epoch (config; default 32) for anti-grief and for agility fallback if scheme 3/4 is disabled mid-epoch.

## Hash

Keccak-256 only on this path. SHA-256 OTS is not consensus-valid.

## Throughput

Design target 15,000–18,000 TPS on the same class of hardware as Alpenglow prototypes. Vote size increase is absorbed by batching authenticating paths, not by putting Falcon in replay.

# Backwards compatibility

Feature `quantumglow`. Before activation, all votes are Ed25519. After activation, mixed epochs are forbidden: the first slot of the activation epoch requires a published forest.

# Security considerations

OTS reuse is catastrophic (leaks bits of the secret). Replay **must** persist spent indices across restarts (`quantumglow` crate: `SpentSet`). XMSS checksum/chain parameters follow `solana-xmss` (not the 0.1.x crate; no checksum-less variant).

# Activation

Target: **end of 2027** on mainnet-beta, after registry (0G01) has soaked.
