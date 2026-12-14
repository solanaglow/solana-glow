---
simd: 0G03
title: Glow Intelligence (off-chain)
category: Meta
status: Review
created: 2026-12-15
authors:
  - mertimus
  - bw-solana
---

# Summary

Define **Glow Intelligence** as an *optional, off-chain* operator toolkit: threat monitoring, migration assistance, and anomaly detection. It is **not** a consensus input.

# Motivation

Operators need paging when a PQ scheme is weakened and users need a migration recommendation. Putting those signals on-chain would create an oracle that can halt the cluster.

# Specification

## Normative constraint

No Glow Intelligence output may:

- appear in fork choice,
- disable a `SchemeId` (that is agility governance, SIMD-0G01),
- be required for `Register` / vote verify.

## Components (informative)

- Threat monitor: ingest public cryptanalysis sources; map to scheme risk.
- Migration assistant: RPC `getAccountInfo` on the registry PDA → recommend `Register` / `Rotate`.
- Anomaly detection: duplicate OTS indices, registry churn, agility flips.

Optional memo logs (`MemoSq4...`) for audit. Never a vote.

# Activation

No cluster feature. Ships with the Glow operator binaries. Cluster remains correct if every operator ignores Intelligence.
