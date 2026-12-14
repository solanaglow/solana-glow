# Performance

Costs below are **host and CU analogues**. Vote transactions are not billed like user txs; CU is how we compare replay work to other on-chain verifies.

## Signature sizes

| Scheme | Public key | Signature | Verify (order of magnitude) |
|--------|------------|-----------|-----------------------------|
| Ed25519 | 32 B | 64 B | ~1–2k CU equivalent |
| Falcon-512 | 897 B | 666 B | tens of k CU if ever on-chain; v1 recovery is off hot path |
| ML-DSA-44 | 1312 B | 2420 B | larger; second recovery scheme |
| Winternitz OTS (DKKW25) | 41 B | 849 B | ~34,800 CU (`solana-winternitz` 0.3) |
| XMSS-256 | 41 B | 1037 B | ~36,500 CU (`solana-xmss`) |

## Throughput

Quantumglow prototype configuration:

- Vote payload ≈ 1.1 KB (XMSS) vs 64 B (Ed25519).
- Network: batch authenticating paths; do not send full trees per vote.
- Target: **≥ 15,000–18,000 TPS** in the same hardware class as current Alpenglow prototypes, with vote fanout remaining the limiter—not user-tx PQ verify.

User transactions stay Ed25519 until a later SIMD moves optional PQ signatures onto ordinary transfers. Registry instructions are rare (once per user per year-scale).

## Precompute

Per validator per epoch, 256 XMSS leaves:

- Keygen: seconds on a single core (hash-based; parallelizable).
- Must finish **before** the epoch starts. `quantumglow` exposes `precompute_epoch(epoch, seed) -> MerkleRoot`.

## What we will not do

- Verify Falcon inside every vote. Falcon is for **users**, Ax is for **consensus**.
- Increase tick-hash work to “make Grover harder.” That is the wrong knob.
