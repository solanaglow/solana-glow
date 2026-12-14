# Security

## Report

Email **security@solanaglow.dev** with:

- affected crate / program id
- Solana cluster (mainnet-beta, testnet, local)
- reproducer or CU trace
- whether funds or liveness are at risk

Do not file a public GitHub issue for:

- Glow Key Registry instruction bugs that could rebind a recovery key
- Quantumglow vote forgery, OTS reuse, Merkle inclusion bugs
- wallet seed / HKDF domain-separation mistakes

We aim to acknowledge within 48 hours. Encryption of the report is optional in v1; do not attach seed phrases.

## Scope

In scope: this repository, the registry program, Quantumglow vote/block paths, Glow Wallet CLI/SDK, HKDF labels, scheme bitmaps.

Out of scope: third-party wallet UIs that integrate the SDK incorrectly; PQClean CVEs already disclosed upstream (still tell us so we can pin).

## Disclosure

Fixes for consensus and registry bugs ship as versioned program upgrades and SIMD revisions, not silent patches.
