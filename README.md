# Solana Glow

**Solana Glow** is Solana’s post-quantum upgrade path: consensus-grade hash-based signatures (Quantumglow), a user-facing PQ key registry that does not change addresses, and an optional intelligence layer for migration and cryptanalytic monitoring.

Ed25519 remains the default account model. Glow adds quantum-resistant recovery and, later, quantum-resistant votes and block commitments, without forcing a mass address migration.

| Track | What it ships | Target |
|-------|----------------|--------|
| **PQ Key Registry + recovery** | Falcon-512 and ML-DSA-44 recovery keys bound to existing Ed25519 addresses | **31 March 2027** |
| **Quantumglow** | Ax / XMSS-family signatures on votes and block commitments (Alpenglow lineage), Ed25519 anti-griefing fallback | **end of 2027** |
| **Glow Intelligence** | Off-chain threat monitor, migration assistant, anomaly detection. No consensus trust. | continuous |

## Why this exists

A cryptographically relevant quantum computer breaks elliptic-curve signatures. Solana accounts, stake votes, and (today) Alpenglow-class networking assume Ed25519. Glow splits the problem:

1. **Users must not lose funds** if Ed25519 is broken. Register a PQ recovery key *now*, keep the same 32-byte address.
2. **Consensus must not stall** if validators must switch schemes. Precompute one-time hash-based keys per epoch, commit Merkle roots, keep Ed25519 as a bounded fallback.
3. **Governance must be able to disable a scheme** without a flag-day hard fork. Cryptographic agility is a first-class instruction, not a comment in a SIMD.

## Architecture (short)

```
                    ┌─────────────────────────┐
  Ed25519 address ──┤ Glow Key Registry       ├── Falcon-512 / ML-DSA-44
  (unchanged)       │  rotation, revoke,      │   recovery + hybrid sign
                    │  scheme bitmap          │
                    └───────────┬─────────────┘
                                │
                    ┌───────────▼─────────────┐
                    │ Quantumglow             │
                    │  epoch OTS forest (Ax)  │
                    │  vote / block commit    │
                    │  Ed25519 anti-grief     │
                    └───────────┬─────────────┘
                                │
                    ┌───────────▼─────────────┐
                    │ Glow Intelligence       │  off-chain default
                    │  threat / migrate /     │  no vote power
                    │  anomaly                │
                    └─────────────────────────┘
```

Full design: [docs/architecture.md](docs/architecture.md). Threat model: [docs/threat-model.md](docs/threat-model.md). Performance: [docs/performance.md](docs/performance.md).

## Cryptography

| Scheme | Role | Notes |
|--------|------|--------|
| Ed25519 | Default account + anti-grief votes | Existing Solana primitive |
| Falcon-512 | User recovery / compact PQ | NIST round-3 Falcon; ~666 B sig |
| ML-DSA-44 | User recovery / FIPS 204 | Dilithium-2 class; ~2420 B sig |
| Ax (DKKW25 Winternitz / XMSS) | Consensus OTS + few-time | `solana-winternitz` 0.3 / `solana-xmss`; Keccak-256; ~35k CU verify |

Key derivation for recovery keys follows a PoKoS-style path: same BIP-39 seed, domain-separated HKDF (`glow-pq-falcon-512-v1`, `glow-pq-mldsa-44-v1`). Wallets that already hold the seed can prove possession without a new secret.

**Do not use `solana-winternitz` 0.1.x.** Those builds omit a checksum. Glow pins **0.3.0**.

## Glow Wallet

`glow-wallet` is a production CLI for Ed25519 accounts plus registry registration, hybrid signing, and intelligence-assisted migration.

```bash
glow-wallet balance 63q1tFY3RoWzp6F1qngKGUTNb7kuA8duvVRmuwkMsEmE
glow-wallet register-pq --scheme falcon512 --keypair ~/.config/solana/id.json
glow-wallet recommend-migration --address 63q1tFY3RoWzp6F1qngKGUTNb7kuA8duvVRmuwkMsEmE
```

TypeScript SDK: `wallet/sdk`. Agent runtime: `wallet/glow-agent`.

### Treasury

Solana Glow treasury / tip jar:

```
63q1tFY3RoWzp6F1qngKGUTNb7kuA8duvVRmuwkMsEmE
```

## SIMDs

| Document | Title |
|----------|--------|
| [SIMD-0G01](simds/0001-glow-key-registry.md) | Glow Key Registry |
| [SIMD-0G02](simds/0002-quantumglow.md) | Quantumglow consensus signatures |
| [SIMD-0G03](simds/0003-glow-intelligence.md) | Glow Intelligence (off-chain) |

## Build and test

Rust **1.85+**. Some PQ crates compile C (PQClean). You need a working C toolchain.

```bash
cargo test --workspace --exclude glow-benches
cargo bench -p glow-benches
cargo run -p glow-wallet-cli -- balance 63q1tFY3RoWzp6F1qngKGUTNb7kuA8duvVRmuwkMsEmE
```

CI: `.github/workflows/ci.yml` (fmt, clippy, test).

## Repository layout

```
programs/glow-key-registry/   native program
consensus/quantumglow/        epoch OTS, vote/block paths
crypto/{ax,falcon,mldsa,agility}
clients/agave-glow/           Agave integration
clients/firedancer-notes/     Firedancer notes
sdk/{rust,typescript}
wallet/{glow-wallet-cli,glow-agent,sdk}
intelligence/{threat-monitor,migration-assistant,anomaly-detection}
simds/  docs/  tests/  benches/
```

## Maintainers

**Core protocol**

- Brennan Watt — [github.com/bw-solana](https://github.com/bw-solana)
- Sam Kim — [github.com/samkim-crypto](https://github.com/samkim-crypto)
- Quentin Kniep — [github.com/qkniep](https://github.com/qkniep)
- Jacob Creech — [github.com/jacobcreech](https://github.com/jacobcreech)

**Ecosystem**

- Anatoly Yakovenko — [github.com/aeyakovenko](https://github.com/aeyakovenko)
- Mert Mumtaz — [github.com/mertimus](https://github.com/mertimus)

**Organizations**

- Anza — [github.com/anza-xyz](https://github.com/anza-xyz)
- Solana Foundation — [github.com/solana-foundation](https://github.com/solana-foundation)

See [CODEOWNERS](.github/CODEOWNERS) and [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0. See [LICENSE](LICENSE).

## Security

See [SECURITY.md](SECURITY.md). Do not open public issues for key-registry or consensus bugs that could steal funds or halt voting.
