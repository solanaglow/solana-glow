# Contributing to Solana Glow

Glow is reviewed like any other consensus-adjacent Solana change: correctness first, then CU, then DX.

## Before a PR

1. Read [docs/architecture.md](docs/architecture.md) and the SIMD that your change implements.
2. `cargo test --workspace --exclude glow-benches` and `cargo fmt --all -- --check`. Rust **1.85+**.
3. If you touch `crypto/` or `consensus/`, add or update a benchmark in `benches/`.
4. If you change instruction layouts, bump the registry account version and document the migration in `CHANGELOG.md`.

## Review routing

| Area | Reviewers |
|------|-----------|
| Programs, crypto | @samkim-crypto, @bw-solana |
| Quantumglow | @qkniep, @bw-solana |
| Wallet, intelligence | @mertimus, @bw-solana |
| SIMDs | @jacobcreech |

Do not land consensus changes without a SIMD number and a performance note (signature size, verify CU, TPS impact vs a 15k–18k prototype floor).

## Cryptography rules

- No `unwrap` / `expect` on production signing or verification paths.
- Pin `solana-winternitz` ≥ 0.3. Never reintroduce 0.1 checksum-less Winternitz.
- New schemes go through `glow-agility::SchemeId`. Do not special-case a fourth PQ algorithm in the program without SIMD-0G03.

## Intelligence

Glow Intelligence is **off-chain by default**. PRs that add on-chain hooks must prove they cannot influence fork choice, vote weights, or fee markets.

## License

Contributions are Apache-2.0.
