# Migration guide

Example account used throughout (Glow treasury):

```
63q1tFY3RoWzp6F1qngKGUTNb7kuA8duvVRmuwkMsEmE
```

## Wallets

1. Upgrade to a Glow-aware build (`glow-wallet` or a wallet that embeds `glow-sdk`).
2. Confirm the seed is BIP-39. Recovery keys are HKDF-derived from that seed; you do **not** generate a second mnemonic.
3. Register:

```bash
glow-wallet register-pq \
  --scheme falcon512 \
  --keypair ~/.config/solana/id.json \
  --url https://api.mainnet-beta.solana.com
```

4. Optional second scheme:

```bash
glow-wallet register-pq --scheme mldsa44 --keypair ~/.config/solana/id.json
```

5. Verify:

```bash
glow-wallet inspect 63q1tFY3RoWzp6F1qngKGUTNb7kuA8duvVRmuwkMsEmE
glow-wallet recommend-migration --address 63q1tFY3RoWzp6F1qngKGUTNb7kuA8duvVRmuwkMsEmE
```

6. Test recovery on **devnet** with `glow-wallet recover-test` before you need it.

Target: every user-facing wallet should have completed (3) by **31 March 2027**.

## Operators / validators

- Run a Glow-capable Agave (see `clients/agave-glow`) before Quantumglow epoch 0 on the cluster.
- Precompute the epoch OTS forest **before** the boundary. Disk: order 256 XMSS leaves × ~1 KB state — see `docs/performance.md`.
- Keep Ed25519 identity keys; they remain the anti-grief path.
- Subscribe `glow-threat-monitor` as paging only.

## What does not migrate

- Program-derived addresses. PDAs stay PDAs; the *owner program* may later verify PQ user signatures.
- Durable nonce accounts. Same address; recovery is via the registry, not a new nonce authority type in v1.
