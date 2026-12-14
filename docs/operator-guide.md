# Operator guide

## Binary map

| Crate | Role |
|-------|------|
| `glow-key-registry` | On-chain program (deploy via Agave) |
| `quantumglow` | Epoch forest + vote verify library (linked into Agave) |
| `glow-wallet-cli` | `glow-wallet` |
| `glow-agent` | Policy-bound migrator |
| `glow-threat-monitor` | Paging |
| `glow-migration-assistant` | Address → recommendation |
| `glow-anomaly` | OTS reuse / registry churn |

## Agave

Apply notes in `clients/agave-glow/README.md`. Glow is compiled as a validator library (`quantumglow`) plus a BPF program for the registry.

## Firedancer

Firedancer consumes the same vote wire format. See `clients/firedancer-notes/README.md`. Do not fork the Merkle encoding.

Host rustc **1.85+**. PQClean crates need a C toolchain (MSVC or gcc).

## Epoch checklist

1. `quantumglow-precompute --epoch N --identity ~/validator-identity.json`
2. Confirm root matches gossip `QuantumglowEpoch`.
3. Watch `glow-anomaly` for duplicate `ots_index`.
4. If agility disables scheme 3 or 4 mid-epoch, remaining votes that epoch use Ed25519 quota only — plan capacity.

## Treasury

Operational donations / Glow treasury:

`63q1tFY3RoWzp6F1qngKGUTNb7kuA8duvVRmuwkMsEmE`
