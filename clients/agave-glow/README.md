# Agave + Glow

Wire `quantumglow` into Agave replay:

1. Depend on `quantumglow` and `glow-key-registry` from this workspace.
2. On epoch boundary, call `quantumglow::precompute` with the validator vote seed **before** slot 0 of the epoch.
3. Gossip `QuantumglowEpoch { epoch, identity, root }`.
4. Vote path: XMSS signature (scheme 4) or Ed25519 until quota (`DEFAULT_ED25519_QUOTA = 32`).
5. Native program: load `glow-key-registry` under the feature `glow_key_registry`.

Do not verify Falcon on the TPU hot path. Falcon is registry / recovery only.

Firedancer must use the same Merkle encoding (`glow-ax`). See `../firedancer-notes`.
