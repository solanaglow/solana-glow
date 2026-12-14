---
simd: 0G01
title: Glow Key Registry
category: Core
status: Review
created: 2026-12-15
authors:
  - samkim-crypto
  - bw-solana
---

# Summary

Introduce a native program, **Glow Key Registry**, that binds post-quantum public keys to existing Ed25519 Solana addresses without changing those addresses.

# Motivation

A cryptographically relevant quantum computer breaks Ed25519. Changing every address is not acceptable: PDAs, ATAs, CEX deposits, and durable nonce accounts are keyed by 32-byte Ed25519 identities. Glow therefore stores *recovery* keys as account metadata.

# Specification

## Program ID

`GLowReg1stry1111111111111111111111111111111` (feature-gated; mainnet ID assigned at activation).

## PDA

Seeds: `["glow-registry", owner_pubkey]`. Bump stored.

## Account layout (Borsh, version 1)

```
u8   version
[u8; 32] owner
u32  schemes          // SchemeId bitfield
u32  rotation
u64  updated_slot
[u8; 897] falcon512_pk   // valid iff bit 1
[u8; 1312] mldsa44_pk    // valid iff bit 2
```

`SchemeId`: 0 Ed25519, 1 Falcon-512, 2 ML-DSA-44, 3 Ax-OTS, 4 Ax-XMSS.

## Instructions

### Register

Accounts: payer, owner (signer until PQ-only era), registry PDA, system program, agility config.

Data: `scheme: u8`, `pk: Vec<u8>`.

Checks:

1. Agility config has the scheme bit enabled.
2. `owner` signed `glow-register-v1 || owner || scheme || pk || recent_blockhash` (Ed25519) **or**, after PQ-only activation, a registered PQ signature over the same preimage.
3. `pk` length matches the scheme.
4. Falcon-512 / ML-DSA-44 keys pass `glow-falcon` / `glow-mldsa` structural validation.

### Rotate

Increment `rotation`. Replace pk for a scheme. Requires a signature under the **currently registered** key of that scheme (or Ed25519 during hybrid era).

### Revoke

Clear a scheme bit and zero the pk bytes. Same authorization as Rotate.

## Recovery spend (normative sketch)

A later instruction (`Recover`) will allow moving lamports/tokens when the Ed25519 secret is presumed compromised, using a PQ signature over `glow-recover-v1 || from || to || lamports || recent_blockhash`. v1 of this SIMD ships Register/Rotate/Revoke only; Recover is SIMD-0G01a (follow-on).

# Backwards compatibility

No change to account addresses. Unregistered accounts behave as today.

# Security considerations

See `docs/threat-model.md`. Binding without Ed25519 PoP would let an attacker who obtains a user’s PQ public material race a registration. PoP is mandatory in the hybrid era.

# Activation

Cluster feature `glow_key_registry`. Target: **31 March 2027**.
