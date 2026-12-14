//! Glow Key Registry program logic (SIMD-0G01).
//!
//! Linked into Agave as a native program. This crate is the instruction
//! processor + Borsh state without a BPF SDK pin.

use borsh::{BorshDeserialize, BorshSerialize};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use glow_agility::{require_enabled, GlowAgility, SchemeId};
use sha2::{Digest, Sha256};

pub const PROGRAM_ID_STR: &str = "GLowReg1stry1111111111111111111111111111111";
pub const SEED: &[u8] = b"glow-registry";
pub const REGISTER_DOMAIN: &[u8] = b"glow-register-v1";
pub const ROTATE_DOMAIN: &[u8] = b"glow-rotate-v1";
pub const TREASURY: &str = "63q1tFY3RoWzp6F1qngKGUTNb7kuA8duvVRmuwkMsEmE";

#[derive(Clone, Debug, BorshSerialize, BorshDeserialize, PartialEq, Eq)]
pub struct RegistryAccount {
    pub version: u8,
    pub owner: [u8; 32],
    pub schemes: u32,
    pub rotation: u32,
    pub updated_slot: u64,
    pub falcon512_pk: [u8; 897],
    pub mldsa44_pk: [u8; 1312],
}

impl RegistryAccount {
    pub fn new(owner: [u8; 32]) -> Self {
        Self {
            version: 1,
            owner,
            schemes: 0,
            rotation: 0,
            updated_slot: 0,
            falcon512_pk: [0u8; 897],
            mldsa44_pk: [0u8; 1312],
        }
    }

    pub fn has(&self, scheme: SchemeId) -> bool {
        self.schemes & scheme.bit() != 0
    }
}

#[derive(Clone, Debug, BorshSerialize, BorshDeserialize)]
pub enum RegistryInstruction {
    Register {
        scheme: u8,
        pk: Vec<u8>,
    },
    Rotate {
        scheme: u8,
        pk: Vec<u8>,
    },
    Revoke {
        scheme: u8,
    },
    SetSchemeEnabled {
        scheme: u8,
        enabled: bool,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error(transparent)]
    Agility(#[from] glow_agility::AgilityError),
    #[error("owner mismatch")]
    Owner,
    #[error("ed25519 proof-of-possession failed")]
    Pop,
    #[error("public key length")]
    PkLen,
    #[error("scheme not registered")]
    NotRegistered,
    #[error("unknown scheme")]
    UnknownScheme,
    #[error("config authority required")]
    ConfigAuth,
}

pub fn register_preimage(
    owner: &[u8; 32],
    scheme: u8,
    pk: &[u8],
    recent_blockhash: &[u8; 32],
) -> Vec<u8> {
    let mut v = Vec::with_capacity(REGISTER_DOMAIN.len() + 32 + 1 + pk.len() + 32);
    v.extend_from_slice(REGISTER_DOMAIN);
    v.extend_from_slice(owner);
    v.push(scheme);
    v.extend_from_slice(pk);
    v.extend_from_slice(recent_blockhash);
    v
}

fn verify_ed25519_pop(owner: &[u8; 32], preimage: &[u8], sig: &Signature) -> Result<(), RegistryError> {
    let vk = VerifyingKey::from_bytes(owner).map_err(|_| RegistryError::Pop)?;
    vk.verify(preimage, sig).map_err(|_| RegistryError::Pop)
}

fn set_pk(acct: &mut RegistryAccount, scheme: SchemeId, pk: &[u8]) -> Result<(), RegistryError> {
    match scheme {
        SchemeId::Falcon512 => {
            if pk.len() != 897 {
                return Err(RegistryError::PkLen);
            }
            glow_falcon::validate_public_key(pk).map_err(|_| RegistryError::PkLen)?;
            acct.falcon512_pk.copy_from_slice(pk);
        }
        SchemeId::Mldsa44 => {
            if pk.len() != 1312 {
                return Err(RegistryError::PkLen);
            }
            glow_mldsa::validate_public_key(pk).map_err(|_| RegistryError::PkLen)?;
            acct.mldsa44_pk.copy_from_slice(pk);
        }
        _ => return Err(RegistryError::UnknownScheme),
    }
    acct.schemes |= scheme.bit();
    Ok(())
}

pub fn process_register(
    acct: &mut RegistryAccount,
    agility: &GlowAgility,
    owner: &[u8; 32],
    scheme: SchemeId,
    pk: &[u8],
    recent_blockhash: &[u8; 32],
    ed25519_sig: &Signature,
    slot: u64,
) -> Result<(), RegistryError> {
    if &acct.owner != owner {
        return Err(RegistryError::Owner);
    }
    require_enabled(agility, scheme)?;
    let pre = register_preimage(owner, scheme as u8, pk, recent_blockhash);
    verify_ed25519_pop(owner, &pre, ed25519_sig)?;
    set_pk(acct, scheme, pk)?;
    acct.updated_slot = slot;
    Ok(())
}

pub fn process_rotate(
    acct: &mut RegistryAccount,
    agility: &GlowAgility,
    scheme: SchemeId,
    pk: &[u8],
    slot: u64,
) -> Result<(), RegistryError> {
    require_enabled(agility, scheme)?;
    if !acct.has(scheme) {
        return Err(RegistryError::NotRegistered);
    }
    set_pk(acct, scheme, pk)?;
    acct.rotation = acct.rotation.saturating_add(1);
    acct.updated_slot = slot;
    Ok(())
}

pub fn process_revoke(acct: &mut RegistryAccount, scheme: SchemeId, slot: u64) -> Result<(), RegistryError> {
    if !acct.has(scheme) {
        return Err(RegistryError::NotRegistered);
    }
    acct.schemes &= !scheme.bit();
    match scheme {
        SchemeId::Falcon512 => acct.falcon512_pk = [0u8; 897],
        SchemeId::Mldsa44 => acct.mldsa44_pk = [0u8; 1312],
        _ => return Err(RegistryError::UnknownScheme),
    }
    acct.updated_slot = slot;
    Ok(())
}

pub fn process_set_scheme_enabled(
    agility: &mut GlowAgility,
    is_config_authority: bool,
    scheme: SchemeId,
    enabled: bool,
) -> Result<(), RegistryError> {
    if !is_config_authority {
        return Err(RegistryError::ConfigAuth);
    }
    if enabled {
        agility.enable(scheme);
    } else {
        agility.disable(scheme);
    }
    Ok(())
}

/// PDA seeds for `["glow-registry", owner]`. Hash is a stand-in for `find_program_address`.
pub fn registry_pda_hint(owner: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SEED);
    h.update(owner);
    h.update(PROGRAM_ID_STR.as_bytes());
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn owner_sk() -> SigningKey {
        SigningKey::from_bytes(&[42u8; 32])
    }

    #[test]
    fn register_requires_ed25519_pop() {
        let sk = owner_sk();
        let owner = sk.verifying_key().to_bytes();
        let mut acct = RegistryAccount::new(owner);
        let agility = GlowAgility::default();
        let falcon = glow_falcon::FalconKeypair::generate();
        let bh = [9u8; 32];
        let pre = register_preimage(&owner, SchemeId::Falcon512 as u8, &falcon.public, &bh);
        let sig = sk.sign(&pre);
        process_register(
            &mut acct,
            &agility,
            &owner,
            SchemeId::Falcon512,
            &falcon.public,
            &bh,
            &sig,
            100,
        )
        .unwrap();
        assert!(acct.has(SchemeId::Falcon512));
        assert_eq!(acct.updated_slot, 100);
    }

    #[test]
    fn register_rejects_bad_pop() {
        let sk = owner_sk();
        let owner = sk.verifying_key().to_bytes();
        let mut acct = RegistryAccount::new(owner);
        let agility = GlowAgility::default();
        let falcon = glow_falcon::FalconKeypair::generate();
        let bh = [9u8; 32];
        let sig = sk.sign(b"not-the-preimage");
        let err = process_register(
            &mut acct,
            &agility,
            &owner,
            SchemeId::Falcon512,
            &falcon.public,
            &bh,
            &sig,
            1,
        )
        .unwrap_err();
        assert!(matches!(err, RegistryError::Pop));
    }

    #[test]
    fn agility_can_disable_falcon() {
        let mut agility = GlowAgility::default();
        process_set_scheme_enabled(&mut agility, true, SchemeId::Falcon512, false).unwrap();
        assert!(!agility.is_enabled(SchemeId::Falcon512));
        assert!(process_set_scheme_enabled(&mut agility, false, SchemeId::Falcon512, true).is_err());
    }
}
