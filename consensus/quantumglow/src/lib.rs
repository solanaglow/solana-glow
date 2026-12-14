//! Quantumglow vote path (SIMD-0G02).

use glow_agility::{require_enabled, GlowAgility, SchemeId};
use glow_ax::{XmssPublic, XmssSignature, XMSS_LEAVES, precompute_epoch};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Anti-grief Ed25519 votes per identity per epoch (SIMD-0G02).
pub const DEFAULT_ED25519_QUOTA: u32 = 32;
pub const TARGET_TPS_LOW: u32 = 15_000;
pub const TARGET_TPS_HIGH: u32 = 18_000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuantumglowEpoch {
    pub epoch: u64,
    pub identity: [u8; 32],
    pub root: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Vote {
    pub slot: u64,
    pub block_id: [u8; 32],
    pub ots_index: u16,
    pub scheme: u8,
    pub sig: XmssSignature,
}

#[derive(Debug, thiserror::Error)]
pub enum QgError {
    #[error(transparent)]
    Ax(#[from] glow_ax::AxError),
    #[error(transparent)]
    Agility(#[from] glow_agility::AgilityError),
    #[error("ots index {0} already spent this epoch")]
    Reuse(u16),
    #[error("ed25519 quota exhausted")]
    Quota,
    #[error("epoch root mismatch")]
    Root,
}

#[derive(Default)]
pub struct SpentSet {
    inner: HashMap<(u64, [u8; 32]), HashSet<u16>>,
}

impl SpentSet {
    pub fn occupy(&mut self, epoch: u64, identity: [u8; 32], index: u16) -> Result<(), QgError> {
        let set = self.inner.entry((epoch, identity)).or_default();
        if !set.insert(index) {
            return Err(QgError::Reuse(index));
        }
        Ok(())
    }

    pub fn contains(&self, epoch: u64, identity: [u8; 32], index: u16) -> bool {
        self.inner
            .get(&(epoch, identity))
            .map(|s| s.contains(&index))
            .unwrap_or(false)
    }
}

#[derive(Default)]
pub struct Ed25519Quota {
    used: HashMap<(u64, [u8; 32]), u32>,
    pub cap: u32,
}

impl Ed25519Quota {
    pub fn new(cap: u32) -> Self {
        Self {
            used: HashMap::new(),
            cap,
        }
    }

    pub fn consume(&mut self, epoch: u64, identity: [u8; 32]) -> Result<(), QgError> {
        let e = self.used.entry((epoch, identity)).or_insert(0);
        if *e >= self.cap {
            return Err(QgError::Quota);
        }
        *e += 1;
        Ok(())
    }
}

pub struct Replay {
    pub agility: GlowAgility,
    pub spent: SpentSet,
    pub quota: Ed25519Quota,
    pub epochs: HashMap<(u64, [u8; 32]), XmssPublic>,
}

impl Replay {
    pub fn new() -> Self {
        Self {
            agility: GlowAgility::default(),
            spent: SpentSet::default(),
            quota: Ed25519Quota::new(DEFAULT_ED25519_QUOTA),
            epochs: HashMap::new(),
        }
    }

    pub fn commit_epoch(&mut self, rec: QuantumglowEpoch, pk: XmssPublic) -> Result<(), QgError> {
        if rec.root != pk.root {
            return Err(QgError::Root);
        }
        self.epochs.insert((rec.epoch, rec.identity), pk);
        Ok(())
    }

    pub fn verify_vote(&mut self, epoch: u64, identity: [u8; 32], vote: &Vote) -> Result<(), QgError> {
        let scheme = SchemeId::from_u8(vote.scheme).ok_or(glow_agility::AgilityError::Unknown(vote.scheme))?;
        require_enabled(&self.agility, scheme)?;
        if vote.ots_index as usize >= XMSS_LEAVES {
            return Err(glow_ax::AxError::Index(vote.ots_index).into());
        }
        let pk = self.epochs.get(&(epoch, identity)).ok_or(QgError::Root)?;
        let mut msg = Vec::with_capacity(8 + 32);
        msg.extend_from_slice(&vote.slot.to_le_bytes());
        msg.extend_from_slice(&vote.block_id);
        vote.sig.verify(&msg, pk)?;
        self.spent.occupy(epoch, identity, vote.ots_index)?;
        Ok(())
    }
}

impl Default for Replay {
    fn default() -> Self {
        Self::new()
    }
}

pub fn vote_message(slot: u64, block_id: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(40);
    msg.extend_from_slice(&slot.to_le_bytes());
    msg.extend_from_slice(block_id);
    msg
}

pub use glow_ax::precompute_epoch as precompute;

#[cfg(test)]
mod tests {
    use super::*;
    use glow_ax::XmssSecret;

    #[test]
    fn vote_and_reuse() {
        let identity = [3u8; 32];
        let epoch = 7u64;
        let (pk, sk, auth) = precompute_epoch(epoch, b"vote-seed", &identity).unwrap();
        let mut replay = Replay::new();
        replay
            .commit_epoch(
                QuantumglowEpoch {
                    epoch,
                    identity,
                    root: pk.root,
                },
                pk.clone(),
            )
            .unwrap();
        let block_id = [8u8; 32];
        let msg = vote_message(42, &block_id);
        let sig = sk.sign(0, &msg, &auth[0]).unwrap();
        let vote = Vote {
            slot: 42,
            block_id,
            ots_index: 0,
            scheme: SchemeId::AxXmss as u8,
            sig,
        };
        replay.verify_vote(epoch, identity, &vote).unwrap();
        assert!(replay.verify_vote(epoch, identity, &vote).is_err());
        let _ = XmssSecret::from_seed([0u8; 32]);
    }

    #[test]
    fn ed25519_quota() {
        let mut q = Ed25519Quota::new(2);
        let id = [1u8; 32];
        q.consume(1, id).unwrap();
        q.consume(1, id).unwrap();
        assert!(q.consume(1, id).is_err());
    }
}
