//! Ax: checksummed Winternitz OTS + XMSS over Keccak-256.
//!
//! Pins the DKKW25 / Solana-syscall hash (keccak), **with** a Winternitz
//! checksum. Do not substitute `solana-winternitz` 0.1.x.

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tiny_keccak::{Hasher, Keccak};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const HASH_LEN: usize = 32;
/// Winternitz `w = 16` (4-bit digits).
pub const W: usize = 16;
pub const LOG2_W: usize = 4;
pub const LEN1: usize = (HASH_LEN * 8) / LOG2_W; // 64
pub const LEN2: usize = 3; // ceil(log_w(LEN1 * (w-1)))
pub const LEN: usize = LEN1 + LEN2; // 67
pub const PK_LEN: usize = HASH_LEN;
pub const SIG_CHAIN_BYTES: usize = LEN * HASH_LEN;
/// Compact pk tag used on the wire (41 = version + 8-byte domain + 32 hash).
pub const WIRE_PK_LEN: usize = 41;
pub const XMSS_HEIGHT: usize = 8;
pub const XMSS_LEAVES: usize = 1 << XMSS_HEIGHT; // 256
pub const XMSS_SIG_LEN: usize = SIG_CHAIN_BYTES + HASH_LEN * XMSS_HEIGHT + 2;

#[derive(Debug, thiserror::Error)]
pub enum AxError {
    #[error("signature verification failed")]
    Verify,
    #[error("ots index {0} out of range for height {XMSS_HEIGHT}")]
    Index(u16),
    #[error("malformed encoding (len {got}, expected {expected})")]
    Encoding { got: usize, expected: usize },
    #[error("hkdf expand")]
    Hkdf,
}

pub fn keccak256(data: &[u8]) -> [u8; HASH_LEN] {
    let mut h = Keccak::v256();
    let mut out = [0u8; HASH_LEN];
    h.update(data);
    h.finalize(&mut out);
    out
}

fn chain(mut x: [u8; HASH_LEN], start: usize, steps: usize) -> [u8; HASH_LEN] {
    for i in 0..steps {
        let mut buf = [0u8; HASH_LEN + 4];
        buf[..HASH_LEN].copy_from_slice(&x);
        let iter = (start + i) as u32;
        buf[HASH_LEN..].copy_from_slice(&iter.to_le_bytes());
        x = keccak256(&buf);
    }
    x
}

fn base_w(msg: &[u8; HASH_LEN]) -> [u8; LEN] {
    let mut out = [0u8; LEN];
    let mut i = 0;
    for byte in msg {
        out[i] = byte >> 4;
        out[i + 1] = byte & 0x0f;
        i += 2;
    }
    let mut csum: u32 = 0;
    for d in out.iter().take(LEN1) {
        csum += (W as u32 - 1) - u32::from(*d);
    }
    // encode checksum as 3 base-w digits (MSB first)
    out[LEN1] = ((csum >> 8) & 0x0f) as u8;
    out[LEN1 + 1] = ((csum >> 4) & 0x0f) as u8;
    out[LEN1 + 2] = (csum & 0x0f) as u8;
    out
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct OtsSecret {
    seed: [u8; HASH_LEN],
}

impl OtsSecret {
    pub fn from_seed(seed: [u8; HASH_LEN]) -> Self {
        Self { seed }
    }

    fn sk_i(&self, i: usize) -> [u8; HASH_LEN] {
        let mut buf = [0u8; HASH_LEN + 2];
        buf[..HASH_LEN].copy_from_slice(&self.seed);
        buf[HASH_LEN..].copy_from_slice(&(i as u16).to_le_bytes());
        keccak256(&buf)
    }

    pub fn public(&self) -> OtsPublic {
        let mut acc = Vec::with_capacity(LEN * HASH_LEN);
        for i in 0..LEN {
            let pk_i = chain(self.sk_i(i), 0, W - 1);
            acc.extend_from_slice(&pk_i);
        }
        OtsPublic {
            hash: keccak256(&acc),
        }
    }

    pub fn sign(&self, message: &[u8]) -> OtsSignature {
        let digest = keccak256(message);
        let digits = base_w(&digest);
        let mut sig = vec![0u8; SIG_CHAIN_BYTES];
        for i in 0..LEN {
            let s = chain(self.sk_i(i), 0, digits[i] as usize);
            let off = i * HASH_LEN;
            sig[off..off + HASH_LEN].copy_from_slice(&s);
        }
        OtsSignature { bytes: sig }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtsPublic {
    pub hash: [u8; HASH_LEN],
}

impl OtsPublic {
    pub fn to_wire(&self) -> [u8; WIRE_PK_LEN] {
        let mut out = [0u8; WIRE_PK_LEN];
        out[0] = 1; // version
        out[1..9].copy_from_slice(b"glow-ax0");
        out[9..].copy_from_slice(&self.hash);
        out
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OtsSignature {
    pub bytes: Vec<u8>,
}

impl OtsSignature {
    pub fn verify(&self, message: &[u8], pk: &OtsPublic) -> Result<(), AxError> {
        if self.bytes.len() != SIG_CHAIN_BYTES {
            return Err(AxError::Encoding {
                got: self.bytes.len(),
                expected: SIG_CHAIN_BYTES,
            });
        }
        let digest = keccak256(message);
        let digits = base_w(&digest);
        let mut acc = Vec::with_capacity(LEN * HASH_LEN);
        for i in 0..LEN {
            let mut x = [0u8; HASH_LEN];
            let off = i * HASH_LEN;
            x.copy_from_slice(&self.bytes[off..off + HASH_LEN]);
            let remaining = (W - 1) - digits[i] as usize;
            let pk_i = chain(x, digits[i] as usize, remaining);
            acc.extend_from_slice(&pk_i);
        }
        if keccak256(&acc) == pk.hash {
            Ok(())
        } else {
            Err(AxError::Verify)
        }
    }
}

/// Derive the epoch OTS seed: HKDF-SHA256(vote_seed, info = glow-qg-ots-v1 || epoch || identity).
pub fn derive_ots_seed(vote_seed: &[u8], epoch: u64, identity: &[u8; 32]) -> Result<[u8; HASH_LEN], AxError> {
    let hk = Hkdf::<Sha256>::new(None, vote_seed);
    let mut info = Vec::with_capacity(16 + 8 + 32);
    info.extend_from_slice(b"glow-qg-ots-v1");
    info.extend_from_slice(&epoch.to_le_bytes());
    info.extend_from_slice(identity);
    let mut out = [0u8; HASH_LEN];
    hk.expand(&info, &mut out).map_err(|_| AxError::Hkdf)?;
    Ok(out)
}

fn merkle_parent(left: &[u8; HASH_LEN], right: &[u8; HASH_LEN]) -> [u8; HASH_LEN] {
    let mut buf = [0u8; HASH_LEN * 2];
    buf[..HASH_LEN].copy_from_slice(left);
    buf[HASH_LEN..].copy_from_slice(right);
    keccak256(&buf)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct XmssPublic {
    pub root: [u8; HASH_LEN],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct XmssSignature {
    pub index: u16,
    pub ots: OtsSignature,
    pub auth: Vec<[u8; HASH_LEN]>,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct XmssSecret {
    forest_seed: [u8; HASH_LEN],
}

impl XmssSecret {
    pub fn from_seed(forest_seed: [u8; HASH_LEN]) -> Self {
        Self { forest_seed }
    }

    fn leaf_seed(&self, index: u16) -> [u8; HASH_LEN] {
        let mut buf = [0u8; HASH_LEN + 2];
        buf[..HASH_LEN].copy_from_slice(&self.forest_seed);
        buf[HASH_LEN..].copy_from_slice(&index.to_le_bytes());
        keccak256(&buf)
    }

    fn leaf_pk(&self, index: u16) -> OtsPublic {
        OtsSecret::from_seed(self.leaf_seed(index)).public()
    }

    /// Full tree (256 leaves). Call once per epoch, before the boundary.
    pub fn public_and_auth(&self) -> (XmssPublic, Vec<Vec<[u8; HASH_LEN]>>) {
        let mut levels: Vec<Vec<[u8; HASH_LEN]>> = Vec::with_capacity(XMSS_HEIGHT + 1);
        levels.push(
            (0..XMSS_LEAVES as u16)
                .map(|i| self.leaf_pk(i).hash)
                .collect(),
        );
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);
            for chunk in prev.chunks(2) {
                next.push(merkle_parent(&chunk[0], &chunk[1]));
            }
            levels.push(next);
        }
        let mut auth_at = vec![Vec::with_capacity(XMSS_HEIGHT); XMSS_LEAVES];
        for i in 0..XMSS_LEAVES {
            let mut idx = i;
            for h in 0..XMSS_HEIGHT {
                auth_at[i].push(levels[h][idx ^ 1]);
                idx /= 2;
            }
        }
        (
            XmssPublic {
                root: levels[XMSS_HEIGHT][0],
            },
            auth_at,
        )
    }

    pub fn sign(&self, index: u16, message: &[u8], auth: &[[u8; HASH_LEN]]) -> Result<XmssSignature, AxError> {
        if index as usize >= XMSS_LEAVES {
            return Err(AxError::Index(index));
        }
        let ots = OtsSecret::from_seed(self.leaf_seed(index)).sign(message);
        Ok(XmssSignature {
            index,
            ots,
            auth: auth.to_vec(),
        })
    }
}

impl XmssSignature {
    pub fn verify(&self, message: &[u8], pk: &XmssPublic) -> Result<(), AxError> {
        if self.auth.len() != XMSS_HEIGHT {
            return Err(AxError::Encoding {
                got: self.auth.len(),
                expected: XMSS_HEIGHT,
            });
        }
        if self.index as usize >= XMSS_LEAVES {
            return Err(AxError::Index(self.index));
        }
        let ots_pk = ots_pk_from_sig(&self.ots, message)?;
        let mut node = ots_pk.hash;
        let mut idx = self.index as usize;
        for sib in &self.auth {
            node = if idx % 2 == 0 {
                merkle_parent(&node, sib)
            } else {
                merkle_parent(sib, &node)
            };
            idx /= 2;
        }
        if node == pk.root {
            Ok(())
        } else {
            Err(AxError::Verify)
        }
    }
}

fn ots_pk_from_sig(sig: &OtsSignature, message: &[u8]) -> Result<OtsPublic, AxError> {
    // Reconstruct pk hash the same way verify does, then wrap.
    if sig.bytes.len() != SIG_CHAIN_BYTES {
        return Err(AxError::Encoding {
            got: sig.bytes.len(),
            expected: SIG_CHAIN_BYTES,
        });
    }
    let digest = keccak256(message);
    let digits = base_w(&digest);
    let mut acc = Vec::with_capacity(LEN * HASH_LEN);
    for i in 0..LEN {
        let mut x = [0u8; HASH_LEN];
        let off = i * HASH_LEN;
        x.copy_from_slice(&sig.bytes[off..off + HASH_LEN]);
        let remaining = (W - 1) - digits[i] as usize;
        let pk_i = chain(x, digits[i] as usize, remaining);
        acc.extend_from_slice(&pk_i);
    }
    Ok(OtsPublic {
        hash: keccak256(&acc),
    })
}

/// Precompute 256-leaf forest. Returns Merkle root and per-leaf auth paths.
pub fn precompute_epoch(epoch: u64, vote_seed: &[u8], identity: &[u8; 32]) -> Result<(XmssPublic, XmssSecret, Vec<Vec<[u8; HASH_LEN]>>), AxError> {
    let seed = derive_ots_seed(vote_seed, epoch, identity)?;
    let sk = XmssSecret::from_seed(seed);
    let (pk, auth) = sk.public_and_auth();
    Ok((pk, sk, auth))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ots_sign_verify() {
        let sk = OtsSecret::from_seed([7u8; 32]);
        let pk = sk.public();
        let sig = sk.sign(b"glow-vote");
        sig.verify(b"glow-vote", &pk).unwrap();
        assert!(sig.verify(b"other", &pk).is_err());
    }

    #[test]
    fn checksum_changes_on_flip() {
        let a = base_w(&[0u8; 32]);
        let mut m = [0u8; 32];
        m[0] = 1;
        let b = base_w(&m);
        assert_ne!(a, b);
        assert_eq!(a.len(), LEN);
    }

    #[test]
    fn xmss_roundtrip() {
        let sk = XmssSecret::from_seed([9u8; 32]);
        let (pk, auth) = sk.public_and_auth();
        let idx = 13u16;
        let sig = sk.sign(idx, b"slot-hash", &auth[idx as usize]).unwrap();
        sig.verify(b"slot-hash", &pk).unwrap();
        assert!(sig.verify(b"nope", &pk).is_err());
    }

    #[test]
    fn wire_pk_len() {
        let pk = OtsSecret::from_seed([1u8; 32]).public();
        assert_eq!(pk.to_wire().len(), WIRE_PK_LEN);
    }
}
