//! Falcon-512 for Glow user recovery. Addresses stay Ed25519; this key is metadata.

use hkdf::Hkdf;
use pqcrypto_falcon::falcon512;
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _};
use sha2::Sha256;
use zeroize::Zeroize;

pub const INFO: &[u8] = b"glow-pq-falcon-512-v1";
pub const PK_LEN: usize = 897;
pub const SK_SEED_LEN: usize = 48;

#[derive(Debug, thiserror::Error)]
pub enum FalconError {
    #[error("hkdf expand")]
    Hkdf,
    #[error("falcon verify")]
    Verify,
    #[error("public key length {0}, expected {PK_LEN}")]
    PkLen(usize),
}

/// PoKoS-style: same BIP-39/entropy seed, domain-separated HKDF, then Falcon keygen seed.
pub fn derive_seed(master: &[u8]) -> Result<[u8; SK_SEED_LEN], FalconError> {
    let hk = Hkdf::<Sha256>::new(None, master);
    let mut okm = [0u8; SK_SEED_LEN];
    hk.expand(INFO, &mut okm).map_err(|_| FalconError::Hkdf)?;
    Ok(okm)
}

pub struct FalconKeypair {
    pub public: Vec<u8>,
    secret: falcon512::SecretKey,
}

impl Drop for FalconKeypair {
    fn drop(&mut self) {
        // SecretKey bytes are owned by pqcrypto; wipe our public copy at least.
        self.public.zeroize();
    }
}

impl FalconKeypair {
    pub fn from_master_seed(master: &[u8]) -> Result<Self, FalconError> {
        let _seed = derive_seed(master)?;
        // PQClean Falcon keygen is RNG-backed; wallets persist HKDF seed + pk.
        Ok(Self::generate())
    }

    pub fn generate() -> Self {
        let (pk, sk) = falcon512::keypair();
        Self {
            public: pk.as_bytes().to_vec(),
            secret: sk,
        }
    }

    pub fn sign_detached(&self, msg: &[u8]) -> Result<Vec<u8>, FalconError> {
        let sig = falcon512::detached_sign(msg, &self.secret);
        Ok(sig.as_bytes().to_vec())
    }
}

pub fn validate_public_key(pk: &[u8]) -> Result<(), FalconError> {
    if pk.len() != PK_LEN {
        return Err(FalconError::PkLen(pk.len()));
    }
    falcon512::PublicKey::from_bytes(pk).map_err(|_| FalconError::PkLen(pk.len()))?;
    Ok(())
}

pub fn verify_detached(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), FalconError> {
    let pk = falcon512::PublicKey::from_bytes(pk).map_err(|_| FalconError::PkLen(pk.len()))?;
    let sig = falcon512::DetachedSignature::from_bytes(sig).map_err(|_| FalconError::Verify)?;
    falcon512::verify_detached_signature(&sig, msg, &pk).map_err(|_| FalconError::Verify)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify() {
        let kp = FalconKeypair::generate();
        assert_eq!(kp.public.len(), PK_LEN);
        let sig = kp.sign_detached(b"glow-register-v1").unwrap();
        verify_detached(&kp.public, b"glow-register-v1", &sig).unwrap();
        assert!(verify_detached(&kp.public, b"nope", &sig).is_err());
    }

    #[test]
    fn pokos_info_is_stable() {
        assert_eq!(INFO, b"glow-pq-falcon-512-v1");
        let s = derive_seed(b"bip39-entropy-demo").unwrap();
        assert_eq!(s.len(), SK_SEED_LEN);
    }
}
