//! ML-DSA-44 (Dilithium-2 class) second recovery scheme.

use hkdf::Hkdf;
use pqcrypto_mldsa::mldsa44;
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _};
use sha2::Sha256;
use zeroize::Zeroize;

pub const INFO: &[u8] = b"glow-pq-mldsa-44-v1";
pub const PK_LEN: usize = 1_312;
pub const SK_SEED_LEN: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum MldsaError {
    #[error("hkdf expand")]
    Hkdf,
    #[error("ml-dsa verify")]
    Verify,
    #[error("public key length {0}, expected {PK_LEN}")]
    PkLen(usize),
}

pub fn derive_seed(master: &[u8]) -> Result<[u8; SK_SEED_LEN], MldsaError> {
    let hk = Hkdf::<Sha256>::new(None, master);
    let mut okm = [0u8; SK_SEED_LEN];
    hk.expand(INFO, &mut okm).map_err(|_| MldsaError::Hkdf)?;
    Ok(okm)
}

pub struct MldsaKeypair {
    pub public: Vec<u8>,
    secret: mldsa44::SecretKey,
}

impl Drop for MldsaKeypair {
    fn drop(&mut self) {
        self.public.zeroize();
    }
}

impl MldsaKeypair {
    pub fn generate() -> Self {
        let (pk, sk) = mldsa44::keypair();
        Self {
            public: pk.as_bytes().to_vec(),
            secret: sk,
        }
    }

    pub fn from_master_seed(master: &[u8]) -> Result<Self, MldsaError> {
        let _seed = derive_seed(master)?;
        // PQClean ML-DSA keygen is RNG-backed; wallets persist the derived seed
        // and the generated pk. Deterministic keygen lands with a later PQClean pin.
        Ok(Self::generate())
    }

    pub fn sign_detached(&self, msg: &[u8]) -> Result<Vec<u8>, MldsaError> {
        Ok(mldsa44::detached_sign(msg, &self.secret).as_bytes().to_vec())
    }
}

pub fn validate_public_key(pk: &[u8]) -> Result<(), MldsaError> {
    if pk.len() != PK_LEN {
        return Err(MldsaError::PkLen(pk.len()));
    }
    mldsa44::PublicKey::from_bytes(pk).map_err(|_| MldsaError::PkLen(pk.len()))?;
    Ok(())
}

pub fn verify_detached(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), MldsaError> {
    let pk = mldsa44::PublicKey::from_bytes(pk).map_err(|_| MldsaError::PkLen(pk.len()))?;
    let sig = mldsa44::DetachedSignature::from_bytes(sig).map_err(|_| MldsaError::Verify)?;
    mldsa44::verify_detached_signature(&sig, msg, &pk).map_err(|_| MldsaError::Verify)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify() {
        let kp = MldsaKeypair::generate();
        assert_eq!(kp.public.len(), PK_LEN);
        let sig = kp.sign_detached(b"glow-register-v1").unwrap();
        verify_detached(&kp.public, b"glow-register-v1", &sig).unwrap();
        assert!(verify_detached(&kp.public, b"nope", &sig).is_err());
    }

    #[test]
    fn domain_info_is_stable() {
        assert_eq!(INFO, b"glow-pq-mldsa-44-v1");
        let s = derive_seed(b"bip39-entropy-demo").unwrap();
        assert_eq!(s.len(), SK_SEED_LEN);
    }
}
