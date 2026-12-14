//! Client helpers for Glow Wallet and operators.

pub use glow_agility::{GlowAgility, SchemeId};
pub use glow_key_registry::{
    register_preimage, RegistryAccount, RegistryInstruction, PROGRAM_ID_STR, TREASURY,
};
pub use quantumglow::{precompute, QuantumglowEpoch, Replay, Vote};

#[derive(Debug, thiserror::Error)]
pub enum SdkError {
    #[error("unknown scheme name {0}")]
    Scheme(String),
}

pub fn parse_scheme(s: &str) -> Result<SchemeId, SdkError> {
    match s.to_ascii_lowercase().as_str() {
        "falcon512" | "falcon-512" | "falcon" => Ok(SchemeId::Falcon512),
        "mldsa44" | "ml-dsa-44" | "mldsa" | "dilithium" | "fips204" => Ok(SchemeId::Mldsa44),
        "ax-ots" | "ots" => Ok(SchemeId::AxOts),
        "ax-xmss" | "xmss" => Ok(SchemeId::AxXmss),
        "ed25519" => Ok(SchemeId::Ed25519),
        other => Err(SdkError::Scheme(other.into())),
    }
}

pub fn recommendation(acct: Option<&RegistryAccount>) -> &'static str {
    match acct {
        None => "Register Falcon-512 (and optionally ML-DSA-44) before 31 March 2027.",
        Some(a) if a.has(SchemeId::Falcon512) && a.has(SchemeId::Mldsa44) => {
            "Both recovery schemes registered. No action."
        }
        Some(a) if a.has(SchemeId::Falcon512) => {
            "Falcon-512 registered. Optional: add ML-DSA-44 for agility."
        }
        Some(_) => "Partial registry. Register Falcon-512.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn treasury_constant() {
        assert_eq!(TREASURY, "63q1tFY3RoWzp6F1qngKGUTNb7kuA8duvVRmuwkMsEmE");
    }

    #[test]
    fn parse_names() {
        assert_eq!(parse_scheme("falcon512").unwrap(), SchemeId::Falcon512);
    }
}
