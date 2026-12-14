//! Cryptographic agility for Solana Glow.
//!
//! Scheme bits live in cluster config (`GlowAgility`). Registry and Quantumglow
//! refuse disabled schemes. Governance flips bits; instruction data cannot.
//! Bit 0 (Ed25519) stays set through the hybrid era.

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};

pub const SCHEME_ED25519: u8 = 0;
pub const SCHEME_FALCON512: u8 = 1;
pub const SCHEME_MLDSA44: u8 = 2;
pub const SCHEME_AX_OTS: u8 = 3;
pub const SCHEME_AX_XMSS: u8 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum SchemeId {
    Ed25519 = SCHEME_ED25519,
    Falcon512 = SCHEME_FALCON512,
    Mldsa44 = SCHEME_MLDSA44,
    AxOts = SCHEME_AX_OTS,
    AxXmss = SCHEME_AX_XMSS,
}

impl SchemeId {
    pub const fn bit(self) -> u32 {
        1u32 << (self as u8)
    }

    pub const fn public_key_len(self) -> Option<usize> {
        match self {
            Self::Ed25519 => Some(32),
            Self::Falcon512 => Some(897),
            Self::Mldsa44 => Some(1_312),
            Self::AxOts => Some(41),
            Self::AxXmss => Some(41),
        }
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            SCHEME_ED25519 => Some(Self::Ed25519),
            SCHEME_FALCON512 => Some(Self::Falcon512),
            SCHEME_MLDSA44 => Some(Self::Mldsa44),
            SCHEME_AX_OTS => Some(Self::AxOts),
            SCHEME_AX_XMSS => Some(Self::AxXmss),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::Falcon512 => "falcon512",
            Self::Mldsa44 => "mldsa44",
            Self::AxOts => "ax-ots",
            Self::AxXmss => "ax-xmss",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct GlowAgility {
    pub version: u8,
    /// Enabled `SchemeId` bits. Ed25519 (bit 0) should stay set through the hybrid era.
    pub enabled: u32,
}

impl Default for GlowAgility {
    fn default() -> Self {
        Self {
            version: 1,
            enabled: SchemeId::Ed25519.bit()
                | SchemeId::Falcon512.bit()
                | SchemeId::Mldsa44.bit()
                | SchemeId::AxOts.bit()
                | SchemeId::AxXmss.bit(),
        }
    }
}

impl GlowAgility {
    pub fn is_enabled(&self, scheme: SchemeId) -> bool {
        self.enabled & scheme.bit() != 0
    }

    pub fn enable(&mut self, scheme: SchemeId) {
        self.enabled |= scheme.bit();
    }

    pub fn disable(&mut self, scheme: SchemeId) {
        self.enabled &= !scheme.bit();
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AgilityError {
    #[error("scheme {0:?} is disabled by Glow agility config")]
    Disabled(SchemeId),
    #[error("unknown scheme id {0}")]
    Unknown(u8),
}

pub fn require_enabled(cfg: &GlowAgility, scheme: SchemeId) -> Result<(), AgilityError> {
    if cfg.is_enabled(scheme) {
        Ok(())
    } else {
        Err(AgilityError::Disabled(scheme))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_enables_glow_schemes() {
        let cfg = GlowAgility::default();
        assert!(cfg.is_enabled(SchemeId::Falcon512));
        assert!(cfg.is_enabled(SchemeId::AxXmss));
    }

    #[test]
    fn disable_is_honored() {
        let mut cfg = GlowAgility::default();
        cfg.disable(SchemeId::Falcon512);
        assert!(require_enabled(&cfg, SchemeId::Falcon512).is_err());
        assert!(require_enabled(&cfg, SchemeId::Mldsa44).is_ok());
    }
}
