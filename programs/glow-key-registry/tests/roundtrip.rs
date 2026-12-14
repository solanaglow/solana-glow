use ed25519_dalek::{Signer, SigningKey};
use glow_agility::{GlowAgility, SchemeId};
use glow_falcon::FalconKeypair;
use glow_key_registry::{process_register, process_revoke, register_preimage, RegistryAccount};

#[test]
fn register_then_revoke_falcon() {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let owner = sk.verifying_key().to_bytes();
    let mut acct = RegistryAccount::new(owner);
    let agility = GlowAgility::default();
    let falcon = FalconKeypair::generate();
    let bh = [1u8; 32];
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
        50,
    )
    .unwrap();
    process_revoke(&mut acct, SchemeId::Falcon512, 51).unwrap();
    assert!(!acct.has(SchemeId::Falcon512));
}
