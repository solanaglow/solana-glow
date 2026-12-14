use criterion::{criterion_group, criterion_main, Criterion};
use glow_ax::OtsSecret;
use glow_falcon::FalconKeypair;

fn ax_ots(c: &mut Criterion) {
    let sk = OtsSecret::from_seed([7u8; 32]);
    let pk = sk.public();
    let sig = sk.sign(b"glow-vote");
    c.bench_function("ax_ots_verify", |b| {
        b.iter(|| sig.verify(b"glow-vote", &pk).unwrap())
    });
}

fn falcon(c: &mut Criterion) {
    let kp = FalconKeypair::generate();
    let sig = kp.sign_detached(b"glow-register-v1").unwrap();
    c.bench_function("falcon512_verify", |b| {
        b.iter(|| glow_falcon::verify_detached(&kp.public, b"glow-register-v1", &sig).unwrap())
    });
}

criterion_group!(benches, ax_ots, falcon);
criterion_main!(benches);
