//! Advisory only. SIMD-0G03: this binary cannot disable schemes.

use clap::Parser;
use glow_agility::SchemeId;
use serde::Serialize;

#[derive(Parser)]
struct Cli {
    #[arg(long, default_value = "once")]
    mode: String,
}

#[derive(Serialize)]
struct Risk {
    scheme: &'static str,
    id: u8,
    level: &'static str,
    note: &'static str,
}

fn main() {
    let _ = Cli::parse();
    let report = vec![
        Risk {
            scheme: SchemeId::Ed25519.name(),
            id: SchemeId::Ed25519 as u8,
            level: "watch",
            note: "Shor-vulnerable. Register recovery keys.",
        },
        Risk {
            scheme: SchemeId::Falcon512.name(),
            id: SchemeId::Falcon512 as u8,
            level: "nominal",
            note: "No public break. Monitor eprint + NIST.",
        },
        Risk {
            scheme: SchemeId::Mldsa44.name(),
            id: SchemeId::Mldsa44 as u8,
            level: "nominal",
            note: "FIPS 204. Dual-register with Falcon.",
        },
        Risk {
            scheme: SchemeId::AxXmss.name(),
            id: SchemeId::AxXmss as u8,
            level: "nominal",
            note: "Hash-based. Reuse is operator error, not cryptanalysis.",
        },
    ];
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    eprintln!("glow-threat-monitor: advisory only; will not touch GlowAgility");
}
