use anyhow::Result;
use clap::Parser;
use glow_falcon::FalconKeypair;
use glow_sdk::{recommendation, TREASURY};
use serde::Deserialize;
use std::fs;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "glow-agent", about = "Unattended Glow migration within operator policy")]
struct Cli {
    #[arg(long, default_value = "glow-agent.json")]
    policy: PathBuf,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Deserialize)]
struct Policy {
    #[serde(default)]
    allow_register_falcon: bool,
    #[serde(default)]
    master_seed_hex: Option<String>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let policy: Policy = if cli.policy.exists() {
        serde_json::from_str(&fs::read_to_string(&cli.policy)?)?
    } else {
        Policy {
            allow_register_falcon: false,
            master_seed_hex: None,
        }
    };
    println!("treasury={TREASURY}");
    println!("{}", recommendation(None));
    if !policy.allow_register_falcon {
        println!("policy: register disabled");
        return Ok(());
    }
    if cli.dry_run {
        println!("dry-run: would derive Falcon-512 and emit Register");
        return Ok(());
    }
    if let Some(hex) = policy.master_seed_hex {
        let seed = decode_hex(&hex)?;
        let kp = FalconKeypair::from_master_seed(&seed)?;
        println!("derived falcon pk_len={}", kp.public.len());
    } else {
        println!("policy allows register but no master_seed_hex");
    }
    Ok(())
}

fn decode_hex(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        anyhow::bail!("odd hex");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| anyhow::anyhow!(e)))
        .collect()
}
