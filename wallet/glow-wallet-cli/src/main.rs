use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use glow_falcon::FalconKeypair;
use glow_mldsa::MldsaKeypair;
use glow_sdk::{parse_scheme, recommendation, SchemeId, TREASURY};
use std::fs;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "glow-wallet", version, about = "Solana Glow wallet — Ed25519 + PQ recovery")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print lamports placeholder / cluster-agnostic inspect banner.
    Balance { address: String },
    /// Derive and print a PQ public key for registration (does not submit).
    RegisterPq {
        #[arg(long)]
        scheme: String,
        #[arg(long)]
        keypair: PathBuf,
        #[arg(long, default_value = "https://api.mainnet-beta.solana.com")]
        url: String,
    },
    Inspect { address: String },
    RecommendMigration {
        #[arg(long)]
        address: String,
    },
    RecoverTest {
        #[arg(long)]
        scheme: String,
        #[arg(long)]
        keypair: PathBuf,
    },
    Treasury,
}

fn load_seed(path: &PathBuf) -> Result<Vec<u8>> {
    let raw = fs::read_to_string(path).or_else(|_| {
        fs::read(path).map(|b| String::from_utf8_lossy(&b).into_owned())
    })?;
    let trimmed = raw.trim();
    if let Ok(bytes) = serde_json::from_str::<Vec<u8>>(trimmed) {
        return Ok(bytes);
    }
    Ok(trimmed.as_bytes().to_vec())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Balance { address } => {
            println!("{address}");
            println!("glow-wallet: use solana RPC getBalance; address model is unchanged Ed25519.");
        }
        Cmd::RegisterPq {
            scheme,
            keypair,
            url,
        } => {
            let id = parse_scheme(&scheme)?;
            let seed = load_seed(&keypair).context("keypair")?;
            match id {
                SchemeId::Falcon512 => {
                    let kp = FalconKeypair::from_master_seed(&seed)?;
                    println!("scheme=falcon512 pk_len={} rpc={url}", kp.public.len());
                    println!("hex={}", hex_encode(&kp.public));
                    println!("submit via glow-key-registry Register (SIMD-0G01) against {url}");
                }
                SchemeId::Mldsa44 => {
                    let kp = MldsaKeypair::from_master_seed(&seed)?;
                    println!("scheme=mldsa44 pk_len={} rpc={url}", kp.public.len());
                    println!("hex={}", hex_encode(&kp.public));
                }
                _ => bail!("register-pq supports falcon512 and mldsa44"),
            }
        }
        Cmd::Inspect { address } => {
            println!("address={address}");
            println!("registry PDA seeds: [\"glow-registry\", pubkey]");
            println!("{}", recommendation(None));
        }
        Cmd::RecommendMigration { address } => {
            println!("address={address}");
            println!("{}", recommendation(None));
        }
        Cmd::RecoverTest { scheme, keypair } => {
            let id = parse_scheme(&scheme)?;
            let seed = load_seed(&keypair)?;
            match id {
                SchemeId::Falcon512 => {
                    let kp = FalconKeypair::from_master_seed(&seed)?;
                    let sig = kp.sign_detached(b"glow-recover-test-v1")?;
                    glow_falcon::verify_detached(&kp.public, b"glow-recover-test-v1", &sig)?;
                    println!("falcon-512 recover-test: ok (sig {} B)", sig.len());
                }
                SchemeId::Mldsa44 => {
                    let kp = MldsaKeypair::from_master_seed(&seed)?;
                    let sig = kp.sign_detached(b"glow-recover-test-v1")?;
                    glow_mldsa::verify_detached(&kp.public, b"glow-recover-test-v1", &sig)?;
                    println!("ml-dsa-44 recover-test: ok (sig {} B)", sig.len());
                }
                _ => bail!("recover-test: falcon512 or mldsa44"),
            }
        }
        Cmd::Treasury => println!("{TREASURY}"),
    }
    Ok(())
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
