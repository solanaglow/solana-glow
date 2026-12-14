use clap::Parser;
use glow_sdk::{recommendation, TREASURY};

#[derive(Parser)]
struct Cli {
    #[arg(long)]
    address: String,
}

fn main() {
    let cli = Cli::parse();
    println!("address={}", cli.address);
    println!("treasury={TREASURY}");
    println!("{}", recommendation(None));
}
