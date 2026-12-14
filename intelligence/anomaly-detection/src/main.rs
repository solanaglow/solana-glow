use clap::Parser;
use glow_anomaly::OtsWatcher;

#[derive(Parser)]
struct Cli {
    #[arg(long, default_value = "stdin")]
    source: String,
}

fn main() {
    let _ = Cli::parse();
    let mut w = OtsWatcher::default();
    // Demo: second insert is the page.
    let id = [1u8; 32];
    let _ = w.observe(0, id, 0);
    if let Some(a) = w.observe(0, id, 0) {
        println!("{}", serde_json::to_string(&a).unwrap());
    }
    eprintln!("glow-anomaly: paging only, never a vote");
}
