use clap::Parser;

/// Inventory quantum-vulnerable cryptography in code and endpoints.
#[derive(Parser)]
#[command(version, about)]
struct Cli {}

fn main() {
    let _cli = Cli::parse();
    eprintln!("vantage: no scanners implemented yet (see TODO.md)");
}
