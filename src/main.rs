use std::io::{self, Write};
use std::process::ExitCode;

use clap::Parser;
use vantage::cli::{Cli, run};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut out = io::stdout().lock();
    let mut err = io::stderr().lock();
    let code = run(cli, &mut out, &mut err);
    let _ = out.flush();
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
