//! Command-line interface. `run` takes writers so it can be tested directly.

use std::io::Write;
use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

use crate::detector;
use crate::detectors;
use crate::output::{cbom, json, sarif};
use crate::registry::Registry;
use crate::walk::WalkOptions;

/// Exit status of a successful, complete scan.
pub const EXIT_OK: i32 = 0;
/// The scan could not run (bad path, I/O failure).
pub const EXIT_FAILURE: i32 = 1;
/// The scan ran but skipped some files; results are incomplete.
pub const EXIT_PARTIAL: i32 = 3;

/// Inventory quantum-vulnerable cryptography in code and endpoints.
#[derive(Parser)]
#[command(version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Scan a file or directory for cryptographic uses.
    Scan {
        /// File or directory to scan.
        path: PathBuf,
        /// Output format.
        #[arg(long, value_enum, default_value_t = Format::Json)]
        format: Format,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Format {
    Json,
    Sarif,
    Cbom,
}

/// Run the CLI and return the process exit status.
pub fn run(cli: Cli, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    match cli.command {
        Command::Scan { path, format } => {
            let registry = Registry::embedded();
            let report =
                match detector::scan(&path, &WalkOptions::default(), &detectors::all(), registry) {
                    Ok(report) => report,
                    Err(e) => {
                        let _ = writeln!(err, "vantage: {e}");
                        return EXIT_FAILURE;
                    }
                };
            let text = match format {
                Format::Json => json::render(&report, registry),
                Format::Sarif => sarif::render(&report, registry),
                Format::Cbom => cbom::render(&report, registry),
            };
            if let Err(e) = out.write_all(text.as_bytes()) {
                let _ = writeln!(err, "vantage: cannot write output: {e}");
                return EXIT_FAILURE;
            }
            if report.is_complete() {
                EXIT_OK
            } else {
                let _ = writeln!(
                    err,
                    "vantage: scan incomplete: {} file(s) skipped (see `issues`)",
                    report.issues.len()
                );
                EXIT_PARTIAL
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_scan(path: &std::path::Path) -> (i32, String, String) {
        let cli = Cli::parse_from(["vantage", "scan", &path.to_string_lossy()]);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(cli, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn scanning_an_empty_directory_succeeds_with_valid_json() {
        let dir = tempfile::tempdir().unwrap();
        let (code, out, err) = run_scan(dir.path());
        assert_eq!(code, EXIT_OK);
        assert!(err.is_empty());
        let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(doc["findings"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn a_missing_path_fails_with_a_message_on_stderr() {
        let dir = tempfile::tempdir().unwrap();
        let (code, out, err) = run_scan(&dir.path().join("missing"));
        assert_eq!(code, EXIT_FAILURE);
        assert!(out.is_empty());
        assert!(err.contains("missing"));
    }
}
