//! Command-line interface. `run` takes writers so it can be tested directly.

use std::io::Write;
use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

use crate::baseline::Baseline;
use crate::detector;
use crate::detectors;
use crate::finding::QuantumExposure;
use crate::output::{cbom, json, sarif};
use crate::policy;
use crate::probe;
use crate::registry::Registry;
use crate::suppress;
use crate::walk::WalkOptions;

/// Exit status of a successful, complete scan.
pub const EXIT_OK: i32 = 0;
/// The scan could not run (bad path, I/O failure).
pub const EXIT_FAILURE: i32 = 1;
/// The scan ran but skipped some files; results are incomplete.
pub const EXIT_PARTIAL: i32 = 3;
/// `--fail-on` matched a new, unsuppressed finding.
pub const EXIT_POLICY: i32 = 4;

/// Inventory quantum-vulnerable cryptography in code and endpoints.
#[derive(Parser)]
#[command(version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Serve vantage to AI agents over the Model Context Protocol (stdio).
    Mcp {
        /// Scans may only read below this directory.
        #[arg(long, default_value = ".")]
        root: PathBuf,
        /// Enable the probe tool, limited to the hosts in this file.
        #[arg(long, value_name = "FILE")]
        allow_file: Option<PathBuf>,
    },
    /// Scan a file or directory for cryptographic uses.
    Scan {
        /// File or directory to scan.
        path: PathBuf,
        #[command(flatten)]
        reporting: Reporting,
    },
    /// Probe live TLS and SSH endpoints (only the hosts you list; you must be authorized to test them).
    Probe {
        /// `host[:port]`, `tls://host[:port]` or `ssh://host[:port]` (default ports 443 and 22).
        #[arg(required = true, num_args = 1..)]
        targets: Vec<String>,
        /// Connection and read timeout, in milliseconds.
        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,
        /// Pause between connections to a target, in milliseconds.
        #[arg(long, default_value_t = 100)]
        delay_ms: u64,
        /// File listing the hosts this run may probe (`host`, `host:port`, `*.domain`).
        #[arg(long, value_name = "FILE")]
        allow_file: Option<PathBuf>,
        #[command(flatten)]
        reporting: Reporting,
    },
}

/// Baseline, gating and output options shared by `scan` and `probe`.
#[derive(clap::Args, Clone)]
pub struct Reporting {
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Json)]
    pub format: Format,
    /// Compare with a baseline and report only findings that are new.
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,
    /// Save the current findings as a baseline.
    #[arg(long, value_name = "FILE")]
    pub baseline_write: Option<PathBuf>,
    /// Exit 4 when a new, unsuppressed finding matches (needs --baseline).
    #[arg(long, value_enum, requires = "baseline")]
    pub fail_on: Option<FailOn>,
}

/// Which new findings fail the run.
#[derive(Clone, Copy, ValueEnum)]
pub enum FailOn {
    /// Quantum-vulnerable ones.
    Vulnerable,
    /// Broken or disallowed today, quantum aside: MD5, SHA-1, DES, RC4, RSA/DH below 2048 bits.
    Weak,
    /// Any new finding.
    Any,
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
        Command::Mcp { root, allow_file } => {
            let config = crate::mcp::Config { root, allow_file };
            let stdin = std::io::stdin();
            match crate::mcp::serve(&config, &mut stdin.lock(), out) {
                Ok(()) => EXIT_OK,
                Err(e) => {
                    let _ = writeln!(err, "vantage: mcp: {e}");
                    EXIT_FAILURE
                }
            }
        }
        Command::Scan { path, reporting } => {
            let registry = Registry::embedded();
            let report =
                match detector::scan(&path, &WalkOptions::default(), &detectors::all(), registry) {
                    Ok(report) => report,
                    Err(e) => {
                        let _ = writeln!(err, "vantage: {e}");
                        return EXIT_FAILURE;
                    }
                };
            let config_dir = if path.is_dir() {
                path.clone()
            } else {
                path.parent().map(PathBuf::from).unwrap_or_default()
            };
            finish(report, &config_dir, &reporting, out, err)
        }
        Command::Probe {
            targets,
            timeout_ms,
            delay_ms,
            allow_file,
            reporting,
        } => {
            let allow = match allow_file.as_deref().map(load_allow_list).transpose() {
                Ok(a) => a,
                Err(e) => {
                    let _ = writeln!(err, "vantage: {e}");
                    return EXIT_FAILURE;
                }
            };
            let opts = probe::Options {
                timeout: std::time::Duration::from_millis(timeout_ms),
                delay: std::time::Duration::from_millis(delay_ms),
                allow,
            };
            let report = match probe::probe_all(&targets, &opts, Registry::embedded()) {
                Ok(report) => report,
                Err(e) => {
                    let _ = writeln!(err, "vantage: {e}");
                    return EXIT_FAILURE;
                }
            };
            finish(report, std::path::Path::new("."), &reporting, out, err)
        }
    }
}

fn load_allow_list(path: &std::path::Path) -> Result<probe::allow::AllowList, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read allow list {}: {e}", path.display()))?;
    probe::allow::AllowList::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Suppress, diff against a baseline, render, and decide the exit status.
fn finish(
    mut report: detector::ScanReport,
    config_dir: &std::path::Path,
    opts: &Reporting,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let registry = Registry::embedded();
    let config = match suppress::Config::load(config_dir) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(err, "vantage: {e}");
            return EXIT_FAILURE;
        }
    };
    suppress::apply(&mut report, &config, &suppress::today());
    config.policy.apply(&mut report.findings);
    // The command line wins over the policy file's default gate.
    let gate = opts.fail_on.or_else(|| {
        config
            .policy
            .fail_on
            .as_deref()
            .and_then(|v| FailOn::from_str(v, true).ok())
    });
    if gate.is_some() && opts.fail_on.is_none() && opts.baseline.is_none() {
        let _ = writeln!(
            err,
            "vantage: note: policy.fail_on is set but no --baseline was given; \
             without a baseline \"new\" is undefined, so nothing can fail"
        );
    }

    // The baseline records every finding, suppressed or not, so a
    // suppression expiring later shows up as new, not silently.
    if let Some(file) = &opts.baseline_write
        && let Err(e) = Baseline::from_findings(&report.findings).save(file)
    {
        let _ = writeln!(err, "vantage: {e}");
        return EXIT_FAILURE;
    }
    if let Some(file) = &opts.baseline {
        let base = match Baseline::load(file) {
            Ok(b) => b,
            Err(e) => {
                let _ = writeln!(err, "vantage: {e}");
                return EXIT_FAILURE;
            }
        };
        let (new, summary) = base.diff(&report.findings);
        let mut keep = vec![false; report.findings.len()];
        for i in new {
            keep[i] = true;
        }
        let mut index = 0;
        report.findings.retain(|_| {
            index += 1;
            keep[index - 1]
        });
        report.diff = Some(summary);
    }
    for note in &report.notes {
        let _ = writeln!(err, "vantage: note: {note}");
    }

    let text = match opts.format {
        Format::Json => json::render(&report, registry),
        Format::Sarif => sarif::render(&report, registry),
        Format::Cbom => cbom::render(&report, registry),
    };
    if let Err(e) = out.write_all(text.as_bytes()) {
        let _ = writeln!(err, "vantage: cannot write output: {e}");
        return EXIT_FAILURE;
    }
    if !report.is_complete() {
        let _ = writeln!(
            err,
            "vantage: scan incomplete: {} file(s) skipped (see `issues`)",
            report.issues.len()
        );
        return EXIT_PARTIAL;
    }
    let failing = (opts.baseline.is_some() || opts.fail_on.is_some())
        .then_some(gate)
        .flatten()
        .is_some_and(|rule| {
            report.findings.iter().any(|f| {
                f.suppression.is_none()
                    && match rule {
                        FailOn::Any => true,
                        FailOn::Vulnerable => f.exposure == QuantumExposure::Vulnerable,
                        FailOn::Weak => policy::is_weak(registry, f),
                    }
            })
        });
    if failing {
        let _ = writeln!(err, "vantage: new findings match --fail-on");
        return EXIT_POLICY;
    }
    EXIT_OK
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
