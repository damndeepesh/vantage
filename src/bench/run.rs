//! Run the detectors over a labelled directory and score the result.

use std::fmt;
use std::fs;
use std::path::Path;

use super::score::{Scores, score};
use super::want::{self, Expectation};
use crate::detector;
use crate::detectors;
use crate::registry::Registry;
use crate::walk::{self, WalkOptions};

/// Why an evaluation could not run. Never swallowed: a half-scored corpus is a lie.
#[derive(Debug)]
pub struct BenchError(pub String);

impl fmt::Display for BenchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BenchError {}

/// Result of scoring one labelled directory.
#[derive(Debug)]
pub struct Evaluation {
    pub scores: Scores,
    pub files_scanned: usize,
    /// False when the scan skipped files; scores then understate recall.
    pub complete: bool,
}

/// Every expectation labelled in the `.go` files under `root`.
pub fn expectations(root: &Path) -> Result<Vec<Expectation>, BenchError> {
    let walked = walk::walk(root, &WalkOptions::default())
        .map_err(|e| BenchError(format!("cannot walk {}: {e}", root.display())))?;
    let mut all = Vec::new();
    for file in walked.files.iter().filter(|f| f.relative.ends_with(".go")) {
        let source = fs::read_to_string(&file.absolute)
            .map_err(|e| BenchError(format!("cannot read {}: {e}", file.relative)))?;
        all.extend(want::parse(&file.relative, &source).map_err(|e| BenchError(e.to_string()))?);
    }
    all.sort();
    Ok(all)
}

/// Scan `root` with the built-in detectors and score against its inline labels.
pub fn evaluate(root: &Path) -> Result<Evaluation, BenchError> {
    let expected = expectations(root)?;
    let report = detector::scan(
        root,
        &WalkOptions::default(),
        &detectors::go_only(),
        Registry::embedded(),
    )
    .map_err(|e| BenchError(format!("cannot scan {}: {e}", root.display())))?;
    Ok(Evaluation {
        scores: score(&report.findings, &expected),
        files_scanned: report.files_scanned,
        complete: report.is_complete(),
    })
}
