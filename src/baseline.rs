//! Baselines and diffs: which findings are new since a saved scan.
//!
//! Identity is the finding fingerprint (rule, algorithm, symbol and evidence;
//! never path or line) plus an ordinal among findings with the same
//! fingerprint, taken in the scan's deterministic order. Line churn and file
//! moves therefore do not turn old findings into new ones.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::finding::Finding;

/// Bumped when the baseline file shape changes incompatibly.
pub const BASELINE_VERSION: u32 = 1;

/// One saved finding. `path` and `line` are for people reading the file; they
/// are not part of the identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub fingerprint: String,
    pub ordinal: u32,
    pub rule_id: String,
    pub algorithm: String,
    pub path: String,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub version: u32,
    pub entries: Vec<Entry>,
}

/// The result of comparing a scan with a baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffSummary {
    pub baseline_total: usize,
    pub unchanged: usize,
    pub new: usize,
    /// In the baseline but no longer found.
    pub fixed: Vec<Entry>,
}

#[derive(Debug)]
pub struct BaselineError(pub String);

impl std::fmt::Display for BaselineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BaselineError {}

/// Ordinal of each finding among those sharing its fingerprint.
fn ordinals(findings: &[Finding]) -> Vec<(String, u32)> {
    let mut seen: BTreeMap<String, u32> = BTreeMap::new();
    findings
        .iter()
        .map(|f| {
            let fp = f.fingerprint();
            let n = seen.entry(fp.clone()).or_insert(0);
            let ordinal = *n;
            *n += 1;
            (fp, ordinal)
        })
        .collect()
}

impl Baseline {
    /// Snapshot `findings`, which must be in the scan's deterministic order.
    pub fn from_findings(findings: &[Finding]) -> Baseline {
        let entries = findings
            .iter()
            .zip(ordinals(findings))
            .map(|(f, (fingerprint, ordinal))| Entry {
                fingerprint,
                ordinal,
                rule_id: f.rule_id.clone(),
                algorithm: f.algorithm.name(),
                path: f.location.path.clone(),
                line: f.location.line,
            })
            .collect();
        Baseline {
            version: BASELINE_VERSION,
            entries,
        }
    }

    pub fn load(path: &Path) -> Result<Baseline, BaselineError> {
        let text = fs::read_to_string(path)
            .map_err(|e| BaselineError(format!("cannot read baseline {}: {e}", path.display())))?;
        let baseline: Baseline = serde_json::from_str(&text)
            .map_err(|e| BaselineError(format!("invalid baseline {}: {e}", path.display())))?;
        if baseline.version != BASELINE_VERSION {
            return Err(BaselineError(format!(
                "baseline {} has version {}, this build reads version {BASELINE_VERSION}",
                path.display(),
                baseline.version
            )));
        }
        Ok(baseline)
    }

    pub fn save(&self, path: &Path) -> Result<(), BaselineError> {
        let mut text = serde_json::to_string_pretty(self).expect("baseline serializes");
        text.push('\n');
        fs::write(path, text)
            .map_err(|e| BaselineError(format!("cannot write baseline {}: {e}", path.display())))
    }

    /// Compare `findings` (scan order) with this baseline. Returns the indexes of
    /// the new findings and the summary.
    pub fn diff(&self, findings: &[Finding]) -> (Vec<usize>, DiffSummary) {
        let mut have: BTreeMap<&str, u32> = BTreeMap::new();
        for e in &self.entries {
            *have.entry(e.fingerprint.as_str()).or_insert(0) += 1;
        }
        let mut new = Vec::new();
        let mut matched: BTreeMap<String, u32> = BTreeMap::new();
        for (i, (fp, ordinal)) in ordinals(findings).into_iter().enumerate() {
            if ordinal < have.get(fp.as_str()).copied().unwrap_or(0) {
                *matched.entry(fp).or_insert(0) += 1;
            } else {
                new.push(i);
            }
        }
        let fixed: Vec<Entry> = self
            .entries
            .iter()
            .filter(|e| e.ordinal >= matched.get(&e.fingerprint).copied().unwrap_or(0))
            .cloned()
            .collect();
        let summary = DiffSummary {
            baseline_total: self.entries.len(),
            unchanged: findings.len() - new.len(),
            new: new.len(),
            fixed,
        };
        (new, summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Algorithm, Confidence, Location, Params, Usage};

    fn finding(path: &str, line: u32, evidence: &str) -> Finding {
        let mut f = Finding::new(
            "go.rsa.GenerateKey",
            Algorithm::Rsa,
            Usage::KeyGeneration,
            Params::unknown(),
            Confidence::High,
            Location::new(path, line, None),
        );
        f.evidence_hash = Some(evidence.into());
        f
    }

    #[test]
    fn line_churn_and_file_moves_are_not_new() {
        let base = Baseline::from_findings(&[finding("a.go", 10, "x")]);
        let (new, d) = base.diff(&[finding("moved/b.go", 99, "x")]);
        assert!(new.is_empty());
        assert_eq!((d.unchanged, d.new, d.fixed.len()), (1, 0, 0));
    }

    #[test]
    fn a_new_use_and_a_fixed_use_are_reported() {
        let base = Baseline::from_findings(&[finding("a.go", 1, "old")]);
        let (new, d) = base.diff(&[finding("a.go", 1, "fresh")]);
        assert_eq!(new, [0]);
        assert_eq!((d.new, d.fixed.len()), (1, 1));
        assert_eq!(d.fixed[0].fingerprint, base.entries[0].fingerprint);
    }

    #[test]
    fn identical_findings_are_counted_by_ordinal() {
        let one = [finding("a.go", 1, "x")];
        let two = [finding("a.go", 1, "x"), finding("b.go", 2, "x")];
        let (new, d) = Baseline::from_findings(&one).diff(&two);
        assert_eq!(new, [1], "the second identical use is the new one");
        assert_eq!(d.unchanged, 1);
        let (new, d) = Baseline::from_findings(&two).diff(&one);
        assert!(new.is_empty());
        assert_eq!(d.fixed.len(), 1);
        assert_eq!(d.fixed[0].ordinal, 1);
    }

    #[test]
    fn save_and_load_round_trip_and_corrupt_files_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("b.json");
        let base = Baseline::from_findings(&[finding("a.go", 1, "x")]);
        base.save(&path).unwrap();
        assert_eq!(Baseline::load(&path).unwrap(), base);
        fs::write(&path, "{not json").unwrap();
        assert!(Baseline::load(&path).is_err());
        fs::write(&path, r#"{"version":9,"entries":[]}"#).unwrap();
        assert!(
            Baseline::load(&path)
                .unwrap_err()
                .to_string()
                .contains("version 9")
        );
        assert!(Baseline::load(&dir.path().join("missing.json")).is_err());
    }
}
