//! Real-repository corpus: pinned manifest, hand labels, and scoring.
//!
//! Labels live in `bench/labels/<repo>.json`. Every finding the detector
//! reports must carry a label (`tp` or `fp`); an unlabelled finding is an
//! error, never silently counted, so scores cannot be flattered by omission.
//! Uses the detector does not report are recorded under `missed`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::run::BenchError;
use super::score::{Scores, score};
use super::want::{Expectation, PARAM_NAMES};
use crate::detector;
use crate::detectors;
use crate::registry::Registry;
use crate::walk::WalkOptions;

/// One pinned repository.
#[derive(Debug, Clone, Deserialize)]
pub struct Repo {
    pub name: String,
    pub url: String,
    pub commit: String,
    pub license: String,
    pub split: Split,
}

/// Rules are tuned on `dev` only. `holdout` repos were chosen after the rules were frozen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Split {
    Dev,
    Test,
    /// Added after the rules were frozen; scored only by blind labels.
    Holdout,
}

#[derive(Debug, Deserialize)]
pub struct Manifest {
    pub schema_version: u32,
    pub repos: Vec<Repo>,
}

impl Manifest {
    pub fn load(path: &Path) -> Result<Self, BenchError> {
        let text = fs::read_to_string(path)
            .map_err(|e| BenchError(format!("cannot read {}: {e}", path.display())))?;
        let m: Manifest = serde_json::from_str(&text)
            .map_err(|e| BenchError(format!("{}: {e}", path.display())))?;
        if m.schema_version != 1 {
            return Err(BenchError(format!(
                "{}: unsupported schema_version {}",
                path.display(),
                m.schema_version
            )));
        }
        let mut seen = BTreeSet::new();
        for r in &m.repos {
            if !seen.insert(r.name.as_str()) {
                return Err(BenchError(format!("duplicate repo `{}`", r.name)));
            }
            if r.commit.len() != 40 || !r.commit.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(BenchError(format!(
                    "repo `{}`: commit must be a full 40-hex SHA",
                    r.name
                )));
            }
        }
        Ok(m)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// A real cryptographic use.
    Tp,
    /// Not a cryptographic use (or not the claimed one).
    Fp,
    /// Worksheet state only; scoring refuses it.
    Unreviewed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingLabel {
    pub file: String,
    pub line: u32,
    pub rule_id: String,
    pub verdict: Verdict,
    /// True values of parameters a careful reader of that file (plus its
    /// package constants) can determine; `unknown` where they cannot.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// A file the scan skips on purpose (size limit) and a human checked holds no crypto use.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcceptedSkip {
    pub file: String,
    pub reason: String,
}

/// A real use the detector did not report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Missed {
    pub file: String,
    pub line: u32,
    pub rule_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Labels {
    pub repo: String,
    pub commit: String,
    pub labelled_by: String,
    /// How much a human re-checked, e.g. "12 of 120 by the owner". Empty = not yet.
    #[serde(default)]
    pub spot_check: String,
    pub findings: Vec<FindingLabel>,
    #[serde(default)]
    pub missed: Vec<Missed>,
    /// Skipped files that were checked by hand; any other skip makes the run incomplete.
    #[serde(default)]
    pub accepted_skips: Vec<AcceptedSkip>,
}

impl Labels {
    pub fn load(path: &Path) -> Result<Self, BenchError> {
        let text = fs::read_to_string(path)
            .map_err(|e| BenchError(format!("cannot read {}: {e}", path.display())))?;
        let labels: Labels = serde_json::from_str(&text)
            .map_err(|e| BenchError(format!("{}: {e}", path.display())))?;
        for l in &labels.findings {
            if let Some(bad) = l.params.keys().find(|k| !PARAM_NAMES.contains(&k.as_str())) {
                return Err(BenchError(format!(
                    "{}: {}:{}: unknown parameter `{bad}` (known: {})",
                    path.display(),
                    l.file,
                    l.line,
                    PARAM_NAMES.join(", ")
                )));
            }
        }
        Ok(labels)
    }
}

/// Result of scoring one repository.
#[derive(Debug)]
pub struct RepoEval {
    pub scores: Scores,
    /// Findings with no label. They are also counted as false positives in `scores`.
    pub unlabelled: Vec<(String, u32, String)>,
    /// False when files were skipped (too large, unreadable): scores then understate recall.
    pub complete: bool,
    /// Files the Go grammar could not fully parse (for example Go 1.26 `new(expr)`).
    /// Findings are still recovered around the error; reported so it is never silent.
    pub parse_error_files: usize,
}

type Key = (String, u32, String);

/// Scan `root` (the repo checkout) and score against `labels`.
pub fn evaluate(root: &Path, labels: &Labels) -> Result<RepoEval, BenchError> {
    if let Some(l) = labels
        .findings
        .iter()
        .find(|l| l.verdict == Verdict::Unreviewed)
    {
        return Err(BenchError(format!(
            "{}: {}:{} is still `unreviewed`",
            labels.repo, l.file, l.line
        )));
    }
    let report = detector::scan(
        root,
        &WalkOptions::default(),
        &detectors::go_only(),
        Registry::embedded(),
    )
    .map_err(|e| BenchError(format!("cannot scan {}: {e}", root.display())))?;

    // A `missed` label also counts as labelled: once a rule is added, the
    // finding it produces is the one the label predicted.
    let parse_error_files = report
        .issues
        .iter()
        .filter(|i| i.message.contains("syntax errors"))
        .count();
    let labelled: BTreeSet<Key> = labels
        .findings
        .iter()
        .map(|l| (l.file.clone(), l.line, l.rule_id.clone()))
        .chain(
            labels
                .missed
                .iter()
                .map(|m| (m.file.clone(), m.line, m.rule_id.clone())),
        )
        .collect();
    // An unlabelled finding is listed AND scored (as a false positive, since
    // nothing expects it): a scorer that drops what it cannot judge flatters itself.
    let mut unlabelled = Vec::new();
    for f in &report.findings {
        let key = (f.location.path.clone(), f.location.line, f.rule_id.clone());
        if !labelled.contains(&key) {
            unlabelled.push(key);
        }
    }
    let findings = report.findings;

    let mut expected: Vec<Expectation> = labels
        .findings
        .iter()
        .filter(|l| l.verdict == Verdict::Tp)
        .map(|l| Expectation {
            path: l.file.clone(),
            line: l.line,
            rule_id: l.rule_id.clone(),
            params: l.params.clone(),
        })
        .collect();
    expected.extend(labels.missed.iter().map(|m| Expectation {
        path: m.file.clone(),
        line: m.line,
        rule_id: m.rule_id.clone(),
        params: BTreeMap::new(),
    }));
    expected.sort();

    Ok(RepoEval {
        scores: score(&findings, &expected),
        unlabelled,
        complete: report.issues.iter().all(|i| {
            i.message.contains("syntax errors")
                || labels.accepted_skips.iter().any(|a| a.file == i.path)
        }),
        parse_error_files,
    })
}

/// Skeleton labels for a repo: every current finding, `unreviewed`, with the
/// parameters the detector reported as a starting point for the reviewer.
pub fn worksheet(root: &Path, repo: &Repo) -> Result<Labels, BenchError> {
    let report = detector::scan(
        root,
        &WalkOptions::default(),
        &detectors::go_only(),
        Registry::embedded(),
    )
    .map_err(|e| BenchError(format!("cannot scan {}: {e}", root.display())))?;
    let findings = report
        .findings
        .iter()
        .map(|f| {
            let reported = serde_json::to_value(&f.params).expect("params serialize");
            let params = ["key_bits", "curve", "mode", "parameter_set"]
                .iter()
                .filter_map(|n| {
                    let v = &reported[*n];
                    (v != "unknown").then(|| {
                        (
                            (*n).to_string(),
                            v.to_string().trim_matches('"').to_string(),
                        )
                    })
                })
                .collect();
            FindingLabel {
                file: f.location.path.clone(),
                line: f.location.line,
                rule_id: f.rule_id.clone(),
                verdict: Verdict::Unreviewed,
                params,
                note: String::new(),
            }
        })
        .collect();
    Ok(Labels {
        repo: repo.name.clone(),
        commit: repo.commit.clone(),
        labelled_by: String::new(),
        spot_check: String::new(),
        findings,
        missed: Vec::new(),
        accepted_skips: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, rel: &str, text: &str) {
        let p = dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    const SRC: &str = "package a\nimport \"crypto/rsa\"\nfunc f() {\n\trsa.GenerateKey(nil, 2048)\n\trsa.GenerateKey(nil, 1024)\n}\n";

    fn label(line: u32, verdict: Verdict) -> FindingLabel {
        FindingLabel {
            file: "a.go".into(),
            line,
            rule_id: "go.rsa.GenerateKey".into(),
            verdict,
            params: BTreeMap::new(),
            note: String::new(),
        }
    }

    fn labels(findings: Vec<FindingLabel>) -> Labels {
        Labels {
            repo: "r".into(),
            commit: "0".repeat(40),
            labelled_by: "test".into(),
            spot_check: String::new(),
            findings,
            missed: vec![],
            accepted_skips: vec![],
        }
    }

    #[test]
    fn tp_and_fp_labels_score_precision() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "a.go", SRC);
        let e = evaluate(
            d.path(),
            &labels(vec![label(4, Verdict::Tp), label(5, Verdict::Fp)]),
        )
        .unwrap();
        assert_eq!(
            (
                e.scores.overall.tp,
                e.scores.overall.fp,
                e.scores.overall.fn_
            ),
            (1, 1, 0)
        );
        assert!(e.unlabelled.is_empty());
    }

    #[test]
    fn an_unlabelled_finding_is_reported_and_counted_as_a_false_positive() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "a.go", SRC);
        let e = evaluate(d.path(), &labels(vec![label(4, Verdict::Tp)])).unwrap();
        assert_eq!(
            e.unlabelled,
            [("a.go".to_string(), 5, "go.rsa.GenerateKey".to_string())]
        );
        assert_eq!(e.scores.overall.fp, 1);
    }

    #[test]
    fn a_mistyped_parameter_name_in_a_label_file_is_an_error_not_a_panic() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("l.json");
        let mut f = label(4, Verdict::Tp);
        f.params.insert("keybits".into(), "2048".into());
        fs::write(&p, serde_json::to_string(&labels(vec![f])).unwrap()).unwrap();
        let err = Labels::load(&p).unwrap_err().to_string();
        assert!(err.contains("keybits") && err.contains("a.go:4"), "{err}");
    }

    #[test]
    fn missed_uses_count_against_recall() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "a.go", SRC);
        let mut l = labels(vec![label(4, Verdict::Tp), label(5, Verdict::Tp)]);
        l.missed.push(Missed {
            file: "a.go".into(),
            line: 9,
            rule_id: "go.x509.CreateCertificate".into(),
            note: String::new(),
        });
        let e = evaluate(d.path(), &l).unwrap();
        assert_eq!(e.scores.overall.fn_, 1);
        assert!((e.scores.overall.recall().unwrap() - 2.0 / 3.0).abs() < 1e-9);
    }

    #[test]
    fn a_labelled_true_positive_that_disappears_is_a_false_negative() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "a.go", "package a\n");
        let e = evaluate(d.path(), &labels(vec![label(4, Verdict::Tp)])).unwrap();
        assert_eq!(e.scores.overall.fn_, 1);
    }

    #[test]
    fn a_finding_that_fulfils_a_missed_label_is_a_true_positive_not_unlabelled() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "a.go", SRC);
        let mut l = labels(vec![label(4, Verdict::Tp)]);
        l.missed.push(Missed {
            file: "a.go".into(),
            line: 5,
            rule_id: "go.rsa.GenerateKey".into(),
            note: String::new(),
        });
        let e = evaluate(d.path(), &l).unwrap();
        assert!(e.unlabelled.is_empty());
        assert_eq!((e.scores.overall.tp, e.scores.overall.fn_), (2, 0));
    }

    #[test]
    fn only_accepted_skips_keep_a_scan_complete() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "a.go", SRC);
        let big = "// x\n".repeat(300_000);
        write(d.path(), "big.go", &big);
        let mut l = labels(vec![label(4, Verdict::Tp), label(5, Verdict::Tp)]);
        assert!(!evaluate(d.path(), &l).unwrap().complete);
        l.accepted_skips.push(AcceptedSkip {
            file: "big.go".into(),
            reason: "generated, no crypto".into(),
        });
        assert!(evaluate(d.path(), &l).unwrap().complete);
    }

    #[test]
    fn unreviewed_labels_are_refused() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "a.go", SRC);
        let err = evaluate(d.path(), &labels(vec![label(4, Verdict::Unreviewed)])).unwrap_err();
        assert!(err.to_string().contains("unreviewed"));
    }

    #[test]
    fn worksheet_lists_every_finding_unreviewed_with_reported_params() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "a.go", SRC);
        let repo = Repo {
            name: "r".into(),
            url: "u".into(),
            commit: "0".repeat(40),
            license: "MIT".into(),
            split: Split::Dev,
        };
        let w = worksheet(d.path(), &repo).unwrap();
        assert_eq!(w.findings.len(), 2);
        assert!(w.findings.iter().all(|f| f.verdict == Verdict::Unreviewed));
        assert_eq!(w.findings[0].params["key_bits"], "2048");
    }

    #[test]
    fn manifest_rejects_short_commits_and_duplicates() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("m.json");
        let repo = |name: &str, commit: &str| {
            format!(
                r#"{{"name":"{name}","url":"u","commit":"{commit}","license":"MIT","split":"dev"}}"#
            )
        };
        let ok = "a".repeat(40);
        fs::write(
            &p,
            format!(
                r#"{{"schema_version":1,"repos":[{}]}}"#,
                repo("x", "abc123")
            ),
        )
        .unwrap();
        assert!(
            Manifest::load(&p)
                .unwrap_err()
                .to_string()
                .contains("40-hex")
        );
        fs::write(
            &p,
            format!(
                r#"{{"schema_version":1,"repos":[{},{}]}}"#,
                repo("x", &ok),
                repo("x", &ok)
            ),
        )
        .unwrap();
        assert!(
            Manifest::load(&p)
                .unwrap_err()
                .to_string()
                .contains("duplicate")
        );
    }

    #[test]
    fn the_checked_in_manifest_is_valid() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("bench/corpus.json");
        let m = Manifest::load(&p).unwrap();
        assert!(m.repos.iter().any(|r| r.split == Split::Test));
        assert!(m.repos.iter().any(|r| r.split == Split::Dev));
    }
}
