//! Independent ("blind") labels: a labeller who has NOT seen the detector's
//! output lists every in-scope cryptographic use in sampled files; the two
//! lists are compared and every disagreement must be adjudicated by a person.
//!
//! This is the check that does not share the detector's blind spots: labels
//! seeded from detector output can only agree with it.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::run::BenchError;
use super::score::Counts;
use crate::detector;
use crate::detectors;
use crate::registry::Registry;
use crate::walk::WalkOptions;

/// Algorithm names a labeller may use. These are the product's scope: public-key,
/// post-quantum and weak primitives. AES, SHA-2, HMAC and similar are out of scope.
pub const ALGORITHMS: [&str; 16] = [
    "rsa", "ecdsa", "ecdh", "dh", "dsa", "ed25519", "x25519", "ml-kem", "ml-dsa", "slh-dsa",
    "hybrid", "md5", "sha1", "des", "3des", "rc4",
];

/// Lines the labeller's line and the detector's anchor line may differ by
/// (a multi-line call is anchored at its first line).
pub const LINE_TOLERANCE: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Use {
    pub line: u32,
    pub algorithm: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabelledFile {
    pub file: String,
    /// Every in-scope use in the file; empty means the labeller found none.
    pub uses: Vec<Use>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    /// The labeller listed a use the detector did not report.
    LabellerOnly,
    /// The detector reported a use the labeller did not list.
    DetectorOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ruling {
    /// The detector is wrong: a missed use (labeller-only) or a false finding (detector-only).
    DetectorWrong,
    /// The labeller is wrong: not a real use (labeller-only) or a real use it missed (detector-only).
    LabellerWrong,
    /// Real code but outside the declared scope; dropped from both sides.
    OutOfScope,
    /// A real use the detector is documented not to cover yet (roadmap). Labeller-only
    /// side only. Counted as a miss in overall recall, not in in-scope recall.
    KnownGap,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Adjudication {
    pub file: String,
    pub line: u32,
    pub algorithm: String,
    pub side: Side,
    pub ruling: Ruling,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindLabels {
    pub repo: String,
    pub commit: String,
    /// Who labelled and what they were allowed to see.
    pub labelled_by: String,
    pub files: Vec<LabelledFile>,
    #[serde(default)]
    pub adjudications: Vec<Adjudication>,
}

impl BlindLabels {
    pub fn load(path: &Path) -> Result<Self, BenchError> {
        let text = fs::read_to_string(path)
            .map_err(|e| BenchError(format!("cannot read {}: {e}", path.display())))?;
        let l: BlindLabels = serde_json::from_str(&text)
            .map_err(|e| BenchError(format!("{}: {e}", path.display())))?;
        for f in &l.files {
            for u in &f.uses {
                if !ALGORITHMS.contains(&u.algorithm.as_str()) {
                    return Err(BenchError(format!(
                        "{}: {}:{}: unknown algorithm `{}` (known: {})",
                        path.display(),
                        f.file,
                        u.line,
                        u.algorithm,
                        ALGORITHMS.join(", ")
                    )));
                }
            }
        }
        Ok(l)
    }
}

/// Labeller-side name of a detector algorithm.
fn family(detector_name: &str) -> &str {
    if detector_name.starts_with("hybrid:") {
        "hybrid"
    } else {
        detector_name
    }
}

/// One disagreement between the two lists.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Disagreement {
    pub file: String,
    pub line: u32,
    pub algorithm: String,
    pub side: Side,
}

/// Pair up labelled uses and findings of one file; return what is left on each side.
pub fn compare(file: &str, findings: &[(u32, String)], uses: &[Use]) -> (u32, Vec<Disagreement>) {
    // A use is a (line, algorithm) pair: a call and a string literal on one line are one use.
    let mut ordered: Vec<&Use> = uses.iter().collect();
    ordered.sort_by(|a, b| (a.line, &a.algorithm).cmp(&(b.line, &b.algorithm)));
    ordered.dedup_by(|a, b| a.line == b.line && a.algorithm == b.algorithm);

    // Maximum matching, so a nearby use cannot steal another use's finding.
    let compatible =
        |u: &Use, f: &(u32, String)| f.1 == u.algorithm && f.0.abs_diff(u.line) <= LINE_TOLERANCE;
    let mut owner: Vec<Option<usize>> = vec![None; findings.len()];
    fn augment(
        u: usize,
        ordered: &[&Use],
        findings: &[(u32, String)],
        compatible: &dyn Fn(&Use, &(u32, String)) -> bool,
        owner: &mut Vec<Option<usize>>,
        seen: &mut Vec<bool>,
    ) -> bool {
        for (i, f) in findings.iter().enumerate() {
            if seen[i] || !compatible(ordered[u], f) {
                continue;
            }
            seen[i] = true;
            if owner[i].is_none_or(|o| augment(o, ordered, findings, compatible, owner, seen)) {
                owner[i] = Some(u);
                return true;
            }
        }
        false
    }
    let mut matched = vec![false; ordered.len()];
    for u in 0..ordered.len() {
        let mut seen = vec![false; findings.len()];
        augment(u, &ordered, findings, &compatible, &mut owner, &mut seen);
    }
    for o in owner.iter().flatten() {
        matched[*o] = true;
    }
    let agreed = matched.iter().filter(|m| **m).count() as u32;
    let mut out = Vec::new();
    for (u, m) in ordered.iter().zip(&matched) {
        if !m {
            out.push(Disagreement {
                file: file.to_string(),
                line: u.line,
                algorithm: u.algorithm.clone(),
                side: Side::LabellerOnly,
            });
        }
    }
    for (i, (line, algo)) in findings.iter().enumerate() {
        if owner[i].is_none() {
            out.push(Disagreement {
                file: file.to_string(),
                line: *line,
                algorithm: algo.clone(),
                side: Side::DetectorOnly,
            });
        }
    }
    out.sort();
    (agreed, out)
}

/// Go files that import any crypto package, excluding vendored code: the frame
/// blind samples are drawn from. It includes files the detector reports nothing
/// in, which is where misses hide.
pub fn frame(root: &Path) -> Result<Vec<String>, BenchError> {
    let walked = crate::walk::walk(root, &WalkOptions::default())
        .map_err(|e| BenchError(format!("cannot walk {}: {e}", root.display())))?;
    let mut files = Vec::new();
    for f in walked.files.iter().filter(|f| f.relative.ends_with(".go")) {
        if f.relative.starts_with("vendor/") || f.relative.contains("/vendor/") {
            continue;
        }
        let text = fs::read_to_string(&f.absolute)
            .map_err(|e| BenchError(format!("cannot read {}: {e}", f.relative)))?;
        if text.contains("\"crypto/") || text.contains("\"golang.org/x/crypto/") {
            files.push(f.relative.clone());
        }
    }
    files.sort();
    Ok(files)
}

/// `n` files from `frame`, chosen by a seeded shuffle: the same seed and frame always
/// give the same sample, and the choice does not depend on what the detector reports.
pub fn sample(frame: &[String], n: usize, seed: u64) -> Vec<String> {
    let mut items: Vec<&String> = frame.iter().collect();
    // xorshift64*: small, deterministic, no dependency.
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    for i in (1..items.len()).rev() {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        let j = (x.wrapping_mul(0x2545_F491_4F6C_DD1D) % (i as u64 + 1)) as usize;
        items.swap(i, j);
    }
    let mut chosen: Vec<String> = items.into_iter().take(n).cloned().collect();
    chosen.sort();
    chosen
}

/// Outcome of comparing a repo's blind labels with the detector.
#[derive(Debug)]
pub struct BlindEval {
    pub files: usize,
    /// Counts after adjudication.
    pub counts: Counts,
    /// Real uses in documented, not yet covered areas (see `Ruling::KnownGap`).
    pub known_gaps: u32,
    /// Disagreements nobody has ruled on yet; the run must not be trusted until empty.
    pub unadjudicated: Vec<Disagreement>,
    /// Adjudications that no longer match any disagreement (stale).
    pub stale: Vec<Adjudication>,
}

pub fn evaluate(root: &Path, labels: &BlindLabels) -> Result<BlindEval, BenchError> {
    let report = detector::scan(
        root,
        &WalkOptions::default(),
        &detectors::go_only(),
        Registry::embedded(),
    )
    .map_err(|e| BenchError(format!("cannot scan {}: {e}", root.display())))?;

    let mut counts = Counts::default();
    let mut known_gaps = 0;
    let mut unadjudicated = Vec::new();
    let mut used: BTreeSet<usize> = BTreeSet::new();
    for lf in &labels.files {
        let findings: Vec<(u32, String)> = report
            .findings
            .iter()
            .filter(|f| f.location.path == lf.file)
            .map(|f| (f.location.line, family(&f.algorithm.name()).to_string()))
            .collect();
        let (agreed, disagreements) = compare(&lf.file, &findings, &lf.uses);
        counts.tp += agreed;
        for d in disagreements {
            let matching = |a: &Adjudication| {
                a.file == d.file
                    && a.algorithm == d.algorithm
                    && a.side == d.side
                    && a.line.abs_diff(d.line) <= LINE_TOLERANCE
            };
            // Every ruling that covers this disagreement counts as used; the nearest decides.
            for (i, a) in labels.adjudications.iter().enumerate() {
                if matching(a) {
                    used.insert(i);
                }
            }
            let ruling = labels
                .adjudications
                .iter()
                .enumerate()
                .filter(|(_, a)| matching(a))
                .min_by_key(|(_, a)| a.line.abs_diff(d.line));
            let Some((_, a)) = ruling else {
                unadjudicated.push(d);
                continue;
            };
            match (d.side, a.ruling) {
                (_, Ruling::OutOfScope) => {}
                (Side::LabellerOnly, Ruling::KnownGap) => known_gaps += 1,
                (Side::DetectorOnly, Ruling::KnownGap) => {
                    return Err(BenchError(format!(
                        "{}:{}: `known_gap` applies to labeller-only disagreements",
                        d.file, d.line
                    )));
                }
                (Side::LabellerOnly, Ruling::DetectorWrong) => counts.fn_ += 1,
                (Side::LabellerOnly, Ruling::LabellerWrong) => {}
                (Side::DetectorOnly, Ruling::DetectorWrong) => counts.fp += 1,
                (Side::DetectorOnly, Ruling::LabellerWrong) => counts.tp += 1,
            }
        }
    }
    let stale = labels
        .adjudications
        .iter()
        .enumerate()
        .filter(|(i, _)| !used.contains(i))
        .map(|(_, a)| a.clone())
        .collect();
    Ok(BlindEval {
        files: labels.files.len(),
        counts,
        known_gaps,
        unadjudicated,
        stale,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(line: u32, algo: &str) -> Use {
        Use {
            line,
            algorithm: algo.into(),
            note: String::new(),
        }
    }

    fn f(line: u32, algo: &str) -> (u32, String) {
        (line, algo.into())
    }

    #[test]
    fn matching_uses_agree_within_the_line_tolerance() {
        let (agreed, left) = compare("a.go", &[f(10, "rsa")], &[u(12, "rsa")]);
        assert_eq!((agreed, left.len()), (1, 0));
        let (agreed, left) = compare("a.go", &[f(10, "rsa")], &[u(13, "rsa")]);
        assert_eq!(agreed, 0);
        assert_eq!(left.len(), 2);
    }

    #[test]
    fn a_different_algorithm_on_the_same_line_does_not_match() {
        let (agreed, left) = compare("a.go", &[f(5, "ecdsa")], &[u(5, "rsa")]);
        assert_eq!(agreed, 0);
        assert!(
            left.iter()
                .any(|d| d.side == Side::LabellerOnly && d.algorithm == "rsa")
        );
        assert!(
            left.iter()
                .any(|d| d.side == Side::DetectorOnly && d.algorithm == "ecdsa")
        );
    }

    #[test]
    fn the_same_line_and_algorithm_listed_twice_is_one_use() {
        let (agreed, left) = compare("a.go", &[f(5, "rsa")], &[u(5, "rsa"), u(5, "rsa")]);
        assert_eq!((agreed, left.len()), (1, 0));
    }

    #[test]
    fn a_nearby_use_cannot_steal_another_uses_finding() {
        // Uses at 200 and 201 compete for findings at 201 and 203; only a maximum matching pairs both.
        let (agreed, left) = compare(
            "a.go",
            &[f(201, "rsa"), f(203, "rsa")],
            &[u(200, "rsa"), u(203, "rsa"), u(201, "rsa")],
        );
        assert_eq!(agreed, 2);
        assert_eq!(left.len(), 1);
    }

    #[test]
    fn each_finding_pairs_with_at_most_one_use() {
        let (agreed, left) = compare("a.go", &[f(5, "rsa")], &[u(5, "rsa"), u(6, "rsa")]);
        assert_eq!(agreed, 1);
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].side, Side::LabellerOnly);
    }

    #[test]
    fn unknown_algorithm_names_are_rejected_on_load() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("b.json");
        let l = BlindLabels {
            repo: "r".into(),
            commit: "0".repeat(40),
            labelled_by: "t".into(),
            files: vec![LabelledFile {
                file: "a.go".into(),
                uses: vec![u(1, "aes")],
            }],
            adjudications: vec![],
        };
        fs::write(&p, serde_json::to_string(&l).unwrap()).unwrap();
        assert!(
            BlindLabels::load(&p)
                .unwrap_err()
                .to_string()
                .contains("unknown algorithm `aes`")
        );
    }

    fn corpus(src: &str) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("a.go"), src).unwrap();
        d
    }

    const SRC: &str =
        "package a\nimport \"crypto/rsa\"\nfunc f() {\n\trsa.GenerateKey(nil, 2048)\n}\n";

    fn labels(uses: Vec<Use>, adj: Vec<Adjudication>) -> BlindLabels {
        BlindLabels {
            repo: "r".into(),
            commit: "0".repeat(40),
            labelled_by: "t".into(),
            files: vec![LabelledFile {
                file: "a.go".into(),
                uses,
            }],
            adjudications: adj,
        }
    }

    #[test]
    fn agreement_scores_a_true_positive() {
        let d = corpus(SRC);
        let e = evaluate(d.path(), &labels(vec![u(4, "rsa")], vec![])).unwrap();
        assert_eq!((e.counts.tp, e.counts.fp, e.counts.fn_), (1, 0, 0));
        assert!(e.unadjudicated.is_empty());
    }

    #[test]
    fn an_unruled_disagreement_is_reported_not_scored() {
        let d = corpus(SRC);
        let e = evaluate(d.path(), &labels(vec![], vec![])).unwrap();
        assert_eq!(e.unadjudicated.len(), 1);
        assert_eq!(e.unadjudicated[0].side, Side::DetectorOnly);
        assert_eq!(e.counts, Counts::default());
    }

    #[test]
    fn rulings_decide_which_side_was_wrong() {
        let d = corpus(SRC);
        let adj = |side, ruling| Adjudication {
            file: "a.go".into(),
            line: 4,
            algorithm: "rsa".into(),
            side,
            ruling,
            reason: String::new(),
        };
        // Detector found it, labeller missed it, a person says it is real.
        let e = evaluate(
            d.path(),
            &labels(vec![], vec![adj(Side::DetectorOnly, Ruling::LabellerWrong)]),
        )
        .unwrap();
        assert_eq!((e.counts.tp, e.counts.fp), (1, 0));
        // ... or a person says the detector invented it.
        let e = evaluate(
            d.path(),
            &labels(vec![], vec![adj(Side::DetectorOnly, Ruling::DetectorWrong)]),
        )
        .unwrap();
        assert_eq!((e.counts.tp, e.counts.fp), (0, 1));
        // Labeller lists a use at a line the detector does not report: a miss.
        let d2 = corpus("package a\n");
        let miss = Adjudication {
            file: "a.go".into(),
            line: 4,
            algorithm: "rsa".into(),
            side: Side::LabellerOnly,
            ruling: Ruling::DetectorWrong,
            reason: String::new(),
        };
        let e = evaluate(d2.path(), &labels(vec![u(4, "rsa")], vec![miss])).unwrap();
        assert_eq!(e.counts.fn_, 1);
    }

    #[test]
    fn stale_adjudications_are_reported() {
        let d = corpus(SRC);
        let stale = Adjudication {
            file: "a.go".into(),
            line: 99,
            algorithm: "rsa".into(),
            side: Side::DetectorOnly,
            ruling: Ruling::OutOfScope,
            reason: String::new(),
        };
        let e = evaluate(d.path(), &labels(vec![u(4, "rsa")], vec![stale])).unwrap();
        assert_eq!(e.stale.len(), 1);
    }

    #[test]
    fn sampling_is_deterministic_bounded_and_seed_dependent() {
        let frame: Vec<String> = (0..50).map(|i| format!("f{i:02}.go")).collect();
        let a = sample(&frame, 10, 7);
        assert_eq!(a, sample(&frame, 10, 7));
        assert_eq!(a.len(), 10);
        assert!(a.iter().all(|f| frame.contains(f)));
        assert_ne!(a, sample(&frame, 10, 8));
        assert_eq!(sample(&frame, 99, 7).len(), 50);
    }

    #[test]
    fn the_frame_holds_crypto_importing_go_files_only() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("a.go"), "package a\nimport \"crypto/rsa\"\n").unwrap();
        fs::write(d.path().join("b.go"), "package b\nimport \"fmt\"\n").unwrap();
        fs::create_dir_all(d.path().join("vendor/x")).unwrap();
        fs::write(
            d.path().join("vendor/x/c.go"),
            "package c\nimport \"crypto/rsa\"\n",
        )
        .unwrap();
        assert_eq!(frame(d.path()).unwrap(), ["a.go"]);
    }
}
