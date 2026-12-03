//! Regression gate: scores may not get worse than the checked-in baseline.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::run::BenchError;
use super::score::Scores;

/// Default-pack precision floor from the project plan (docs/PLAN.md, Phase 2).
pub const PRECISION_FLOOR: f64 = 0.9;

/// What one split scored when the baseline was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitBaseline {
    pub tp: u32,
    pub fp: u32,
    pub fn_: u32,
    pub params_wrong: u32,
}

impl SplitBaseline {
    pub fn of(scores: &Scores) -> Self {
        SplitBaseline {
            tp: scores.overall.tp,
            fp: scores.overall.fp,
            fn_: scores.overall.fn_,
            params_wrong: scores.params.wrong,
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Baseline {
    pub schema_version: u32,
    pub splits: BTreeMap<String, SplitBaseline>,
}

impl Baseline {
    pub fn load(path: &Path) -> Result<Self, BenchError> {
        let text = fs::read_to_string(path)
            .map_err(|e| BenchError(format!("cannot read {}: {e}", path.display())))?;
        let b: Baseline = serde_json::from_str(&text)
            .map_err(|e| BenchError(format!("{}: {e}", path.display())))?;
        if b.schema_version != 1 {
            return Err(BenchError(format!(
                "{}: unsupported schema_version {}",
                path.display(),
                b.schema_version
            )));
        }
        Ok(b)
    }

    pub fn save(&self, path: &Path) -> Result<(), BenchError> {
        let mut text = serde_json::to_string_pretty(self).expect("baseline serializes");
        text.push('\n');
        fs::write(path, text).map_err(|e| BenchError(format!("{}: {e}", path.display())))
    }
}

/// Why `scores` for `split` fail the gate; empty means pass.
///
/// More true positives than the baseline is fine (and should be re-baselined);
/// any new false positive, lost true positive or wrong parameter is not.
pub fn check(split: &str, scores: &Scores, baseline: &Baseline) -> Vec<String> {
    let mut out = Vec::new();
    let Some(base) = baseline.splits.get(split) else {
        return vec![format!(
            "{split}: no baseline recorded (run with --write-baseline)"
        )];
    };
    if let Some(p) = scores.overall.precision() {
        if p < PRECISION_FLOOR {
            out.push(format!(
                "{split}: precision {:.1}% is below the {:.0}% floor",
                p * 100.0,
                PRECISION_FLOOR * 100.0
            ));
        }
    }
    if scores.overall.fp > base.fp {
        out.push(format!(
            "{split}: false positives rose from {} to {}",
            base.fp, scores.overall.fp
        ));
    }
    if scores.overall.fn_ > base.fn_ {
        out.push(format!(
            "{split}: false negatives rose from {} to {}",
            base.fn_, scores.overall.fn_
        ));
    }
    if scores.params.wrong > base.params_wrong {
        out.push(format!(
            "{split}: wrong parameters rose from {} to {}",
            base.params_wrong, scores.params.wrong
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench::score::{Counts, ParamCounts};

    fn scores(tp: u32, fp: u32, fn_: u32) -> Scores {
        scores_with(tp, fp, fn_, 0)
    }

    fn scores_with(tp: u32, fp: u32, fn_: u32, wrong: u32) -> Scores {
        Scores {
            overall: Counts { tp, fp, fn_ },
            params: ParamCounts {
                correct: 0,
                unknown: 0,
                wrong,
            },
            ..Scores::default()
        }
    }

    fn baseline(tp: u32, fp: u32, fn_: u32) -> Baseline {
        let mut b = Baseline {
            schema_version: 1,
            ..Baseline::default()
        };
        b.splits.insert(
            "dev".into(),
            SplitBaseline {
                tp,
                fp,
                fn_,
                params_wrong: 0,
            },
        );
        b
    }

    #[test]
    fn identical_scores_pass() {
        assert!(check("dev", &scores(100, 0, 3), &baseline(100, 0, 3)).is_empty());
    }

    #[test]
    fn improvement_passes() {
        assert!(check("dev", &scores(110, 0, 0), &baseline(100, 0, 3)).is_empty());
    }

    #[test]
    fn a_new_false_positive_fails() {
        let v = check("dev", &scores(100, 1, 3), &baseline(100, 0, 3));
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].contains("false positives rose"));
    }

    #[test]
    fn a_lost_true_positive_fails() {
        let v = check("dev", &scores(99, 0, 4), &baseline(100, 0, 3));
        assert!(v.iter().any(|m| m.contains("false negatives rose")));
    }

    #[test]
    fn a_wrong_parameter_fails() {
        let v = check("dev", &scores_with(100, 0, 3, 1), &baseline(100, 0, 3));
        assert!(v.iter().any(|m| m.contains("wrong parameters")));
    }

    #[test]
    fn precision_below_the_floor_fails_even_if_the_baseline_was_as_bad() {
        let v = check("dev", &scores(80, 20, 0), &baseline(80, 20, 0));
        assert!(v.iter().any(|m| m.contains("floor")), "{v:?}");
    }

    #[test]
    fn a_split_without_a_baseline_fails() {
        assert!(check("test", &scores(1, 0, 0), &baseline(1, 0, 0))[0].contains("no baseline"));
    }

    #[test]
    fn baseline_round_trips_through_a_file() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("b.json");
        baseline(5, 1, 2).save(&p).unwrap();
        let back = Baseline::load(&p).unwrap();
        assert_eq!(
            back.splits["dev"],
            SplitBaseline {
                tp: 5,
                fp: 1,
                fn_: 2,
                params_wrong: 0
            }
        );
    }
}
