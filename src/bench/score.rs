//! Compare findings with expectations: precision, recall and parameter accuracy.
//!
//! A finding and an expectation match when path, line and rule id are equal.
//! Matching is by multiset, so two findings on one line need two expectations.

use std::collections::BTreeMap;

use serde::Serialize;

use super::want::Expectation;
use crate::finding::{Confidence, Finding, Param};

/// True positives, false positives and false negatives.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub tp: u32,
    pub fp: u32,
    pub fn_: u32,
}

impl Counts {
    /// `None` when the detector reported nothing (no basis for a ratio).
    pub fn precision(&self) -> Option<f64> {
        ratio(self.tp, self.tp + self.fp)
    }

    /// `None` when nothing was expected.
    pub fn recall(&self) -> Option<f64> {
        ratio(self.tp, self.tp + self.fn_)
    }
}

fn ratio(num: u32, den: u32) -> Option<f64> {
    (den > 0).then(|| f64::from(num) / f64::from(den))
}

/// Outcome of each labelled parameter on matched findings. A wrong value is
/// worse than an unknown one: the spec says never guess.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ParamCounts {
    pub correct: u32,
    pub unknown: u32,
    pub wrong: u32,
}

impl ParamCounts {
    pub fn total(&self) -> u32 {
        self.correct + self.unknown + self.wrong
    }

    pub fn wrong_rate(&self) -> Option<f64> {
        ratio(self.wrong, self.total())
    }
}

/// Score of one rule.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RuleScore {
    #[serde(flatten)]
    pub counts: Counts,
    pub params: ParamCounts,
}

/// A finding or expectation that did not match, for the report.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Miss {
    pub path: String,
    pub line: u32,
    pub rule_id: String,
}

/// Everything the harness measures for one run.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct Scores {
    pub overall: Counts,
    pub params: ParamCounts,
    pub by_rule: BTreeMap<String, RuleScore>,
    /// Detector confidence vs reality: is "high" really more precise than "low"?
    pub by_confidence: BTreeMap<String, Counts>,
    pub false_positives: Vec<Miss>,
    pub false_negatives: Vec<Miss>,
}

impl Counts {
    fn add(&mut self, other: &Counts) {
        self.tp += other.tp;
        self.fp += other.fp;
        self.fn_ += other.fn_;
    }
}

impl ParamCounts {
    fn add(&mut self, other: &ParamCounts) {
        self.correct += other.correct;
        self.unknown += other.unknown;
        self.wrong += other.wrong;
    }
}

impl Scores {
    /// Fold another run into this one (several repositories, one total).
    pub fn merge(&mut self, other: &Scores) {
        self.overall.add(&other.overall);
        self.params.add(&other.params);
        for (rule, s) in &other.by_rule {
            let mine = self.by_rule.entry(rule.clone()).or_default();
            mine.counts.add(&s.counts);
            mine.params.add(&s.params);
        }
        for (conf, c) in &other.by_confidence {
            self.by_confidence.entry(conf.clone()).or_default().add(c);
        }
        self.false_positives
            .extend(other.false_positives.iter().cloned());
        self.false_negatives
            .extend(other.false_negatives.iter().cloned());
    }
}

type Key = (String, u32, String);

fn confidence_name(c: Confidence) -> &'static str {
    match c {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    }
}

/// The value of a named parameter as the labels spell it.
fn actual(finding: &Finding, name: &str) -> String {
    fn show<T: ToString>(p: &Param<T>) -> String {
        match p {
            Param::Known(v) => v.to_string(),
            Param::Unknown => "unknown".into(),
        }
    }
    match name {
        "key_bits" => show(&finding.params.key_bits),
        "curve" => show(&finding.params.curve),
        "mode" => show(&finding.params.mode),
        "parameter_set" => show(&finding.params.parameter_set),
        other => unreachable!("label parser rejects parameter `{other}`"),
    }
}

/// Score `findings` against `expected`.
pub fn score(findings: &[Finding], expected: &[Expectation]) -> Scores {
    let mut found: BTreeMap<Key, Vec<&Finding>> = BTreeMap::new();
    for f in findings {
        let key = (f.location.path.clone(), f.location.line, f.rule_id.clone());
        found.entry(key).or_default().push(f);
    }
    let mut wanted: BTreeMap<Key, Vec<&Expectation>> = BTreeMap::new();
    for e in expected {
        let key = (e.path.clone(), e.line, e.rule_id.clone());
        wanted.entry(key).or_default().push(e);
    }

    let mut s = Scores::default();
    let keys: std::collections::BTreeSet<&Key> = found.keys().chain(wanted.keys()).collect();
    for key in keys {
        let got = found.get(key).map_or(&[][..], Vec::as_slice);
        let want = wanted.get(key).map_or(&[][..], Vec::as_slice);
        let rule = s.by_rule.entry(key.2.clone()).or_default();
        let miss = || Miss {
            path: key.0.clone(),
            line: key.1,
            rule_id: key.2.clone(),
        };

        for (finding, expectation) in got.iter().zip(want) {
            rule.counts.tp += 1;
            s.overall.tp += 1;
            s.by_confidence
                .entry(confidence_name(finding.confidence).into())
                .or_default()
                .tp += 1;
            for (name, value) in &expectation.params {
                let seen = actual(finding, name);
                let slot = if seen == *value {
                    &mut rule.params.correct
                } else if seen == "unknown" {
                    &mut rule.params.unknown
                } else {
                    &mut rule.params.wrong
                };
                *slot += 1;
                let total = if seen == *value {
                    &mut s.params.correct
                } else if seen == "unknown" {
                    &mut s.params.unknown
                } else {
                    &mut s.params.wrong
                };
                *total += 1;
            }
        }
        for finding in got.iter().skip(want.len()) {
            rule.counts.fp += 1;
            s.overall.fp += 1;
            s.by_confidence
                .entry(confidence_name(finding.confidence).into())
                .or_default()
                .fp += 1;
            s.false_positives.push(miss());
        }
        for _ in want.iter().skip(got.len()) {
            rule.counts.fn_ += 1;
            s.overall.fn_ += 1;
            s.false_negatives.push(miss());
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench::want::parse;
    use crate::finding::{Algorithm, Location, Params, Usage};

    fn finding(rule: &str, line: u32, conf: Confidence, bits: Option<u32>) -> Finding {
        let mut f = Finding::new(
            rule,
            Algorithm::Rsa,
            Usage::Signature,
            Params::unknown(),
            conf,
            Location::new("a.go", line, None),
        );
        if let Some(b) = bits {
            f.params.key_bits = Param::Known(b);
        }
        f
    }

    fn want(src: &str) -> Vec<Expectation> {
        parse("a.go", src).unwrap()
    }

    #[test]
    fn perfect_match_scores_one_and_one() {
        let s = score(
            &[finding("r.a", 1, Confidence::High, None)],
            &want("f() // want: r.a\n"),
        );
        assert_eq!(
            s.overall,
            Counts {
                tp: 1,
                fp: 0,
                fn_: 0
            }
        );
        assert_eq!(s.overall.precision(), Some(1.0));
        assert_eq!(s.overall.recall(), Some(1.0));
    }

    #[test]
    fn hand_computed_precision_and_recall() {
        // 3 findings: 2 match, 1 extra. 4 expected: 2 matched, 2 missed.
        let findings = [
            finding("r.a", 1, Confidence::High, None),
            finding("r.a", 2, Confidence::High, None),
            finding("r.a", 9, Confidence::Low, None),
        ];
        let src = "a() // want: r.a\nb() // want: r.a\nc() // want: r.a\nd() // want: r.a\n";
        let s = score(&findings, &want(src));
        assert_eq!(
            s.overall,
            Counts {
                tp: 2,
                fp: 1,
                fn_: 2
            }
        );
        assert!((s.overall.precision().unwrap() - 2.0 / 3.0).abs() < 1e-9);
        assert!((s.overall.recall().unwrap() - 0.5).abs() < 1e-9);
        assert_eq!(
            s.false_positives,
            [Miss {
                path: "a.go".into(),
                line: 9,
                rule_id: "r.a".into()
            }]
        );
        assert_eq!(s.false_negatives.len(), 2);
    }

    #[test]
    fn a_finding_on_an_unlabelled_line_is_a_false_positive() {
        let s = score(&[finding("r.a", 5, Confidence::High, None)], &[]);
        assert_eq!(
            s.overall,
            Counts {
                tp: 0,
                fp: 1,
                fn_: 0
            }
        );
        assert_eq!(s.overall.recall(), None);
    }

    #[test]
    fn right_line_wrong_rule_is_both_fp_and_fn() {
        let s = score(
            &[finding("r.b", 1, Confidence::High, None)],
            &want("f() // want: r.a\n"),
        );
        assert_eq!(
            s.overall,
            Counts {
                tp: 0,
                fp: 1,
                fn_: 1
            }
        );
        assert_eq!(s.by_rule["r.a"].counts.fn_, 1);
        assert_eq!(s.by_rule["r.b"].counts.fp, 1);
    }

    #[test]
    fn duplicates_need_duplicate_expectations() {
        let findings = [
            finding("r.a", 1, Confidence::High, None),
            finding("r.a", 1, Confidence::High, None),
        ];
        let s = score(&findings, &want("f() // want: r.a\n"));
        assert_eq!(
            s.overall,
            Counts {
                tp: 1,
                fp: 1,
                fn_: 0
            }
        );
        let s = score(&findings, &want("f() // want: r.a; r.a\n"));
        assert_eq!(
            s.overall,
            Counts {
                tp: 2,
                fp: 0,
                fn_: 0
            }
        );
    }

    #[test]
    fn parameters_are_correct_unknown_or_wrong() {
        let src = "a() // want: r.a key_bits=2048\nb() // want: r.a key_bits=2048\nc() // want: r.a key_bits=2048\nd() // want: r.a key_bits=unknown\ne() // want: r.a key_bits=unknown\n";
        let findings = [
            finding("r.a", 1, Confidence::High, Some(2048)), // correct
            finding("r.a", 2, Confidence::High, None),       // unknown (honest miss)
            finding("r.a", 3, Confidence::High, Some(1024)), // wrong
            finding("r.a", 4, Confidence::High, None),       // correct: expected unknown
            finding("r.a", 5, Confidence::High, Some(2048)), // wrong: guessed
        ];
        let s = score(&findings, &want(src));
        assert_eq!(
            s.params,
            ParamCounts {
                correct: 2,
                unknown: 1,
                wrong: 2
            }
        );
        assert!((s.params.wrong_rate().unwrap() - 0.4).abs() < 1e-9);
        assert_eq!(s.by_rule["r.a"].params, s.params);
    }

    #[test]
    fn confidence_buckets_separate_hits_from_misses() {
        let findings = [
            finding("r.a", 1, Confidence::High, None),
            finding("r.a", 2, Confidence::Low, None),
        ];
        let s = score(&findings, &want("a() // want: r.a\n"));
        assert_eq!(
            s.by_confidence["high"],
            Counts {
                tp: 1,
                fp: 0,
                fn_: 0
            }
        );
        assert_eq!(
            s.by_confidence["low"],
            Counts {
                tp: 0,
                fp: 1,
                fn_: 0
            }
        );
    }

    #[test]
    fn empty_inputs_score_nothing_without_dividing_by_zero() {
        let s = score(&[], &[]);
        assert_eq!(s.overall, Counts::default());
        assert_eq!(s.overall.precision(), None);
        assert_eq!(s.params.wrong_rate(), None);
    }

    #[test]
    fn merging_runs_adds_every_counter() {
        let a = score(
            &[finding("r.a", 1, Confidence::High, Some(2048))],
            &want("f() // want: r.a key_bits=2048\n"),
        );
        let b = score(&[finding("r.a", 9, Confidence::Low, None)], &[]);
        let mut total = Scores::default();
        total.merge(&a);
        total.merge(&b);
        assert_eq!(
            total.overall,
            Counts {
                tp: 1,
                fp: 1,
                fn_: 0
            }
        );
        assert_eq!(total.by_rule["r.a"].counts, total.overall);
        assert_eq!(total.params.correct, 1);
        assert_eq!(total.by_confidence["low"].fp, 1);
        assert_eq!(total.false_positives.len(), 1);
    }
}
