//! The synthetic Go corpus must match its inline labels exactly.
//!
//! Every `// want:` line must be found and nothing else may be reported, so a
//! false positive or a lost finding fails the build.

use std::path::Path;

use vantage::bench::{report, run};

#[test]
fn synthetic_go_corpus_matches_its_labels_exactly() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("bench/synthetic/go");
    let eval = run::evaluate(&dir).expect("corpus evaluates");
    let md = report::markdown("synthetic/go", &eval.scores);
    assert!(eval.complete, "scan skipped files\n{md}");
    assert_eq!(eval.scores.overall.fp, 0, "false positives\n{md}");
    assert_eq!(eval.scores.overall.fn_, 0, "false negatives\n{md}");
    assert_eq!(eval.scores.params.wrong, 0, "wrong parameters\n{md}");
    assert!(
        eval.scores.overall.tp >= 40,
        "corpus shrank: only {} labelled findings",
        eval.scores.overall.tp
    );
}

#[test]
fn a_malformed_label_fails_loudly() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("a.go"),
        "package a\nfunc f() {} // want: go.rsa.GenerateKey bits=2048\n",
    )
    .unwrap();
    let err = run::evaluate(dir.path()).unwrap_err().to_string();
    assert!(err.contains("a.go:2"), "{err}");
}
