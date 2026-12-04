//! End-to-end tests of the CI workflow: baseline, diff, `--fail-on`, suppressions.

mod common;

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

fn vantage(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vantage"))
        .args(args)
        .output()
        .expect("binary runs")
}

fn scan(dir: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["scan", dir.to_str().unwrap()];
    args.extend_from_slice(extra);
    vantage(&args)
}

fn json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).expect("stdout is JSON")
}

const OLD: &str = "package a\nimport \"crypto/rsa\"\nfunc f() {\n\trsa.GenerateKey(nil, 2048)\n}\n";

fn project(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (name, text) in files {
        let path = dir.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    dir
}

#[test]
fn an_unchanged_codebase_has_no_new_findings_and_passes_fail_on() {
    let dir = project(&[("a.go", OLD)]);
    let base = dir.path().join("base.json");
    let b = base.to_str().unwrap();
    assert_eq!(
        scan(dir.path(), &["--baseline-write", b]).status.code(),
        Some(0)
    );
    let out = scan(dir.path(), &["--baseline", b, "--fail-on", "any"]);
    assert_eq!(out.status.code(), Some(0));
    let doc = json(&out);
    assert_eq!(doc["findings"].as_array().unwrap().len(), 0);
    assert_eq!(doc["diff"]["unchanged"], 1);
    assert_eq!(doc["diff"]["new"], 0);
}

#[test]
fn line_churn_is_not_new_but_a_new_use_fails_the_gate() {
    let dir = project(&[("a.go", OLD)]);
    let base = dir.path().join("base.json");
    let b = base.to_str().unwrap();
    scan(dir.path(), &["--baseline-write", b]);

    // Same code pushed down by unrelated lines: still not new.
    fs::write(
        dir.path().join("a.go"),
        format!("// header\n// header\n{OLD}"),
    )
    .unwrap();
    let out = scan(dir.path(), &["--baseline", b, "--fail-on", "vulnerable"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A genuinely new ECDSA use fails the run.
    fs::write(
        dir.path().join("b.go"),
        "package a\nimport (\"crypto/ecdsa\"; \"crypto/elliptic\")\nfunc g() {\n\tecdsa.GenerateKey(elliptic.P256(), nil)\n}\n",
    )
    .unwrap();
    let out = scan(dir.path(), &["--baseline", b, "--fail-on", "vulnerable"]);
    assert_eq!(out.status.code(), Some(4));
    let doc = json(&out);
    assert_eq!(doc["findings"].as_array().unwrap().len(), 1);
    assert_eq!(doc["findings"][0]["location"]["path"], "b.go");
}

#[test]
fn removing_a_use_is_reported_as_fixed() {
    let dir = project(&[("a.go", OLD)]);
    let base = dir.path().join("base.json");
    let b = base.to_str().unwrap();
    scan(dir.path(), &["--baseline-write", b]);
    fs::write(dir.path().join("a.go"), "package a\n").unwrap();
    let doc = json(&scan(dir.path(), &["--baseline", b]));
    assert_eq!(doc["diff"]["fixed"].as_array().unwrap().len(), 1);
}

#[test]
fn a_missing_or_corrupt_baseline_is_an_error_not_a_pass() {
    let dir = project(&[("a.go", OLD)]);
    let missing = dir.path().join("nope.json");
    assert_eq!(
        scan(dir.path(), &["--baseline", missing.to_str().unwrap()])
            .status
            .code(),
        Some(1)
    );
    fs::write(&missing, "not json").unwrap();
    assert_eq!(
        scan(dir.path(), &["--baseline", missing.to_str().unwrap()])
            .status
            .code(),
        Some(1)
    );
}

#[test]
fn fail_on_requires_a_baseline() {
    let dir = project(&[("a.go", OLD)]);
    assert_eq!(
        scan(dir.path(), &["--fail-on", "any"]).status.code(),
        Some(2)
    );
}

#[test]
fn an_inline_suppression_marks_the_finding_and_does_not_fail_the_gate() {
    let suppressed = "package a\nimport \"crypto/rsa\"\nfunc f() {\n\t// vantage:ignore go.rsa.GenerateKey reason=\"legacy HSM, ticket 42\"\n\trsa.GenerateKey(nil, 2048)\n}\n";
    let dir = project(&[("a.go", suppressed)]);
    let empty = dir.path().join("empty.json");
    fs::write(&empty, r#"{"version":1,"entries":[]}"#).unwrap();
    let out = scan(
        dir.path(),
        &["--baseline", empty.to_str().unwrap(), "--fail-on", "any"],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc = json(&out);
    assert_eq!(
        doc["findings"].as_array().unwrap().len(),
        1,
        "kept, not dropped"
    );
    assert_eq!(
        doc["findings"][0]["suppression"]["reason"],
        "legacy HSM, ticket 42"
    );
    assert_eq!(doc["findings"][0]["suppression"]["source"], "inline");
}

#[test]
fn a_suppression_without_a_reason_makes_the_scan_partial() {
    let bad = "package a\nimport \"crypto/rsa\"\nfunc f() {\n\t// vantage:ignore go.rsa.GenerateKey\n\trsa.GenerateKey(nil, 2048)\n}\n";
    let dir = project(&[("a.go", bad)]);
    let out = scan(dir.path(), &[]);
    assert_eq!(out.status.code(), Some(3));
    let doc = json(&out);
    assert!(doc["findings"][0].get("suppression").is_none());
    assert!(
        doc["issues"][0]["message"]
            .as_str()
            .unwrap()
            .contains("reason is required")
    );
}

#[test]
fn a_marker_inside_a_string_literal_suppresses_nothing() {
    let src = "package a\nimport \"crypto/rsa\"\nvar s = \"// vantage:ignore go.rsa.GenerateKey reason=\\\"x\\\"\"\nfunc f() {\n\trsa.GenerateKey(nil, 2048)\n}\n";
    let dir = project(&[("a.go", src)]);
    let doc = json(&scan(dir.path(), &[]));
    assert!(doc["findings"][0].get("suppression").is_none());
}

#[test]
fn config_suppressions_apply_by_path_and_expired_ones_do_not() {
    let toml = "[[suppress]]\nrule = \"go.rsa.GenerateKey\"\npath = \"legacy/\"\nreason = \"vendor code\"\n\n[[suppress]]\nrule = \"go.rsa.GenerateKey\"\npath = \"old/\"\nreason = \"was temporary\"\nexpires = \"2020-01-01\"\n";
    let dir = project(&[
        (".vantage.toml", toml),
        ("legacy/a.go", OLD),
        ("old/b.go", OLD),
        ("new/c.go", OLD),
    ]);
    let out = scan(dir.path(), &[]);
    let doc = json(&out);
    let by_path = |p: &str| {
        doc["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["location"]["path"] == p)
            .unwrap()
            .clone()
    };
    assert_eq!(by_path("legacy/a.go")["suppression"]["source"], "config");
    assert!(by_path("old/b.go").get("suppression").is_none());
    assert!(by_path("new/c.go").get("suppression").is_none());
    assert!(String::from_utf8_lossy(&out.stderr).contains("expired"));
}

#[test]
fn a_malformed_config_is_an_error() {
    let dir = project(&[
        (".vantage.toml", "[[suppress]]\nrule = \"x\"\n"),
        ("a.go", OLD),
    ]);
    assert_eq!(scan(dir.path(), &[]).status.code(), Some(1));
}

#[test]
fn sarif_marks_suppressed_results_and_still_validates() {
    let src = "package a\nimport \"crypto/rsa\"\nfunc f() {\n\t// vantage:ignore go.rsa.GenerateKey reason=\"accepted\"\n\trsa.GenerateKey(nil, 2048)\n}\n";
    let dir = project(&[("a.go", src)]);
    let out = scan(dir.path(), &["--format", "sarif"]);
    let doc = json(&out);
    common::assert_valid(&common::sarif_validator(), &doc);
    let s = &doc["runs"][0]["results"][0]["suppressions"][0];
    assert_eq!(s["kind"], "inSource");
    assert_eq!(s["justification"], "accepted");
}

#[test]
fn cbom_leaves_suppressed_findings_out() {
    let src = "package a\nimport \"crypto/rsa\"\nfunc f() {\n\t// vantage:ignore go.rsa.GenerateKey reason=\"accepted\"\n\trsa.GenerateKey(nil, 2048)\n}\n";
    let dir = project(&[("a.go", src)]);
    let doc = json(&scan(dir.path(), &["--format", "cbom"]));
    common::assert_valid(&common::cyclonedx_validator(), &doc);
    assert!(doc["components"].as_array().is_none_or(Vec::is_empty));
}
