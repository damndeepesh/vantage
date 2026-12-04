//! The SARIF writer's output must validate against the official SARIF 2.1.0 schema.

mod common;

use std::process::Command;

fn sarif(path: &str) -> serde_json::Value {
    let out = Command::new(env!("CARGO_BIN_EXE_vantage"))
        .args(["scan", path, "--format", "sarif"])
        .output()
        .expect("binary runs");
    serde_json::from_slice(&out.stdout).expect("stdout is JSON")
}

#[test]
fn go_fixture_output_validates() {
    let doc = sarif(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/go"));
    assert!(!doc["runs"][0]["results"].as_array().unwrap().is_empty());
    common::assert_valid(&common::sarif_validator(), &doc);
}

#[test]
fn empty_scan_validates() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("main.go"), "package main\n").unwrap();
    let doc = sarif(&dir.path().to_string_lossy());
    common::assert_valid(&common::sarif_validator(), &doc);
}

#[test]
fn key_and_certificate_file_findings_validate() {
    let doc = sarif(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/files"));
    assert!(doc["runs"][0]["results"].as_array().unwrap().len() > 5);
    common::assert_valid(&common::sarif_validator(), &doc);
}

#[test]
fn config_file_findings_validate() {
    let doc = sarif(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/configs"
    ));
    assert!(doc["runs"][0]["results"].as_array().unwrap().len() > 10);
    common::assert_valid(&common::sarif_validator(), &doc);
}
