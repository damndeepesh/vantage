//! End-to-end tests of the `vantage` binary.

use std::process::Command;

fn vantage(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_vantage"))
        .args(args)
        .output()
        .expect("binary runs")
}

#[test]
fn scan_emits_versioned_json_and_exits_zero() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("main.go"), "package main\n").unwrap();
    let out = vantage(&["scan", &dir.path().to_string_lossy()]);
    assert_eq!(out.status.code(), Some(0));
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["schema_version"], 1);
    assert_eq!(doc["complete"], true);
}

#[test]
fn scan_of_a_missing_path_exits_one_and_writes_nothing_to_stdout() {
    let out = vantage(&["scan", "/definitely/not/here"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not/here"));
}

#[test]
fn version_flag_prints_the_crate_version() {
    let out = vantage(&["--version"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains(env!("CARGO_PKG_VERSION")));
}
