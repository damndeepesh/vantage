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

fn fixture_scan() -> serde_json::Value {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/go");
    let out = vantage(&["scan", dir]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn go_fixture_yields_findings_with_policy_applied() {
    let doc = fixture_scan();
    assert_eq!(doc["files_scanned"], 1);
    let findings = doc["findings"].as_array().unwrap();
    let by_rule = |rule: &str| {
        findings
            .iter()
            .find(|f| f["rule_id"] == rule)
            .unwrap_or_else(|| panic!("missing {rule}"))
    };

    let rsa = by_rule("go.rsa.GenerateKey");
    assert_eq!(rsa["location"]["path"], "app/auth.go");
    assert_eq!(rsa["params"]["key_bits"], 3072);
    assert_eq!(rsa["exposure"], "vulnerable");
    assert_eq!(rsa["nist_quantum_level"], 0);
    assert_eq!(rsa["transition"]["deprecated_after"], 2030);
    assert_eq!(rsa["symbol"], "NewSigner");

    assert_eq!(by_rule("go.ecdsa.GenerateKey")["params"]["curve"], "P-256");

    let md5 = by_rule("go.md5.Sum");
    assert_eq!(md5["classically_weak"], true);
    assert_eq!(md5["exposure"], "unknown");

    let kem = by_rule("go.mlkem.GenerateKey768");
    assert_eq!(kem["exposure"], "resistant");
    assert_eq!(kem["nist_quantum_level"], 3);

    assert_eq!(by_rule("go.tls.X25519MLKEM768")["exposure"], "resistant");
    assert_eq!(by_rule("go.tls.X25519")["exposure"], "vulnerable");
}

#[test]
fn repeated_scans_are_byte_identical() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/go");
    assert_eq!(
        vantage(&["scan", dir]).stdout,
        vantage(&["scan", dir]).stdout
    );
}

#[test]
fn scan_emits_sarif_results_for_the_go_fixture() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/go");
    let out = vantage(&["scan", dir, "--format", "sarif"]);
    assert_eq!(out.status.code(), Some(0));
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["version"], "2.1.0");
    let results = doc["runs"][0]["results"].as_array().unwrap();
    assert!(!results.is_empty());
    assert!(
        results
            .iter()
            .all(|r| r["partialFingerprints"]["vantage/v1"].is_string())
    );
}
