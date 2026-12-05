//! The CBOM writer's output must validate against the official CycloneDX 1.6 schema.

mod common;

use std::process::Command;

fn cbom(path: &str) -> serde_json::Value {
    let out = Command::new(env!("CARGO_BIN_EXE_vantage"))
        .args(["scan", path, "--format", "cbom"])
        .output()
        .expect("binary runs");
    assert_eq!(out.status.code(), Some(0));
    serde_json::from_slice(&out.stdout).expect("stdout is JSON")
}

#[test]
fn go_fixture_output_validates_and_has_components() {
    let doc = cbom(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/go"));
    assert!(!doc["components"].as_array().unwrap().is_empty());
    common::assert_valid(&common::cyclonedx_validator(), &doc);
}

#[test]
fn empty_scan_validates() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("main.go"), "package main\n").unwrap();
    common::assert_valid(
        &common::cyclonedx_validator(),
        &cbom(&dir.path().to_string_lossy()),
    );
}

#[test]
fn bom_refs_are_unique() {
    let doc = cbom(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/go"));
    let refs: Vec<_> = doc["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["bom-ref"].as_str().unwrap())
        .collect();
    let unique: std::collections::BTreeSet<_> = refs.iter().collect();
    assert_eq!(refs.len(), unique.len());
}

#[test]
fn the_validator_rejects_a_bad_document() {
    let bad = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{ "type": "cryptographic-asset", "name": "x",
            "cryptoProperties": { "assetType": "algorithm",
                "algorithmProperties": { "primitive": "not-a-primitive" } } }]
    });
    assert!(!common::cyclonedx_validator().is_valid(&bad));
}

/// Every primitive, mode, name and metadata variant the writer can emit must satisfy the schema.
#[test]
fn synthetic_report_covering_all_variants_validates() {
    use vantage::detector::{ScanIssue, ScanReport};
    use vantage::finding::{
        Algorithm, Confidence, Finding, Location, Param, Params, QuantumExposure, Usage,
    };
    use vantage::registry::Registry;

    let make = |algo: Algorithm, usage: Usage, tweak: &dyn Fn(&mut Params)| {
        let mut params = Params::unknown();
        tweak(&mut params);
        let mut f = Finding::new(
            "test.rule",
            algo,
            usage,
            params,
            Confidence::Medium,
            Location::new("src/a.go", 3, Some(1)),
        );
        f.exposure = QuantumExposure::Unknown;
        f.symbol = Some("main.f".into());
        f
    };
    let findings = vec![
        make(Algorithm::Rsa, Usage::KeyExchange, &|p| {
            p.key_bits = Param::Known(2048)
        }),
        make(Algorithm::Rsa, Usage::KeyGeneration, &|_| {}),
        make(Algorithm::Ecdsa, Usage::Signature, &|p| {
            p.curve = Param::Known("P-384".into())
        }),
        make(Algorithm::Aes, Usage::Encryption, &|p| {
            p.key_bits = Param::Known(256);
            p.mode = Param::Known("GCM".into());
        }),
        make(Algorithm::Aes, Usage::Encryption, &|p| {
            p.mode = Param::Known("XTS".into())
        }),
        make(Algorithm::ChaCha20, Usage::Encryption, &|_| {}),
        make(Algorithm::Sha2, Usage::Hash, &|_| {}),
        make(Algorithm::Hmac, Usage::Mac, &|_| {}),
        make(Algorithm::MlKem, Usage::KeyExchange, &|p| {
            p.parameter_set = Param::Known("ML-KEM-768".into());
        }),
        make(Algorithm::MlDsa, Usage::Signature, &|p| {
            p.parameter_set = Param::Known("ML-DSA-65".into());
        }),
        make(
            Algorithm::Hybrid("x25519-mlkem768".into()),
            Usage::KeyExchange,
            &|_| {},
        ),
        make(
            Algorithm::Other("blowfish".into()),
            Usage::Encryption,
            &|_| {},
        ),
        make(Algorithm::X25519, Usage::KeyExchange, &|_| {}),
        make(Algorithm::Rc4, Usage::Encryption, &|_| {}),
    ];
    let report = ScanReport {
        findings,
        issues: vec![ScanIssue {
            path: "big.go".into(),
            message: "skipped: too large".into(),
        }],
        files_scanned: 3,
        ..Default::default()
    };
    let text = vantage::output::cbom::render(&report, Registry::embedded());
    let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    common::assert_valid(&common::cyclonedx_validator(), &doc);
}

#[test]
fn key_and_certificate_file_findings_validate() {
    let doc = cbom(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/files"));
    assert!(!doc["components"].as_array().unwrap().is_empty());
    common::assert_valid(&common::cyclonedx_validator(), &doc);
}

#[test]
fn config_file_findings_validate() {
    let doc = cbom(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/configs"
    ));
    assert!(!doc["components"].as_array().unwrap().is_empty());
    common::assert_valid(&common::cyclonedx_validator(), &doc);
}
