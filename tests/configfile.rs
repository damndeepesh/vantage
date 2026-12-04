//! Cryptographic settings in config files, end to end through the binary.

use std::path::Path;
use std::process::Command;

use serde_json::Value;

fn fixtures() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/configs")
}

fn run(args: &[&str]) -> (Value, i32) {
    let out = Command::new(env!("CARGO_BIN_EXE_vantage"))
        .args(args)
        .output()
        .unwrap();
    let json = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    (json, out.status.code().unwrap_or(-1))
}

fn has(report: &Value, file: &str, rule: &str, algorithm: &str) -> bool {
    report["findings"].as_array().unwrap().iter().any(|f| {
        f["location"]["path"].as_str().unwrap().ends_with(file)
            && f["rule_id"] == rule
            && f["algorithm"] == algorithm
    })
}

#[test]
fn nginx_ssh_and_openssl_settings_are_reported() {
    let (r, _) = run(&["scan", fixtures().to_str().unwrap()]);
    assert!(has(&r, "nginx.conf", "tls.version.1.0", "other:tls1.0"));
    assert!(has(&r, "nginx.conf", "tls.suite.DES-CBC3-SHA", "3des"));
    assert!(has(
        &r,
        "nginx.conf",
        "tls.group.x25519mlkem768",
        "hybrid:x25519-mlkem768"
    ));
    assert!(has(
        &r,
        "sshd_config",
        "ssh.kex.diffie-hellman-group1-sha1",
        "dh"
    ));
    assert!(has(&r, "sshd_config", "ssh.hostkey.ssh-rsa", "rsa"));
    assert!(has(&r, "openssl.cnf", "config.openssl.default_bits", "rsa"));
    assert!(has(&r, "openssl.cnf", "config.openssl.default_md", "sha1"));
}

#[test]
fn commented_out_and_excluded_settings_are_not_findings() {
    let (r, _) = run(&["scan", fixtures().to_str().unwrap()]);
    // `# ssl_protocols SSLv3;` is a comment; `!aNULL` is an exclusion; TLSv1.2 is modern.
    assert!(!has(&r, "nginx.conf", "tls.version.sslv3", "other:sslv3"));
    assert!(
        !r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "tls.version.1.2")
    );
}

#[test]
fn a_finding_points_at_the_line_of_its_setting() {
    let (r, _) = run(&["scan", fixtures().to_str().unwrap()]);
    let f = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "ssh.kex.diffie-hellman-group1-sha1")
        .unwrap();
    assert_eq!(f["location"]["line"], 2);
}

#[test]
fn a_deprecated_tls_version_fails_the_weak_gate() {
    let dir = tempfile::tempdir().unwrap();
    let nginx = dir.path().join("nginx.conf");
    let base = dir.path().join("base.json");
    std::fs::write(&nginx, "ssl_protocols TLSv1.2;\n").unwrap();
    let (_, code) = run(&[
        "scan",
        dir.path().to_str().unwrap(),
        "--baseline-write",
        base.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    std::fs::write(&nginx, "ssl_protocols TLSv1 TLSv1.2;\n").unwrap();
    let (_, code) = run(&[
        "scan",
        dir.path().to_str().unwrap(),
        "--baseline",
        base.to_str().unwrap(),
        "--fail-on",
        "weak",
    ]);
    assert_eq!(code, 4, "enabling TLS 1.0 must trip --fail-on weak");
}
