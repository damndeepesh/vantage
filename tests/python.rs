//! Python scanning through the real binary, alongside Go.

use std::process::Command;

use serde_json::Value;

fn scan(path: &str, extra: &[&str]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_vantage"))
        .args(["scan", path])
        .args(extra)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        serde_json::from_slice(&out.stdout).unwrap_or(Value::Null),
    )
}

fn fixture() -> String {
    format!("{}/tests/fixtures/py", env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn python_findings_carry_parameters_and_suppressions_apply() {
    let (code, doc) = scan(&fixture(), &[]);
    assert_eq!(code, 0);
    let findings = doc["findings"].as_array().unwrap();
    let find = |rule: &str| findings.iter().find(|f| f["rule_id"] == rule);
    assert_eq!(
        find("py.rsa.generate_private_key").unwrap()["params"]["key_bits"],
        2048
    );
    assert_eq!(
        find("py.ec.generate_private_key").unwrap()["params"]["curve"],
        "P-256"
    );
    assert_eq!(find("py.jwt.encode").unwrap()["algorithm"], "rsa");
    assert_eq!(
        find("py.rsa.generate_private_key").unwrap()["symbol"],
        "make_keys"
    );
    // The md5 call carries a documented suppression.
    let md5 = find("py.hashlib.md5").unwrap();
    assert_eq!(md5["suppression"]["reason"], "non-security cache key");
}

#[test]
fn go_and_python_are_scanned_together_and_the_gate_covers_both() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("a.go"),
        "package a\nimport \"crypto/md5\"\nvar _ = md5.New()\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("b.py"),
        "import hashlib\nhashlib.sha1(b'x')\n",
    )
    .unwrap();
    let base = dir.path().join("base.json");
    let (code, doc) = scan(
        dir.path().to_str().unwrap(),
        &["--baseline-write", base.to_str().unwrap()],
    );
    assert_eq!(code, 0);
    let algs: Vec<_> = doc["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["algorithm"].as_str().unwrap().to_string())
        .collect();
    assert!(
        algs.contains(&"md5".to_string()) && algs.contains(&"sha1".to_string()),
        "{algs:?}"
    );
    assert_eq!(doc["files_scanned"], 2);

    std::fs::write(
        dir.path().join("c.py"),
        "from Crypto.PublicKey import RSA\nRSA.generate(1024)\n",
    )
    .unwrap();
    let (code, _) = scan(
        dir.path().to_str().unwrap(),
        &["--baseline", base.to_str().unwrap(), "--fail-on", "weak"],
    );
    assert_eq!(
        code, 4,
        "a new RSA-1024 key in Python must fail the weak gate"
    );
}

#[test]
fn a_python_syntax_error_makes_the_scan_partial() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("bad.py"),
        "import hashlib\nhashlib.md5(b'x'\n",
    )
    .unwrap();
    let (code, doc) = scan(dir.path().to_str().unwrap(), &[]);
    assert_eq!(code, 3);
    assert_eq!(doc["complete"], false);
}
