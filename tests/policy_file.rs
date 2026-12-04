//! The `[policy]` table of `.vantage.toml`.

use std::path::Path;
use std::process::Command;

use serde_json::Value;

fn vantage(dir: &Path, args: &[&str]) -> (i32, Value, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_vantage"))
        .arg("scan")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        serde_json::from_slice(&out.stdout).unwrap_or(Value::Null),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn project(config: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(".vantage.toml"), config).unwrap();
    let base = dir.path().join("base.json");
    // An empty baseline: everything found later is new.
    let empty = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_vantage"))
        .args([
            "scan",
            empty.path().to_str().unwrap(),
            "--baseline-write",
            base.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    std::fs::write(
        dir.path().join("a.go"),
        "package a\nimport (\"crypto/rand\"\n\"crypto/rsa\"\n\"crypto/sha1\")\nvar _, _ = rsa.GenerateKey(rand.Reader, 2048)\nvar _ = sha1.New()\n",
    )
    .unwrap();
    (dir, base.to_string_lossy().into_owned())
}

fn weak(doc: &Value, rule: &str) -> bool {
    doc["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == rule)
        .unwrap()["classically_weak"]
        .as_bool()
        .unwrap()
}

#[test]
fn the_file_raises_the_floor_and_sets_the_default_gate() {
    let (dir, base) = project("[policy]\nmin_key_bits = 3072\nfail_on = \"weak\"\n");
    // No command-line gate: the policy file's default applies, and 2048-bit RSA is now weak.
    let (code, doc, _) = vantage(dir.path(), &["--baseline", &base]);
    assert_eq!(code, 4);
    assert!(weak(&doc, "go.rsa.GenerateKey"));
    // The command line wins.
    let (code, _, _) = vantage(dir.path(), &["--baseline", &base, "--fail-on", "any"]);
    assert_eq!(code, 4);
}

#[test]
fn without_a_policy_2048_bit_rsa_is_not_weak_and_deny_works() {
    let (dir, base) = project("");
    let (code, doc, _) = vantage(dir.path(), &["--baseline", &base, "--fail-on", "weak"]);
    // SHA-1 is weak on its own, RSA-2048 is not.
    assert_eq!(code, 4);
    assert!(!weak(&doc, "go.rsa.GenerateKey"));
    assert!(weak(&doc, "go.sha1.New"));

    let (dir, base) = project("[policy]\ndeny = [\"rsa\"]\n");
    let (_, doc, _) = vantage(dir.path(), &["--baseline", &base]);
    assert!(weak(&doc, "go.rsa.GenerateKey"));
}

#[test]
fn a_default_gate_without_a_baseline_says_so_instead_of_silently_passing() {
    let (dir, _) = project("[policy]\nfail_on = \"any\"\n");
    let (code, _, err) = vantage(dir.path(), &[]);
    assert_eq!(code, 0);
    assert!(err.contains("no --baseline"), "{err}");
}

#[test]
fn a_bad_policy_is_an_error_not_ignored() {
    for bad in [
        "[policy]\nfail_on = \"sometimes\"\n",
        "[policy]\nmin_key_bits = 5\n",
        "[policy]\ndeny = [\"SHA1\"]\n",
        "[policy]\ntypo = 1\n",
    ] {
        let (dir, _) = project(bad);
        let (code, _, err) = vantage(dir.path(), &[]);
        assert_eq!(code, 1, "{bad}: {err}");
    }
}
