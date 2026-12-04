//! `--fail-on weak`: broken-today crypto fails a gate; merely quantum-vulnerable crypto does not.

use std::process::Command;

fn scan(dir: &std::path::Path, base: &std::path::Path, fail_on: &str) -> i32 {
    Command::new(env!("CARGO_BIN_EXE_vantage"))
        .args([
            "scan",
            dir.to_str().unwrap(),
            "--baseline",
            base.to_str().unwrap(),
            "--fail-on",
            fail_on,
        ])
        .output()
        .unwrap()
        .status
        .code()
        .unwrap()
}

#[test]
fn only_weak_findings_fail_the_weak_gate() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base.json");
    let empty = tempfile::tempdir().unwrap();
    assert!(
        Command::new(env!("CARGO_BIN_EXE_vantage"))
            .args([
                "scan",
                empty.path().to_str().unwrap(),
                "--baseline-write",
                base.to_str().unwrap()
            ])
            .status()
            .unwrap()
            .success()
    );

    // RSA-2048: quantum-vulnerable but not weak today.
    std::fs::write(dir.path().join("a.go"), "package a\nimport (\"crypto/rand\"\n\"crypto/rsa\")\nvar _, _ = rsa.GenerateKey(rand.Reader, 2048)\n").unwrap();
    assert_eq!(scan(dir.path(), &base, "weak"), 0);
    assert_eq!(scan(dir.path(), &base, "vulnerable"), 4);

    // RSA-1024 and MD5 are weak now.
    std::fs::write(dir.path().join("b.go"), "package a\nimport (\"crypto/rand\"\n\"crypto/rsa\")\nvar _, _ = rsa.GenerateKey(rand.Reader, 1024)\n").unwrap();
    assert_eq!(scan(dir.path(), &base, "weak"), 4);
    std::fs::remove_file(dir.path().join("b.go")).unwrap();
    std::fs::write(
        dir.path().join("c.go"),
        "package a\nimport \"crypto/md5\"\nvar _ = md5.New()\n",
    )
    .unwrap();
    assert_eq!(scan(dir.path(), &base, "weak"), 4);
}
