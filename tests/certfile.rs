//! Certificate, key and request files found in a scanned tree, against real material made with
//! openssl and ssh-keygen (tests/fixtures/files; throwaway, protect nothing).

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use serde_json::Value;

fn scan(path: &Path, home: Option<&Path>) -> Value {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vantage"));
    cmd.arg("scan").arg(path);
    if let Some(h) = home {
        cmd.env("HOME", h).env_remove("XDG_CONFIG_HOME");
    }
    let out = cmd.output().unwrap();
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}", String::from_utf8_lossy(&out.stderr)))
}

/// `file name -> [(rule, algorithm, key_bits, curve)]`, parameters as the JSON states them.
fn table(report: &Value) -> BTreeMap<String, Vec<(String, String, String, String)>> {
    let mut map: BTreeMap<String, Vec<_>> = BTreeMap::new();
    for f in report["findings"].as_array().unwrap() {
        let name = f["location"]["path"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();
        let show = |p: &Value| match p {
            Value::Object(o) => o.values().next().map(|v| v.to_string()).unwrap_or_default(),
            other => other.to_string(),
        };
        map.entry(name).or_default().push((
            f["rule_id"].as_str().unwrap().to_string(),
            f["algorithm"].as_str().unwrap().to_string(),
            show(&f["params"]["key_bits"]),
            show(&f["params"]["curve"]),
        ));
    }
    map
}

/// Run a tool in `dir`; every one used here ships with the CI runners and macOS.
fn tool(dir: &Path, program: &str, args: &[&str]) -> std::process::Output {
    let out = Command::new(program)
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap_or_else(|e| panic!("cannot run {program}: {e}"));
    assert!(
        out.status.success(),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The committed public fixtures plus private keys generated now, so no private key lives in git.
fn fixtures() -> std::path::PathBuf {
    static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    let dir = DIR.get_or_init(|| {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/files");
        std::fs::create_dir_all(d.join("ssh")).unwrap();
        for entry in std::fs::read_dir(&src).unwrap().flatten() {
            if entry.path().is_file() {
                std::fs::copy(entry.path(), d.join(entry.file_name())).unwrap();
            }
        }
        std::fs::copy(
            src.join("ssh/authorized_keys"),
            d.join("ssh/authorized_keys"),
        )
        .unwrap();
        let ssh = |name: &str, kind: &str, bits: &str, pass: &str, extra: &[&str]| {
            let mut a = vec!["-q", "-t", kind, "-N", pass, "-C", "t", "-f", name];
            if !bits.is_empty() {
                a.extend(["-b", bits]);
            }
            a.extend(extra);
            tool(d, "ssh-keygen", &a);
        };
        ssh("rsa2048-traditional.key", "rsa", "2048", "", &["-m", "PEM"]);
        ssh("id_rsa_3072", "rsa", "3072", "", &[]);
        ssh("id_ed25519", "ed25519", "", "", &[]);
        ssh("id_ecdsa_384", "ecdsa", "384", "", &[]);
        ssh("id_rsa_enc", "rsa", "2048", "passphrase", &[]);
        tool(
            d,
            "openssl",
            &[
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:3072",
                "-out",
                "rsa3072-pkcs8.key",
            ],
        );
        tool(
            d,
            "openssl",
            &[
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
                "ec-p256-sec1.key",
            ],
        );
        tool(
            d,
            "openssl",
            &[
                "pkcs8",
                "-topk8",
                "-nocrypt",
                "-in",
                "ec-p256-sec1.key",
                "-out",
                "ec-p256-pkcs8.key",
            ],
        );
        tool(
            d,
            "openssl",
            &[
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-aes256",
                "-pass",
                "pass:x",
                "-out",
                "rsa-encrypted.key",
            ],
        );
        // PKCS#8 Ed25519 by hand: version 0, OID 1.3.101.112, 32 key bytes (fixed, not secret).
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend((0u8..32).map(|i| i.wrapping_mul(7).wrapping_add(3)));
        std::fs::write(
            d.join("ed25519-pkcs8.key"),
            format!(
                "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
                base64(&der)
            ),
        )
        .unwrap();
        // A key with explicit curve parameters (some LibreSSL builds write these by default);
        // OpenSSL 3 needs to be asked. Kept only when it really is explicit.
        let _ = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-384",
                "-pkeyopt",
                "ec_param_enc:explicit",
                "-out",
                "ec-explicit-params-pkcs8.key",
            ])
            .current_dir(d)
            .output();
        let explicit = Command::new("openssl")
            .args(["asn1parse", "-in", "ec-explicit-params-pkcs8.key"])
            .current_dir(d)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("prime-field"))
            .unwrap_or(false);
        if !explicit {
            let _ = std::fs::remove_file(d.join("ec-explicit-params-pkcs8.key"));
        }
        tmp
    });
    dir.path().to_path_buf()
}

#[test]
fn keys_and_certificates_report_algorithm_size_and_curve() {
    let t = table(&scan(&fixtures(), None));
    let has = |file: &str, rule: &str, alg: &str, bits: &str, curve: &str| {
        let rows = t
            .get(file)
            .unwrap_or_else(|| panic!("no findings for {file}: {t:#?}"));
        assert!(
            rows.iter()
                .any(|r| r.0 == rule && r.1 == alg && r.2.contains(bits) && r.3.contains(curve)),
            "{file}: wanted {rule} {alg} bits~{bits} curve~{curve}, got {rows:?}"
        );
    };
    has(
        "cert-rsa2048.pem",
        "file.cert.public_key",
        "rsa",
        "2048",
        "",
    );
    has("rsa2048.der", "file.cert.public_key", "rsa", "2048", "");
    has("rsa-sha1.csr", "file.csr.public_key", "rsa", "2048", "");
    has("rsa-sha1.csr", "file.csr.signature_hash", "sha1", "", "");
    has(
        "rsa2048-traditional.key",
        "file.private_key",
        "rsa",
        "2048",
        "",
    );
    has("rsa3072-pkcs8.key", "file.private_key", "rsa", "3072", "");
    has("rsa3072.pub.pem", "file.public_key", "rsa", "3072", "");
    has("ec-p256-sec1.key", "file.private_key", "ecdsa", "", "P-256");
    has(
        "ec-p256-pkcs8.key",
        "file.private_key",
        "ecdsa",
        "",
        "P-256",
    );
    has("ed25519-pkcs8.key", "file.private_key", "ed25519", "", "");
    has("dh1024.pem", "file.dh_params", "dh", "1024", "");
    has("id_rsa_3072", "file.private_key", "rsa", "3072", "");
    has("id_ecdsa_384", "file.private_key", "ecdsa", "", "P-384");
    has("id_ed25519.pub", "file.ssh_public_key", "ed25519", "", "");
    has("authorized_keys", "file.ssh_public_key", "ed25519", "", "");
}

#[test]
fn an_unreadable_curve_or_size_is_unknown_never_guessed() {
    let t = table(&scan(&fixtures(), None));
    // openssl wrote explicit curve parameters instead of a named curve: the curve is not guessed.
    let Some(rows) = t.get("ec-explicit-params-pkcs8.key") else {
        return; // this openssl could not write explicit parameters; nothing to check
    };
    assert!(rows.iter().all(|r| !r.3.contains("P-")), "{rows:?}");
}

#[test]
fn passphrase_protected_keys_are_read_only_as_far_as_their_plaintext_header_allows() {
    let report = scan(&fixtures(), None);
    let t = table(&report);
    // An OpenSSH key keeps its public key in clear, so its algorithm is known even when locked.
    assert!(
        t["id_rsa_enc"]
            .iter()
            .any(|r| r.1 == "rsa" && r.2.contains("2048"))
    );
    // An encrypted PKCS#8 key has nothing readable: a note, not a finding and not a failure.
    assert!(!t.contains_key("rsa-encrypted.key"));
    assert_eq!(report["complete"], true, "{:?}", report["issues"]);
    let notes = report["notes"].as_array().unwrap();
    assert!(
        notes
            .iter()
            .any(|n| n.as_str().unwrap().contains("rsa-encrypted.key")),
        "{notes:?}"
    );
}

#[test]
fn no_key_material_appears_in_the_output() {
    let out = Command::new(env!("CARGO_BIN_EXE_vantage"))
        .arg("scan")
        .arg(fixtures())
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    for secret in ["-----BEGIN", "AAAAB3Nza", "AAAAC3Nza", "MIIE", "MIIC"] {
        assert!(!text.contains(secret), "output leaked {secret}");
    }
}

#[test]
fn results_do_not_depend_on_the_scanners_global_git_ignore() {
    let home = tempfile::tempdir().unwrap();
    let ignore = home.path().join("ignore");
    std::fs::write(&ignore, "*.key\n*.pem\n").unwrap();
    std::fs::write(
        home.path().join(".gitconfig"),
        format!("[core]\n\texcludesfile = {}\n", ignore.display()),
    )
    .unwrap();
    let with_global = table(&scan(&fixtures(), Some(home.path())));
    assert!(
        with_global.contains_key("rsa3072-pkcs8.key"),
        "a global ignore hid a key file"
    );
}

/// Key and config files are untrusted input: truncated and bit-flipped copies must never crash
/// the scanner (a panic would surface as a signal or exit code 101).
#[test]
fn damaged_key_and_config_files_never_crash_the_scan() {
    let dir = tempfile::tempdir().unwrap();
    let mut seed: u64 = 0x2026_1205;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let roots = [
        fixtures(),
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/configs/etc/nginx"),
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/configs/etc/ssh"),
    ];
    let mut n = 0;
    for root in roots {
        for entry in std::fs::read_dir(root).unwrap().flatten() {
            let Ok(bytes) = std::fs::read(entry.path()) else {
                continue;
            };
            if bytes.is_empty() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            for round in 0..6 {
                let mut b = bytes.clone();
                match round % 3 {
                    0 => b.truncate((next() as usize) % b.len()),
                    1 => {
                        for _ in 0..8 {
                            let i = (next() as usize) % b.len();
                            b[i] ^= 1 << (next() % 8);
                        }
                    }
                    _ => b.extend((0..64).map(|_| next() as u8)),
                }
                std::fs::write(dir.path().join(format!("{n}_{name}")), b).unwrap();
                n += 1;
            }
        }
    }
    let out = Command::new(env!("CARGO_BIN_EXE_vantage"))
        .arg("scan")
        .arg(dir.path())
        .output()
        .unwrap();
    let code = out.status.code();
    assert!(
        matches!(code, Some(0) | Some(3)),
        "exit {code:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(serde_json::from_slice::<Value>(&out.stdout).is_ok());
}
