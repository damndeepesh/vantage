//! The probe against a real TLS implementation (rustls) on loopback: the hand-built
//! hellos must be understood by an actual server, and certificates must be read back.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject};
use rustls::{ServerConfig, ServerConnection};
use serde_json::Value;
use vantage::probe::tls;
use vantage::probe::{Target, TcpTransport};

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/certs/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn config(certs: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Arc<ServerConfig> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
    )
}

fn pem_config(cert: &str, key: &str) -> Arc<ServerConfig> {
    let certs = CertificateDer::pem_file_iter(fixture(cert))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    config(certs, PrivateKeyDer::from_pem_file(fixture(key)).unwrap())
}

/// Accept connections forever; each runs a handshake and is then dropped. `starttls`
/// makes the server speak SMTP first and upgrade after STARTTLS.
fn serve(cfg: Arc<ServerConfig>, smtp: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { return };
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
                if smtp {
                    let mut reader = BufReader::new(sock.try_clone().unwrap());
                    let mut line = String::new();
                    let _ = sock.write_all(b"220 test ready\r\n");
                    for reply in ["250-test\r\n250 STARTTLS\r\n", "220 go ahead\r\n"] {
                        line.clear();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        let _ = sock.write_all(reply.as_bytes());
                    }
                }
                let mut conn = ServerConnection::new(cfg).unwrap();
                let _ = conn.complete_io(&mut sock);
            });
        }
    });
    port
}

fn vantage(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vantage"))
        .args(args)
        .output()
        .expect("binary runs")
}

fn json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)))
}

fn rules(doc: &Value) -> Vec<String> {
    doc["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            format!(
                "{}|{}",
                f["rule_id"].as_str().unwrap(),
                f["algorithm"].as_str().unwrap()
            )
        })
        .collect()
}

#[test]
fn a_real_server_is_understood_by_the_hand_built_hellos() {
    let port = serve(pem_config("rsa2048.crt", "rsa2048.key"), false);
    let t = TcpTransport::new(
        Target {
            host: "127.0.0.1".into(),
            port,
        },
        Duration::from_secs(3),
        Duration::ZERO,
    );
    let r = tls::probe(&t, None).unwrap();
    assert_eq!(r.versions, ["TLS 1.3", "TLS 1.2"]);
    let groups: Vec<_> = r.groups.iter().map(|g| g.name).collect();
    for g in ["x25519", "secp256r1", "secp384r1"] {
        assert!(groups.contains(&g), "{g} missing from {groups:?}");
    }
    assert!(
        !groups
            .iter()
            .any(|g| g.contains("MLKEM") || g.starts_with("ffdhe")),
        "{groups:?}"
    );
    let suites: Vec<_> = r.suites.iter().map(|s| s.name).collect();
    assert!(
        suites.contains(&"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
        "{suites:?}"
    );
    assert!(suites.contains(&"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"));
    // An RSA certificate cannot serve ECDSA suites, and rustls has no legacy ones.
    assert!(!suites.iter().any(|s| s.contains("ECDSA")
        || s.contains("3DES")
        || s.contains("RC4")
        || s.contains("_CBC_")));
}

#[test]
fn cipher_preference_is_measured_against_a_real_server() {
    for (ignore_client_order, expect_server) in [(false, false), (true, true)] {
        let certs = CertificateDer::pem_file_iter(fixture("rsa2048.crt"))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let mut cfg = ServerConfig::builder_with_provider(Arc::new({
            #[allow(deprecated)]
            let p = rustls::crypto::ring::default_provider();
            p
        }))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            certs,
            PrivateKeyDer::from_pem_file(fixture("rsa2048.key")).unwrap(),
        )
        .unwrap();
        cfg.ignore_client_order = ignore_client_order;
        let port = serve(Arc::new(cfg), false);
        let t = TcpTransport::new(
            Target {
                host: "127.0.0.1".into(),
                port,
            },
            Duration::from_secs(3),
            Duration::ZERO,
        );
        let r = tls::probe(&t, None).unwrap();
        match (r.suite_preference, expect_server) {
            (Some(tls::SuitePreference::Server(top)), true) => {
                assert!(r.suites.iter().any(|s| s.id == top.id));
            }
            (Some(tls::SuitePreference::Client), false) => {}
            (got, _) => panic!("ignore_client_order={ignore_client_order}: got {got:?}"),
        }
    }
}

#[test]
fn certificates_are_read_for_rsa_p256_p384_and_ed25519() {
    let mut cases: Vec<(&str, Arc<ServerConfig>, &str, &str)> = vec![
        (
            "rsa2048",
            pem_config("rsa2048.crt", "rsa2048.key"),
            "rsa",
            "",
        ),
        ("p256", pem_config("p256.crt", "p256.key"), "ecdsa", "P-256"),
        ("p384", pem_config("p384.crt", "p384.key"), "ecdsa", "P-384"),
    ];
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    cases.push((
        "ed25519",
        config(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        ),
        "ed25519",
        "",
    ));
    for (name, cfg, algorithm, curve) in cases {
        let port = serve(cfg, false);
        let out = vantage(&[
            "probe",
            &format!("127.0.0.1:{port}"),
            "--timeout-ms",
            "3000",
            "--delay-ms",
            "0",
        ]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc = json(&out);
        let key = doc["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["rule_id"] == "tls.cert.public_key")
            .unwrap_or_else(|| panic!("{name}: no certificate finding in {:?}", rules(&doc)));
        assert_eq!(key["algorithm"], algorithm, "{name}");
        if !curve.is_empty() {
            assert_eq!(key["params"]["curve"], curve, "{name}");
        }
        if name == "rsa2048" {
            assert_eq!(key["params"]["key_bits"], 2048);
        }
        assert!(
            key["location"]["path"]
                .as_str()
                .unwrap()
                .starts_with("tls://127.0.0.1:")
        );
        assert_eq!(key["exposure"], "vulnerable", "{name}");
    }
}

#[test]
fn the_full_probe_output_is_valid_sarif_and_cbom() {
    let port = serve(pem_config("rsa2048.crt", "rsa2048.key"), false);
    let target = format!("127.0.0.1:{port}");
    let args = |f: &'static str| {
        [
            "probe",
            target.as_str(),
            "--timeout-ms",
            "3000",
            "--delay-ms",
            "0",
            "--format",
            f,
        ]
        .map(String::from)
    };
    let run = |f: &'static str| {
        let a = args(f);
        let refs: Vec<&str> = a.iter().map(String::as_str).collect();
        json(&vantage(&refs))
    };
    common::assert_valid(&common::sarif_validator(), &run("sarif"));
    let cbom = run("cbom");
    common::assert_valid(&common::cyclonedx_validator(), &cbom);
    assert!(cbom["components"].as_array().unwrap().len() >= 3);
}

#[test]
fn smtp_starttls_is_negotiated_before_probing_and_certificates_are_read() {
    let port = serve(pem_config("p256.crt", "p256.key"), true);
    let out = vantage(&[
        "probe",
        &format!("smtp://127.0.0.1:{port}"),
        "--timeout-ms",
        "3000",
        "--delay-ms",
        "0",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let r = rules(&json(&out));
    assert!(r.contains(&"tls.group.x25519|x25519".to_string()), "{r:?}");
    assert!(
        r.contains(&"tls.cert.public_key|ecdsa".to_string()),
        "{r:?}"
    );
}

#[test]
fn an_smtp_server_without_starttls_makes_the_run_partial() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { return };
            std::thread::spawn(move || {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let _ = s.write_all(b"220 plain\r\n");
                let mut line = String::new();
                let _ = r.read_line(&mut line);
                let _ = s.write_all(b"250 plain\r\n");
            });
        }
    });
    let out = vantage(&[
        "probe",
        &format!("smtp://127.0.0.1:{port}"),
        "--timeout-ms",
        "1000",
        "--delay-ms",
        "0",
    ]);
    assert_eq!(out.status.code(), Some(3));
    assert!(
        json(&out)["issues"][0]["message"]
            .as_str()
            .unwrap()
            .contains("STARTTLS")
    );
}

#[test]
fn the_allow_list_stops_the_run_before_any_connection() {
    let dir = tempfile::tempdir().unwrap();
    let list = dir.path().join("allow.txt");
    std::fs::write(&list, "# only this\nexample.com\n").unwrap();
    // 127.0.0.1:9 would be refused anyway; the error must be the allow-list one.
    let out = vantage(&[
        "probe",
        "127.0.0.1:9",
        "--allow-file",
        list.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not on the allow list"));
    assert!(out.stdout.is_empty());

    std::fs::write(&list, "127.0.0.1\n").unwrap();
    let port = serve(pem_config("rsa2048.crt", "rsa2048.key"), false);
    let out = vantage(&[
        "probe",
        &format!("127.0.0.1:{port}"),
        "--allow-file",
        list.to_str().unwrap(),
        "--timeout-ms",
        "3000",
        "--delay-ms",
        "0",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    std::fs::write(&list, "").unwrap();
    assert_eq!(
        vantage(&["probe", "x.example", "--allow-file", list.to_str().unwrap()])
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        vantage(&["probe", "x.example", "--allow-file", "/no/such/file"])
            .status
            .code(),
        Some(1)
    );
}
