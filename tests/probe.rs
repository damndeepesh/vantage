//! End-to-end tests of `vantage probe` against loopback fake servers.

mod common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output};

use serde_json::Value;

fn vantage(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vantage"))
        .args(args)
        .output()
        .expect("binary runs")
}

fn list(items: &[&str]) -> Vec<u8> {
    let text = items.join(",");
    let mut v = u32::try_from(text.len()).unwrap().to_be_bytes().to_vec();
    v.extend_from_slice(text.as_bytes());
    v
}

/// An SSH server banner followed by a KEXINIT packet.
fn ssh_bytes(kex: &[&str], hostkeys: &[&str]) -> Vec<u8> {
    let mut payload = vec![20];
    payload.extend_from_slice(&[0; 16]);
    for l in [
        kex,
        hostkeys,
        &["aes128-ctr"][..],
        &["aes128-ctr"],
        &["hmac-sha2-256"],
        &["hmac-sha2-256"],
        &["none"],
        &["none"],
        &[],
        &[],
    ] {
        payload.extend(list(l));
    }
    payload.extend_from_slice(&[0; 5]);
    let padding = 8 - (payload.len() + 5) % 8;
    let mut packet = vec![u8::try_from(padding).unwrap()];
    packet.extend_from_slice(&payload);
    packet.extend(std::iter::repeat_n(0u8, padding));
    let mut out = b"SSH-2.0-FakeSSH\r\n".to_vec();
    out.extend_from_slice(&u32::try_from(packet.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&packet);
    out
}

/// Serve `reply` to every connection until the process ends.
fn serve(reply: Vec<u8>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { return };
            let reply = reply.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let _ = s.write_all(&reply);
            });
        }
    });
    port
}

fn json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).expect("stdout is JSON")
}

#[test]
fn an_ssh_server_is_inventoried_with_its_post_quantum_kex() {
    let port = serve(ssh_bytes(
        &[
            "mlkem768x25519-sha256",
            "curve25519-sha256",
            "ecdh-sha2-nistp256",
        ],
        &["ssh-ed25519", "ssh-rsa"],
    ));
    let target = format!("ssh://127.0.0.1:{port}");
    let out = vantage(&["probe", &target, "--delay-ms", "0"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc = json(&out);
    let find = |rule: &str| {
        doc["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["rule_id"] == rule)
            .unwrap_or_else(|| panic!("{rule} missing"))
            .clone()
    };
    assert_eq!(
        find("ssh.kex.mlkem768x25519-sha256")["exposure"],
        "resistant"
    );
    assert_eq!(find("ssh.kex.ecdh-sha2-nistp256")["exposure"], "vulnerable");
    assert_eq!(find("ssh.hostkey.ssh-rsa")["location"]["path"], target);
    assert_eq!(doc["files_scanned"], 1);
}

#[test]
fn an_unreachable_target_makes_the_run_partial() {
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let out = vantage(&[
        "probe",
        &format!("ssh://127.0.0.1:{closed}"),
        "--timeout-ms",
        "500",
    ]);
    assert_eq!(out.status.code(), Some(3));
    let doc = json(&out);
    assert_eq!(doc["complete"], false);
    assert!(
        doc["issues"][0]["message"]
            .as_str()
            .unwrap()
            .contains("unreachable")
    );
}

#[test]
fn a_non_ssh_server_on_an_ssh_target_is_reported_not_trusted() {
    let port = serve(b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec());
    let out = vantage(&[
        "probe",
        &format!("ssh://127.0.0.1:{port}"),
        "--timeout-ms",
        "500",
    ]);
    assert_eq!(out.status.code(), Some(3));
    assert!(json(&out)["findings"].as_array().unwrap().is_empty());
}

#[test]
fn a_tls_server_that_only_sends_alerts_yields_no_findings() {
    let port = serve(vec![0x15, 3, 3, 0, 2, 2, 40]);
    let out = vantage(&[
        "probe",
        &format!("127.0.0.1:{port}"),
        "--timeout-ms",
        "500",
        "--delay-ms",
        "0",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(json(&out)["findings"].as_array().unwrap().is_empty());
}

#[test]
fn bad_targets_and_too_many_targets_are_errors() {
    assert_eq!(
        vantage(&["probe", "http://example.com"]).status.code(),
        Some(1)
    );
    assert_eq!(vantage(&["probe", "host:0"]).status.code(), Some(1));
    let many: Vec<String> = (0..65).map(|i| format!("h{i}.invalid")).collect();
    let mut args = vec!["probe"];
    args.extend(many.iter().map(String::as_str));
    assert_eq!(vantage(&args).status.code(), Some(1));
    assert_eq!(vantage(&["probe"]).status.code(), Some(2));
}

#[test]
fn probe_results_work_with_baseline_fail_on_and_sarif() {
    let port = serve(ssh_bytes(&["curve25519-sha256"], &["ssh-ed25519"]));
    let target = format!("ssh://127.0.0.1:{port}");
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base.json");
    let b = base.to_str().unwrap();
    assert_eq!(
        vantage(&["probe", &target, "--baseline-write", b])
            .status
            .code(),
        Some(0)
    );
    let out = vantage(&["probe", &target, "--baseline", b, "--fail-on", "any"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json(&out)["diff"]["new"], 0);

    // A different server on the same port number is a different symbol only by host:port,
    // so compare against an empty baseline to see the failure path.
    let empty = dir.path().join("empty.json");
    std::fs::write(&empty, r#"{"version":1,"entries":[]}"#).unwrap();
    let out = vantage(&[
        "probe",
        &target,
        "--baseline",
        empty.to_str().unwrap(),
        "--fail-on",
        "vulnerable",
    ]);
    assert_eq!(out.status.code(), Some(4));

    let out = vantage(&["probe", &target, "--format", "sarif"]);
    let sarif = json(&out);
    common::assert_valid(&common::sarif_validator(), &sarif);
    let out = vantage(&["probe", &target, "--format", "cbom"]);
    let cbom = json(&out);
    common::assert_valid(&common::cyclonedx_validator(), &cbom);
    assert!(!cbom["components"].as_array().unwrap().is_empty());
}
