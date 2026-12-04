//! The MCP server end to end: real process, JSON-RPC over stdio.

use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

/// Send each request as one line, close stdin, and return the replies in order.
fn session(args: &[&str], requests: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vantage"))
        .arg("mcp")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for r in requests {
        writeln!(stdin, "{r}").unwrap();
    }
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn call(id: u64, name: &str, arguments: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":arguments}})
}

fn text(reply: &Value) -> (bool, String) {
    (
        reply["result"]["isError"].as_bool().unwrap(),
        reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string(),
    )
}

fn fixtures() -> String {
    format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn it_negotiates_a_version_and_lists_only_the_scan_tool_by_default() {
    let r = session(
        &["--root", &fixtures()],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":3,"method":"ping"}),
        ],
    );
    assert_eq!(r.len(), 3, "a notification must not get a reply");
    assert_eq!(r[0]["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(r[0]["result"]["serverInfo"]["name"], "vantage");
    let names: Vec<_> = r[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["vantage_scan"]);
    assert_eq!(r[2]["result"], json!({}));
}

#[test]
fn an_unknown_client_version_gets_ours() {
    let r = session(
        &[],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}),
        ],
    );
    assert_eq!(r[0]["result"]["protocolVersion"], "2025-06-18");
}

#[test]
fn scanning_returns_findings_with_counts_and_no_source() {
    let r = session(
        &["--root", &fixtures()],
        &[call(1, "vantage_scan", json!({"path": "go"}))],
    );
    let (is_error, body) = text(&r[0]);
    assert!(!is_error, "{body}");
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["exit_code"], 0);
    assert!(doc["counts"]["findings"].as_u64().unwrap() > 0);
    assert!(doc["counts"]["by_exposure"]["vulnerable"].as_u64().unwrap() > 0);
    assert!(doc["findings"][0]["fingerprint"].is_string());
    // Metadata only: no source text field is ever present.
    assert!(!body.contains("\"source\"") && !body.contains("\"snippet\""));
}

#[test]
fn a_baseline_turns_the_scan_into_a_gate() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("a.go"),
        "package a\nimport \"crypto/md5\"\nvar _ = md5.New()\n",
    )
    .unwrap();
    let root = dir.path().to_str().unwrap();
    let base = dir.path().join("base.json");
    let ok = Command::new(env!("CARGO_BIN_EXE_vantage"))
        .args(["scan", root, "--baseline-write", base.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ok.status.success());
    std::fs::write(
        dir.path().join("b.go"),
        "package a\nimport \"crypto/rsa\"\nvar _ = rsa.GenerateKey\n",
    )
    .unwrap();
    let r = session(
        &["--root", root],
        &[call(
            1,
            "vantage_scan",
            json!({"baseline": "base.json", "fail_on": "vulnerable"}),
        )],
    );
    let (is_error, body) = text(&r[0]);
    assert!(!is_error, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["exit_code"],
        4
    );
}

#[test]
fn paths_cannot_escape_the_root() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("proj");
    std::fs::create_dir(&root).unwrap();
    std::os::unix::fs::symlink(fixtures(), root.join("link")).unwrap();
    let r = session(
        &["--root", root.to_str().unwrap()],
        &[
            call(1, "vantage_scan", json!({"path": ".."})),
            call(2, "vantage_scan", json!({"path": "/etc"})),
            call(3, "vantage_scan", json!({"path": "link"})),
            call(
                4,
                "vantage_scan",
                json!({"path": ".", "baseline": "../x.json"}),
            ),
            call(5, "vantage_scan", json!({"path": 7})),
            call(6, "vantage_scan", json!({"fail_on": "everything"})),
        ],
    );
    for reply in &r {
        let (is_error, body) = text(reply);
        assert!(is_error, "{body}");
    }
    assert!(text(&r[0]).1.contains("outside"));
    assert!(text(&r[2]).1.contains("outside"));
}

#[test]
fn probing_needs_an_allow_list_and_respects_it() {
    // Not exposed and not callable without --allow-file.
    let r = session(
        &[],
        &[call(
            1,
            "vantage_probe",
            json!({"targets": ["127.0.0.1:9"]}),
        )],
    );
    assert!(text(&r[0]).0);

    let dir = tempfile::tempdir().unwrap();
    let list = dir.path().join("allow.txt");
    std::fs::write(&list, "example.com\n").unwrap();
    let a = list.to_str().unwrap();
    let r = session(
        &["--allow-file", a],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
            call(2, "vantage_probe", json!({"targets": ["127.0.0.1:9"]})),
            call(3, "vantage_probe", json!({"targets": ["--help"]})),
            call(4, "vantage_probe", json!({"targets": []})),
        ],
    );
    assert_eq!(r[0]["result"]["tools"].as_array().unwrap().len(), 2);
    let (is_error, body) = text(&r[1]);
    assert!(is_error && body.contains("not on the allow list"), "{body}");
    assert!(text(&r[2]).0 && text(&r[3]).0);
}

#[test]
fn protocol_errors_are_answered_not_fatal() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vantage"))
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "this is not json").unwrap();
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":9,"method":"resources/list"})
    )
    .unwrap();
    writeln!(stdin, "{}", call(10, "no_such_tool", json!({}))).unwrap();
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{}})
    )
    .unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    let r: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(r[0]["error"]["code"], -32700);
    assert_eq!(r[1]["error"]["code"], -32601);
    assert!(text(&r[2]).0);
    assert_eq!(r[3]["error"]["code"], -32602);
}

#[test]
fn an_oversized_request_ends_the_session_with_an_error() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vantage"))
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let _ = stdin.write_all(&vec![b'a'; (1 << 20) + 10]);
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    let reply: Value = serde_json::from_str(
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(reply["error"]["code"], -32600);
}
