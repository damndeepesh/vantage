//! A minimal Model Context Protocol server over stdio (`vantage mcp`).
//!
//! It is a thin wrapper: every tool runs the same code as the CLI and returns its JSON, so an
//! agent gets the deterministic inventory instead of guessing from source. Two guards matter
//! because the caller is a model: scans are confined to a root directory, and `probe` (which
//! opens network connections) exists only when the operator supplied an allow-list.

use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};

use clap::Parser;
use serde_json::{Value, json};

use crate::cli::{Cli, run};

const SUPPORTED: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_REQUEST_BYTES: u64 = 1 << 20;
/// Findings returned per call: enough to act on, small enough for a model's context.
const MAX_FINDINGS: usize = 200;

pub struct Config {
    /// Scans may only read below this directory.
    pub root: PathBuf,
    /// Allow-list file for the probe tool; `None` hides the tool entirely.
    pub allow_file: Option<PathBuf>,
}

fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn tools(config: &Config) -> Value {
    let mut list = vec![json!({
        "name": "vantage_scan",
        "description": "Inventory quantum-vulnerable cryptography in Go source under the project root. \
            Returns findings with algorithm, parameters (or \"unknown\"), location, exposure and a stable fingerprint. \
            Metadata only: no source code or key material is returned. Set baseline to see only new findings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "File or directory, relative to the project root. Default: the root."},
                "baseline": {"type": "string", "description": "Baseline file (relative to the root) to compare against."},
                "fail_on": {"type": "string", "enum": ["vulnerable", "any"], "description": "With a baseline: report exit code 4 when new findings match."}
            },
            "additionalProperties": false
        },
        "annotations": {"readOnlyHint": true, "openWorldHint": false}
    })];
    if config.allow_file.is_some() {
        list.push(json!({
            "name": "vantage_probe",
            "description": "Inspect live TLS/SSH/SMTP/IMAP endpoints (protocol versions, key-exchange groups incl. post-quantum, cipher suites, certificate chain). \
                Only hosts on the operator's allow-list can be probed.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "targets": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 16,
                        "description": "host[:port], tls://, ssh://, smtp:// or imap:// endpoints."}
                },
                "required": ["targets"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": true}
        }));
    }
    json!(list)
}

/// Resolve `requested` under the root, refusing anything that escapes it (`..`, symlinks).
fn confine(root: &Path, requested: &str) -> Result<PathBuf, String> {
    let root = root
        .canonicalize()
        .map_err(|e| format!("project root unavailable: {e}"))?;
    let joined = root.join(requested);
    let resolved = joined
        .canonicalize()
        .map_err(|_| format!("path not found: {requested}"))?;
    if resolved.starts_with(&root) {
        Ok(resolved)
    } else {
        Err(format!("{requested} is outside the project root"))
    }
}

/// Run the CLI in-process with `args`, returning (exit code, stdout, stderr).
fn run_cli(args: &[String]) -> Result<(i32, String, String), String> {
    let cli =
        Cli::try_parse_from(std::iter::once("vantage".to_string()).chain(args.iter().cloned()))
            .map_err(|e| e.to_string())?;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(cli, &mut out, &mut err);
    Ok((
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    ))
}

/// Cap the findings, and add counts so a truncated answer still says what it left out.
fn shape(stdout: &str) -> Value {
    let Ok(mut doc) = serde_json::from_str::<Value>(stdout) else {
        return json!({"raw": stdout});
    };
    let total = doc["findings"].as_array().map_or(0, Vec::len);
    let mut by_exposure = serde_json::Map::new();
    if let Some(findings) = doc["findings"].as_array() {
        for f in findings {
            let key = f["exposure"].as_str().unwrap_or("unknown").to_string();
            let n = by_exposure.get(&key).and_then(Value::as_u64).unwrap_or(0);
            by_exposure.insert(key, json!(n + 1));
        }
    }
    if let Some(findings) = doc["findings"].as_array_mut() {
        findings.truncate(MAX_FINDINGS);
    }
    doc["counts"] = json!({"findings": total, "by_exposure": by_exposure});
    if total > MAX_FINDINGS {
        doc["truncated"] = json!({"returned": MAX_FINDINGS, "total": total,
            "hint": "scan a narrower path or use a baseline to see only new findings"});
    }
    doc
}

fn string_arg<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(format!("{key} must be a string")),
    }
}

fn call(config: &Config, name: &str, args: &Value) -> Result<Value, String> {
    let cli_args: Vec<String> = match name {
        "vantage_scan" => {
            let path = confine(&config.root, string_arg(args, "path")?.unwrap_or("."))?;
            let mut a = vec!["scan".into(), path.to_string_lossy().into_owned()];
            if let Some(b) = string_arg(args, "baseline")? {
                a.extend([
                    "--baseline".into(),
                    confine(&config.root, b)?.to_string_lossy().into_owned(),
                ]);
            }
            match string_arg(args, "fail_on")? {
                Some(f @ ("vulnerable" | "any")) => a.extend(["--fail-on".into(), f.into()]),
                Some(other) => {
                    return Err(format!("fail_on must be vulnerable or any, got {other}"));
                }
                None => {}
            }
            a
        }
        "vantage_probe" => {
            let allow = config
                .allow_file
                .as_ref()
                .ok_or("probing is disabled: the server was started without --allow-file")?;
            let targets = args
                .get("targets")
                .and_then(Value::as_array)
                .filter(|t| !t.is_empty() && t.len() <= 16)
                .ok_or("targets must be an array of 1 to 16 strings")?;
            let mut a = vec!["probe".into()];
            for t in targets {
                let t = t.as_str().ok_or("targets must be strings")?;
                if t.starts_with('-') {
                    return Err(format!("invalid target: {t}"));
                }
                a.push(t.to_string());
            }
            a.extend(["--allow-file".into(), allow.to_string_lossy().into_owned()]);
            a
        }
        other => return Err(format!("unknown tool: {other}")),
    };
    let (code, stdout, stderr) = run_cli(&cli_args)?;
    // 0 clean, 3 incomplete scan and 4 gate failed all carry a report; anything else did not run.
    if matches!(code, 0 | 3 | 4) {
        let mut doc = shape(&stdout);
        doc["exit_code"] = json!(code);
        Ok(doc)
    } else {
        Err(format!("vantage exited {code}: {}", stderr.trim()))
    }
}

fn handle(config: &Config, request: &Value) -> Option<Value> {
    let id = request.get("id")?; // notifications carry no id and get no reply
    let method = request["method"].as_str().unwrap_or("");
    let result = match method {
        "initialize" => {
            let asked = request["params"]["protocolVersion"].as_str().unwrap_or("");
            let version = SUPPORTED
                .iter()
                .find(|v| **v == asked)
                .unwrap_or(&SUPPORTED[0]);
            json!({
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "vantage", "version": env!("CARGO_PKG_VERSION")},
                "instructions": "Inventories quantum-vulnerable cryptography. Findings are evidence, not a verdict that code is safe: \
                    unknown parameters are reported as unknown."
            })
        }
        "ping" => json!({}),
        "tools/list" => json!({"tools": tools(config)}),
        "tools/call" => {
            let params = &request["params"];
            let Some(name) = params["name"].as_str() else {
                return Some(error(id, -32602, "tools/call needs a tool name"));
            };
            let empty = json!({});
            let args = params.get("arguments").unwrap_or(&empty);
            let (text, is_error) = match call(config, name, args) {
                Ok(doc) => (doc.to_string(), false),
                Err(message) => (message, true),
            };
            json!({"content": [{"type": "text", "text": text}], "isError": is_error})
        }
        _ => return Some(error(id, -32601, "method not found")),
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

/// Serve newline-delimited JSON-RPC until the input closes.
pub fn serve(
    config: &Config,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> std::io::Result<()> {
    loop {
        let mut line = String::new();
        let n = (&mut *input)
            .take(MAX_REQUEST_BYTES + 1)
            .read_line(&mut line)?;
        if n == 0 {
            return Ok(());
        }
        if n as u64 > MAX_REQUEST_BYTES {
            let reply = error(&Value::Null, -32600, "request too large");
            writeln!(output, "{reply}")?;
            return output.flush(); // the stream is out of step; stop rather than guess
        }
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(request) => handle(config, &request),
            Err(_) => Some(error(&Value::Null, -32700, "parse error")),
        };
        if let Some(reply) = reply {
            writeln!(output, "{reply}")?;
            output.flush()?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn many_findings_are_capped_and_the_cut_is_reported() {
        let findings: Vec<Value> = (0..250)
            .map(|_| json!({"exposure": "vulnerable"}))
            .collect();
        let doc = shape(&json!({"findings": findings}).to_string());
        assert_eq!(doc["findings"].as_array().unwrap().len(), MAX_FINDINGS);
        assert_eq!(doc["counts"]["findings"], 250);
        assert_eq!(doc["truncated"]["total"], 250);
        let small = shape(&json!({"findings": [{"exposure": "resistant"}]}).to_string());
        assert!(small.get("truncated").is_none());
        assert_eq!(small["counts"]["by_exposure"]["resistant"], 1);
    }
}
