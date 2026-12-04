//! SARIF 2.1.0 output for code-scanning upload (GitHub limits: 5,000 results, 10 MB gzip).

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::detector::ScanReport;
use crate::finding::{Confidence, Finding, QuantumExposure};
use crate::policy;
use crate::registry::Registry;

const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
/// GitHub shows only the top 5,000 results of an upload; keep the output within that.
pub const MAX_RESULTS: usize = 5000;

/// `error` for classically broken primitives, `warning` for quantum-vulnerable ones, else `note`.
fn level(finding: &Finding, classically_weak: bool) -> &'static str {
    if classically_weak {
        "error"
    } else if finding.exposure == QuantumExposure::Vulnerable {
        "warning"
    } else {
        "note"
    }
}

fn exposure_text(e: QuantumExposure) -> &'static str {
    match e {
        QuantumExposure::Vulnerable => "quantum-vulnerable",
        QuantumExposure::Resistant => "quantum-resistant",
        QuantumExposure::Unknown => "not classified",
    }
}

fn message(finding: &Finding) -> String {
    let params = serde_json::to_value(&finding.params).expect("params serialize");
    format!(
        "{} ({}) use is {}; key_bits={}, curve={}, mode={}, parameter_set={}. Detector confidence: {}.",
        finding.algorithm.name(),
        serde_json::to_value(finding.usage)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default(),
        exposure_text(finding.exposure),
        params["key_bits"],
        params["curve"],
        params["mode"],
        params["parameter_set"],
        match finding.confidence {
            Confidence::High => "high",
            Confidence::Medium => "medium",
            Confidence::Low => "low",
        },
    )
}

fn region(finding: &Finding) -> Value {
    let loc = &finding.location;
    match loc.column {
        Some(col) => json!({ "startLine": loc.line, "startColumn": col }),
        None => json!({ "startLine": loc.line }),
    }
}

/// Render a report as SARIF 2.1.0 with a trailing newline. Findings beyond
/// [`MAX_RESULTS`] are dropped and the run is marked unsuccessful with a notification.
pub fn render(report: &ScanReport, registry: &Registry) -> String {
    let truncated = report.findings.len() > MAX_RESULTS;
    let mut rules: BTreeMap<&str, Value> = BTreeMap::new();
    let mut results = Vec::new();
    for finding in report.findings.iter().take(MAX_RESULTS) {
        let class = policy::classify(registry, &finding.algorithm);
        rules.entry(&finding.rule_id).or_insert_with(|| {
            json!({
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": { "text": format!("Cryptographic use: {}", finding.rule_id) },
            })
        });
        let mut result = json!({
            "ruleId": finding.rule_id,
            "level": level(finding, crate::policy::is_weak(registry, finding)),
            "message": { "text": message(finding) },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": finding.location.path },
                    "region": region(finding),
                }
            }],
            "partialFingerprints": { "vantage/v1": finding.fingerprint() },
        });
        if let Some(t) = class.transition {
            result["properties"] = json!({
                "deprecatedAfter": t.deprecated_after,
                "disallowedAfter": t.disallowed_after,
            });
        }
        if let Some(s) = &finding.suppression {
            // SARIF 2.1.0 3.35: inSource for a comment, external for a config file.
            let kind = if s.source == "inline" {
                "inSource"
            } else {
                "external"
            };
            result["suppressions"] = json!([{
                "kind": kind,
                "status": "accepted",
                "justification": s.reason,
            }]);
        }
        results.push(result);
    }

    let mut notifications: Vec<Value> = report
        .issues
        .iter()
        .map(|i| {
            json!({
                "level": "warning",
                "message": { "text": i.message },
                "locations": [{ "physicalLocation": { "artifactLocation": { "uri": i.path } } }],
            })
        })
        .collect();
    if truncated {
        notifications.push(json!({
            "level": "warning",
            "message": { "text": format!(
                "{} findings found; only the first {MAX_RESULTS} are included (GitHub shows at most {MAX_RESULTS}).",
                report.findings.len()
            ) },
        }));
    }

    let document = json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": env!("CARGO_PKG_NAME"),
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": env!("CARGO_PKG_REPOSITORY"),
                "rules": rules.into_values().collect::<Vec<_>>(),
            } },
            "invocations": [{
                "executionSuccessful": report.is_complete() && !truncated,
                "toolExecutionNotifications": notifications,
            }],
            "results": results,
        }],
    });
    let mut out = serde_json::to_string_pretty(&document).expect("report serializes to JSON");
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detector::ScanIssue;
    use crate::finding::{Algorithm, Location, Param, Params, Usage};

    fn finding(rule: &str, algo: Algorithm, line: u32) -> Finding {
        let mut f = Finding::new(
            rule,
            algo,
            Usage::Signature,
            Params::unknown(),
            Confidence::High,
            Location::new("auth/token.go", line, Some(7)),
        );
        f.params.key_bits = Param::Known(2048);
        f.exposure = QuantumExposure::Vulnerable;
        f
    }

    fn report(findings: Vec<Finding>) -> ScanReport {
        ScanReport {
            findings,
            issues: vec![],
            files_scanned: 1,
            ..Default::default()
        }
    }

    fn parsed(r: &ScanReport) -> Value {
        serde_json::from_str(&render(r, Registry::embedded())).unwrap()
    }

    #[test]
    fn document_is_sarif_2_1_0_with_one_run() {
        let doc = parsed(&report(vec![]));
        assert_eq!(doc["version"], "2.1.0");
        assert_eq!(doc["$schema"], SCHEMA);
        assert_eq!(doc["runs"].as_array().unwrap().len(), 1);
        assert_eq!(doc["runs"][0]["tool"]["driver"]["name"], "vantage-crypto");
        assert_eq!(
            doc["runs"][0]["invocations"][0]["executionSuccessful"],
            true
        );
    }

    #[test]
    fn result_has_location_fingerprint_and_policy_properties() {
        let f = finding("go.rsa.keygen", Algorithm::Rsa, 42);
        let fp = f.fingerprint();
        let doc = parsed(&report(vec![f]));
        let r = &doc["runs"][0]["results"][0];
        assert_eq!(r["ruleId"], "go.rsa.keygen");
        assert_eq!(r["level"], "warning");
        let loc = &r["locations"][0]["physicalLocation"];
        assert_eq!(loc["artifactLocation"]["uri"], "auth/token.go");
        assert_eq!(loc["region"]["startLine"], 42);
        assert_eq!(loc["region"]["startColumn"], 7);
        assert_eq!(r["partialFingerprints"]["vantage/v1"], fp);
        assert_eq!(r["properties"]["disallowedAfter"], 2035);
        assert!(
            r["message"]["text"]
                .as_str()
                .unwrap()
                .contains("key_bits=2048")
        );
        assert!(
            r["message"]["text"]
                .as_str()
                .unwrap()
                .contains("curve=\"unknown\"")
        );
    }

    #[test]
    fn rules_are_deduplicated_and_sorted() {
        let doc = parsed(&report(vec![
            finding("go.rsa.keygen", Algorithm::Rsa, 1),
            finding("go.ecdsa.sign", Algorithm::Ecdsa, 2),
            finding("go.rsa.keygen", Algorithm::Rsa, 3),
        ]));
        let rules = doc["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap();
        let ids: Vec<_> = rules.iter().map(|r| r["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["go.ecdsa.sign", "go.rsa.keygen"]);
    }

    #[test]
    fn skipped_files_become_notifications_and_mark_run_unsuccessful() {
        let mut r = report(vec![]);
        r.issues.push(ScanIssue {
            path: "big.go".into(),
            message: "skipped: too large".into(),
        });
        let doc = parsed(&r);
        let inv = &doc["runs"][0]["invocations"][0];
        assert_eq!(inv["executionSuccessful"], false);
        assert_eq!(
            inv["toolExecutionNotifications"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
                ["uri"],
            "big.go"
        );
    }

    #[test]
    fn results_are_capped_at_github_limit_with_a_notification() {
        let many = (0..MAX_RESULTS as u32 + 3)
            .map(|i| finding("go.rsa.keygen", Algorithm::Rsa, i + 1))
            .collect();
        let doc = parsed(&report(many));
        assert_eq!(
            doc["runs"][0]["results"].as_array().unwrap().len(),
            MAX_RESULTS
        );
        assert_eq!(
            doc["runs"][0]["invocations"][0]["executionSuccessful"],
            false
        );
        let note =
            doc["runs"][0]["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"]
                .as_str()
                .unwrap();
        assert!(note.contains("5003"));
    }

    #[test]
    fn output_is_deterministic() {
        let r = report(vec![finding("go.rsa.keygen", Algorithm::Rsa, 1)]);
        assert_eq!(
            render(&r, Registry::embedded()),
            render(&r, Registry::embedded())
        );
    }
}
