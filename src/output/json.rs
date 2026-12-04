//! Plain JSON output. Versioned schema; deterministic for the same report.

use serde::Serialize;

use crate::detector::{ScanIssue, ScanReport};
use crate::finding::Finding;
use crate::policy;
use crate::registry::{Registry, Transition};

/// Bumped when the JSON shape changes incompatibly.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Serialize)]
struct Tool<'a> {
    name: &'a str,
    version: &'a str,
}

#[derive(Serialize)]
struct FindingView<'a> {
    #[serde(flatten)]
    finding: &'a Finding,
    fingerprint: String,
    nist_quantum_level: Option<u8>,
    classically_weak: bool,
    transition: Option<Transition>,
}

#[derive(Serialize)]
struct Document<'a> {
    schema_version: u32,
    tool: Tool<'a>,
    complete: bool,
    files_scanned: usize,
    findings: Vec<FindingView<'a>>,
    issues: &'a [ScanIssue],
    #[serde(skip_serializing_if = "Option::is_none")]
    diff: Option<&'a crate::baseline::DiffSummary>,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    notes: &'a [String],
}

/// Render a report as pretty JSON with a trailing newline.
pub fn render(report: &ScanReport, registry: &Registry) -> String {
    let findings = report
        .findings
        .iter()
        .map(|finding| {
            let class = policy::classify(registry, &finding.algorithm);
            FindingView {
                finding,
                fingerprint: finding.fingerprint(),
                nist_quantum_level: policy::nist_quantum_level(registry, finding),
                classically_weak: crate::policy::is_weak(registry, finding),
                transition: class.transition,
            }
        })
        .collect();
    let document = Document {
        schema_version: SCHEMA_VERSION,
        tool: Tool {
            name: env!("CARGO_PKG_NAME"),
            version: env!("CARGO_PKG_VERSION"),
        },
        complete: report.is_complete(),
        files_scanned: report.files_scanned,
        findings,
        issues: &report.issues,
        diff: report.diff.as_ref(),
        notes: &report.notes,
    };
    let mut out = serde_json::to_string_pretty(&document).expect("report serializes to JSON");
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Algorithm, Confidence, Location, Param, Params, QuantumExposure, Usage};

    fn report() -> ScanReport {
        let mut f = Finding::new(
            "go.rsa.keygen",
            Algorithm::Rsa,
            Usage::Signature,
            Params::unknown(),
            Confidence::High,
            Location::new("auth/token.go", 42, None),
        );
        f.params.key_bits = Param::Known(2048);
        f.exposure = QuantumExposure::Vulnerable;
        ScanReport {
            findings: vec![f],
            issues: vec![],
            files_scanned: 1,
            ..Default::default()
        }
    }

    fn parsed() -> serde_json::Value {
        serde_json::from_str(&render(&report(), Registry::embedded())).unwrap()
    }

    #[test]
    fn document_has_schema_version_tool_and_completeness() {
        let doc = parsed();
        assert_eq!(doc["schema_version"], 1);
        assert_eq!(doc["tool"]["name"], "vantage-crypto");
        assert_eq!(doc["complete"], true);
        assert_eq!(doc["files_scanned"], 1);
    }

    #[test]
    fn finding_includes_policy_fields_and_fingerprint() {
        let doc = parsed();
        let f = &doc["findings"][0];
        assert_eq!(f["algorithm"], "rsa");
        assert_eq!(f["params"]["key_bits"], 2048);
        assert_eq!(f["params"]["curve"], "unknown");
        assert_eq!(f["exposure"], "vulnerable");
        assert_eq!(f["nist_quantum_level"], 0);
        assert_eq!(f["classically_weak"], false);
        assert_eq!(f["transition"]["disallowed_after"], 2035);
        assert_eq!(f["fingerprint"].as_str().unwrap().len(), 32);
    }

    #[test]
    fn issues_make_the_document_incomplete() {
        let mut r = report();
        r.issues.push(ScanIssue {
            path: "x.go".into(),
            message: "skipped".into(),
        });
        let doc: serde_json::Value =
            serde_json::from_str(&render(&r, Registry::embedded())).unwrap();
        assert_eq!(doc["complete"], false);
        assert_eq!(doc["issues"][0]["path"], "x.go");
    }

    #[test]
    fn output_is_byte_for_byte_deterministic_and_newline_terminated() {
        let a = render(&report(), Registry::embedded());
        let b = render(&report(), Registry::embedded());
        assert_eq!(a, b);
        assert!(a.ends_with("}\n"));
    }
}
