//! CycloneDX 1.6 CBOM output: one `cryptographic-asset` component per distinct
//! algorithm configuration, with every place it was found as an occurrence.
//!
//! Deterministic: no serial number or timestamp. Unresolved parameters and
//! unclear directions (sign vs verify) are omitted, never guessed.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::detector::ScanReport;
use crate::finding::{Algorithm, Finding, Param, QuantumExposure, Usage};
use crate::policy;
use crate::registry::Registry;

/// CycloneDX `primitive`, from what the algorithm is and what it is used for.
fn primitive(algorithm: &Algorithm, usage: Usage) -> &'static str {
    match algorithm {
        Algorithm::Aes | Algorithm::Des | Algorithm::TripleDes => "block-cipher",
        Algorithm::ChaCha20 | Algorithm::Rc4 => "stream-cipher",
        Algorithm::Md5 | Algorithm::Sha1 | Algorithm::Sha2 | Algorithm::Sha3 => "hash",
        Algorithm::Hmac => "mac",
        Algorithm::MlKem => "kem",
        Algorithm::MlDsa
        | Algorithm::SlhDsa
        | Algorithm::Ed25519
        | Algorithm::Ecdsa
        | Algorithm::Dsa => "signature",
        Algorithm::X25519 | Algorithm::Ecdh | Algorithm::Dh => "key-agree",
        Algorithm::Hybrid(_) => "combiner",
        // RSA does both jobs; only the usage says which. RSA key exchange is key
        // transport (public-key encryption), not key agreement.
        Algorithm::Rsa => match usage {
            Usage::Signature => "signature",
            Usage::Encryption | Usage::KeyExchange => "pke",
            _ => "unknown",
        },
        _ => "unknown",
    }
}

/// CycloneDX `cryptoFunctions`, only where the usage names exactly one.
fn crypto_function(usage: Usage) -> Option<&'static str> {
    match usage {
        Usage::KeyGeneration => Some("keygen"),
        Usage::Hash => Some("digest"),
        Usage::Mac => Some("tag"),
        Usage::Kdf => Some("keyderive"),
        Usage::Random => Some("generate"),
        // Direction unknown (sign or verify, encrypt or decrypt): say nothing.
        Usage::KeyExchange | Usage::Signature | Usage::Encryption | Usage::Other => None,
    }
}

/// Only values the schema's `mode` enum allows; anything else is `other`.
fn mode(value: &str) -> &'static str {
    match value.to_lowercase().as_str() {
        "cbc" => "cbc",
        "ecb" => "ecb",
        "ccm" => "ccm",
        "gcm" => "gcm",
        "cfb" => "cfb",
        "ofb" => "ofb",
        "ctr" => "ctr",
        _ => "other",
    }
}

/// What makes two findings the same component.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    algorithm: String,
    primitive: &'static str,
    function: Option<&'static str>,
    parameter_set: Option<String>,
    curve: Option<String>,
    /// Lowercase as found; mapped to the schema enum only on output.
    mode: Option<String>,
    nist_level: Option<u8>,
    exposure: QuantumExposure,
}

fn known<T: Clone>(p: &Param<T>) -> Option<T> {
    match p {
        Param::Known(v) => Some(v.clone()),
        Param::Unknown => None,
    }
}

fn key(finding: &Finding, registry: &Registry) -> Key {
    let named = known(&finding.params.parameter_set);
    Key {
        algorithm: finding.algorithm.name(),
        primitive: primitive(&finding.algorithm, finding.usage),
        function: crypto_function(finding.usage),
        // CycloneDX has no key-size field; its convention is the bit length here.
        parameter_set: named.or_else(|| known(&finding.params.key_bits).map(|b| b.to_string())),
        curve: known(&finding.params.curve),
        mode: known(&finding.params.mode).map(|m| m.to_lowercase()),
        nist_level: policy::nist_quantum_level(registry, finding),
        exposure: finding.exposure,
    }
}

/// Stable across refactors: hashes explicit, length-delimited fields, never Debug output.
fn bom_ref(key: &Key) -> String {
    let exposure = serde_json::to_value(key.exposure).expect("exposure serializes");
    let nist = key.nist_level.map(|n| n.to_string());
    let mut h = Sha256::new();
    for part in [
        Some(key.algorithm.as_str()),
        Some(key.primitive),
        key.function,
        key.parameter_set.as_deref(),
        key.curve.as_deref(),
        key.mode.as_deref(),
        nist.as_deref(),
        exposure.as_str(),
    ] {
        // Absent and empty differ: 0 marks absent, len+1 marks present.
        match part {
            None => h.update(0u64.to_le_bytes()),
            Some(p) => {
                h.update((p.len() as u64 + 1).to_le_bytes());
                h.update(p.as_bytes());
            }
        }
    }
    let digest = h.finalize();
    let hex: String = digest[..12].iter().map(|b| format!("{b:02x}")).collect();
    format!("crypto-{hex}")
}

/// Human-readable, not unique: `RSA-2048`, `ECDSA-P-256`, `ML-KEM-768`, `X25519-MLKEM768`.
fn display_name(key: &Key) -> String {
    let algorithm = key
        .algorithm
        .strip_prefix("hybrid:")
        .or_else(|| key.algorithm.strip_prefix("other:"))
        .unwrap_or(&key.algorithm)
        .to_uppercase();
    let mut name = algorithm.clone();
    match &key.parameter_set {
        // Named sets such as ML-KEM-768 already carry the algorithm.
        Some(p) if !p.starts_with(|c: char| c.is_ascii_digit()) => name = p.clone(),
        Some(bits) => name = format!("{algorithm}-{bits}"),
        None => {}
    }
    if let Some(curve) = &key.curve {
        name = format!("{name}-{curve}");
    }
    name
}

fn component(key: &Key, members: &[&Finding], registry: &Registry) -> Value {
    let mut algo = Map::new();
    algo.insert("primitive".into(), json!(key.primitive));
    if let Some(p) = &key.parameter_set {
        algo.insert("parameterSetIdentifier".into(), json!(p));
    }
    if let Some(c) = &key.curve {
        algo.insert("curve".into(), json!(c));
    }
    if let Some(m) = &key.mode {
        algo.insert("mode".into(), json!(mode(m)));
    }
    if let Some(f) = key.function {
        algo.insert("cryptoFunctions".into(), json!([f]));
    }
    if let Some(level) = key.nist_level {
        algo.insert("nistQuantumSecurityLevel".into(), json!(level));
    }
    let mut crypto = Map::new();
    crypto.insert("assetType".into(), json!("algorithm"));
    crypto.insert("algorithmProperties".into(), Value::Object(algo));
    if let Some(oid) = members
        .iter()
        .filter_map(|f| known(&f.params.parameter_set))
        .find_map(|name| registry.parameter_set(&name).and_then(|s| s.oid.clone()))
    {
        crypto.insert("oid".into(), json!(oid));
    }

    let first = members[0];
    let class = policy::classify(registry, &first.algorithm);
    let mut properties = vec![
        json!({ "name": "vantage:quantum-exposure", "value": serde_json::to_value(key.exposure).expect("serializes") }),
        json!({ "name": "vantage:classically-weak", "value": members.iter().any(|f| policy::is_weak(registry, f)).to_string() }),
    ];
    if let Some(m) = key.mode.as_deref().filter(|m| mode(m) == "other") {
        // The schema enum cannot hold it; keep the real mode so components stay distinguishable.
        properties.push(json!({ "name": "vantage:mode", "value": m }));
    }
    if let Some(t) = class.transition {
        properties.push(
            json!({ "name": "vantage:deprecated-after", "value": t.deprecated_after.to_string() }),
        );
        properties.push(
            json!({ "name": "vantage:disallowed-after", "value": t.disallowed_after.to_string() }),
        );
    }

    let occurrences: Vec<Value> = members
        .iter()
        .map(|f| {
            let mut o = json!({
                "location": f.location.path,
                "line": f.location.line,
                "additionalContext": format!("rule {}; confidence {}", f.rule_id,
                    serde_json::to_value(f.confidence).expect("serializes").as_str().unwrap_or("")),
            });
            if let Some(symbol) = &f.symbol {
                o["symbol"] = json!(symbol);
            }
            o
        })
        .collect();

    json!({
        "type": "cryptographic-asset",
        "bom-ref": bom_ref(key),
        "name": display_name(key),
        "cryptoProperties": Value::Object(crypto),
        "properties": properties,
        "evidence": { "occurrences": occurrences },
    })
}

/// Render a report as a CycloneDX 1.6 BOM with a trailing newline.
pub fn render(report: &ScanReport, registry: &Registry) -> String {
    let mut groups: BTreeMap<Key, Vec<&Finding>> = BTreeMap::new();
    // Suppressed findings stay in JSON and SARIF; an inventory lists what is in use.
    for finding in report.findings.iter().filter(|f| f.suppression.is_none()) {
        groups
            .entry(key(finding, registry))
            .or_default()
            .push(finding);
    }
    let components: Vec<Value> = groups
        .iter()
        .map(|(k, members)| component(k, members, registry))
        .collect();

    let mut metadata_properties = vec![
        json!({ "name": "vantage:scan-complete", "value": report.is_complete().to_string() }),
        json!({ "name": "vantage:files-scanned", "value": report.files_scanned.to_string() }),
    ];
    metadata_properties.extend(report.issues.iter().map(|i| {
        json!({ "name": "vantage:skipped-file", "value": format!("{}: {}", i.path, i.message) })
    }));

    let document = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": { "components": [{
                "type": "application",
                "name": env!("CARGO_PKG_NAME"),
                "version": env!("CARGO_PKG_VERSION"),
            }] },
            "properties": metadata_properties,
        },
        "components": components,
    });
    let mut out = serde_json::to_string_pretty(&document).expect("report serializes to JSON");
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Confidence, Location, Params, QuantumExposure};

    fn finding(algo: Algorithm, usage: Usage, bits: Option<u32>, line: u32) -> Finding {
        let mut f = Finding::new(
            "go.test",
            algo,
            usage,
            Params::unknown(),
            Confidence::High,
            Location::new("a.go", line, Some(3)),
        );
        if let Some(b) = bits {
            f.params.key_bits = Param::Known(b);
        }
        f.exposure = QuantumExposure::Vulnerable;
        f
    }

    fn doc(findings: Vec<Finding>) -> Value {
        let r = ScanReport {
            findings,
            issues: vec![],
            files_scanned: 2,
            ..Default::default()
        };
        serde_json::from_str(&render(&r, Registry::embedded())).unwrap()
    }

    #[test]
    fn document_header_is_cyclonedx_1_6_without_timestamp_or_serial() {
        let d = doc(vec![]);
        assert_eq!(d["bomFormat"], "CycloneDX");
        assert_eq!(d["specVersion"], "1.6");
        assert!(d.get("serialNumber").is_none());
        assert!(d["metadata"].get("timestamp").is_none());
        assert_eq!(d["metadata"]["properties"][1]["value"], "2");
    }

    #[test]
    fn identical_configurations_share_one_component_with_all_occurrences() {
        let d = doc(vec![
            finding(Algorithm::Rsa, Usage::Signature, Some(2048), 1),
            finding(Algorithm::Rsa, Usage::Signature, Some(2048), 9),
            finding(Algorithm::Rsa, Usage::Signature, Some(4096), 5),
        ]);
        let comps = d["components"].as_array().unwrap();
        assert_eq!(comps.len(), 2);
        let c2048 = comps.iter().find(|c| c["name"] == "RSA-2048").unwrap();
        assert_eq!(
            c2048["evidence"]["occurrences"].as_array().unwrap().len(),
            2
        );
        assert_eq!(
            c2048["cryptoProperties"]["algorithmProperties"]["primitive"],
            "signature"
        );
        assert_eq!(
            c2048["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
            0
        );
    }

    #[test]
    fn unknown_parameters_and_directions_are_omitted() {
        let d = doc(vec![finding(Algorithm::Ecdsa, Usage::Signature, None, 1)]);
        let algo = &d["components"][0]["cryptoProperties"]["algorithmProperties"];
        assert!(algo.get("parameterSetIdentifier").is_none());
        assert!(algo.get("curve").is_none());
        assert!(algo.get("mode").is_none());
        assert!(algo.get("cryptoFunctions").is_none());
        assert_eq!(d["components"][0]["name"], "ECDSA");
    }

    #[test]
    fn keygen_usage_sets_the_crypto_function() {
        let d = doc(vec![finding(
            Algorithm::Rsa,
            Usage::KeyGeneration,
            Some(2048),
            1,
        )]);
        let algo = &d["components"][0]["cryptoProperties"]["algorithmProperties"];
        assert_eq!(algo["cryptoFunctions"][0], "keygen");
        assert_eq!(algo["primitive"], "unknown");
    }

    #[test]
    fn policy_data_is_carried_as_properties() {
        let d = doc(vec![finding(
            Algorithm::Rsa,
            Usage::Signature,
            Some(2048),
            1,
        )]);
        let props = d["components"][0]["properties"].as_array().unwrap();
        let get = |n: &str| props.iter().find(|p| p["name"] == n).unwrap()["value"].clone();
        assert_eq!(get("vantage:quantum-exposure"), "vulnerable");
        assert_eq!(get("vantage:disallowed-after"), "2035");
    }

    #[test]
    fn unknown_mode_strings_map_to_other() {
        assert_eq!(mode("GCM"), "gcm");
        assert_eq!(mode("xts"), "other");
    }

    #[test]
    fn output_is_deterministic() {
        let f = || vec![finding(Algorithm::Rsa, Usage::Signature, Some(2048), 1)];
        assert_eq!(doc(f()), doc(f()));
    }

    #[test]
    fn rsa_key_exchange_is_public_key_encryption_not_key_agreement() {
        assert_eq!(primitive(&Algorithm::Rsa, Usage::KeyExchange), "pke");
    }

    #[test]
    fn modes_outside_the_schema_enum_stay_distinct_components() {
        let mut xts = finding(Algorithm::Aes, Usage::Encryption, Some(256), 1);
        xts.params.mode = Param::Known("XTS".into());
        let mut siv = finding(Algorithm::Aes, Usage::Encryption, Some(256), 2);
        siv.params.mode = Param::Known("GCM-SIV".into());
        let d = doc(vec![xts, siv]);
        let comps = d["components"].as_array().unwrap();
        assert_eq!(comps.len(), 2);
        assert!(comps.iter().all(|c| {
            c["cryptoProperties"]["algorithmProperties"]["mode"] == "other"
                && c["properties"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|p| p["name"] == "vantage:mode")
        }));
    }

    #[test]
    fn names_include_curve_and_drop_internal_prefixes() {
        let mut p256 = finding(Algorithm::Ecdsa, Usage::Signature, None, 1);
        p256.params.curve = Param::Known("P-256".into());
        let hybrid = finding(
            Algorithm::Hybrid("x25519-mlkem768".into()),
            Usage::KeyExchange,
            None,
            2,
        );
        let d = doc(vec![p256, hybrid]);
        let names: Vec<_> = d["components"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["name"].as_str().unwrap().to_string())
            .collect();
        assert!(names.contains(&"ECDSA-P-256".to_string()), "{names:?}");
        assert!(names.contains(&"X25519-MLKEM768".to_string()), "{names:?}");
    }

    #[test]
    fn bom_ref_is_pinned() {
        // Changing this value re-identifies every component in existing baselines.
        let d = doc(vec![finding(
            Algorithm::Rsa,
            Usage::Signature,
            Some(2048),
            1,
        )]);
        assert_eq!(
            d["components"][0]["bom-ref"],
            "crypto-554ef25d5ab4643da056b5d4"
        );
    }

    #[test]
    fn skipped_files_are_listed_in_metadata() {
        let r = ScanReport {
            findings: vec![],
            issues: vec![crate::detector::ScanIssue {
                path: "big.go".into(),
                message: "too large".into(),
            }],
            files_scanned: 0,
            ..Default::default()
        };
        let d: Value = serde_json::from_str(&render(&r, Registry::embedded())).unwrap();
        let props = d["metadata"]["properties"].as_array().unwrap();
        assert!(
            props
                .iter()
                .any(|p| p["name"] == "vantage:skipped-file" && p["value"] == "big.go: too large")
        );
    }
}
