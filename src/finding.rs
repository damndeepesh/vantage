//! The normalized finding every detector emits and every writer consumes.
//!
//! Invariants: unresolved parameters are [`Param::Unknown`], never guessed;
//! no source text is stored (only a hash of the normalized evidence).

use std::cmp::Ordering;

use serde::{Deserialize, Serialize, Serializer};
use sha2::{Digest, Sha256};

/// A parameter that is either resolved or explicitly unknown.
///
/// Serializes as the value, or the string `"unknown"`. There is deliberately
/// no `Default` and no `From<Option<T>>`: unknowns must be written down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Param<T> {
    Known(T),
    Unknown,
}

impl<T: Serialize> Serialize for Param<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Param::Known(v) => v.serialize(s),
            Param::Unknown => s.serialize_str("unknown"),
        }
    }
}

/// Algorithm family. `#[non_exhaustive]`: new families are added over time.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Algorithm {
    Rsa,
    Ecdsa,
    Ecdh,
    Dh,
    Dsa,
    Ed25519,
    X25519,
    Aes,
    ChaCha20,
    Des,
    TripleDes,
    Rc4,
    Md5,
    Sha1,
    Sha2,
    Sha3,
    Hmac,
    MlKem,
    MlDsa,
    SlhDsa,
    /// Hybrid key exchange, e.g. `x25519-mlkem768`.
    Hybrid(String),
    /// Anything not yet modelled; carries the name as found.
    Other(String),
}

impl Algorithm {
    /// Stable lowercase name used in output and fingerprints.
    pub fn name(&self) -> String {
        match self {
            Algorithm::Rsa => "rsa".into(),
            Algorithm::Ecdsa => "ecdsa".into(),
            Algorithm::Ecdh => "ecdh".into(),
            Algorithm::Dh => "dh".into(),
            Algorithm::Dsa => "dsa".into(),
            Algorithm::Ed25519 => "ed25519".into(),
            Algorithm::X25519 => "x25519".into(),
            Algorithm::Aes => "aes".into(),
            Algorithm::ChaCha20 => "chacha20".into(),
            Algorithm::Des => "des".into(),
            Algorithm::TripleDes => "3des".into(),
            Algorithm::Rc4 => "rc4".into(),
            Algorithm::Md5 => "md5".into(),
            Algorithm::Sha1 => "sha1".into(),
            Algorithm::Sha2 => "sha2".into(),
            Algorithm::Sha3 => "sha3".into(),
            Algorithm::Hmac => "hmac".into(),
            Algorithm::MlKem => "ml-kem".into(),
            Algorithm::MlDsa => "ml-dsa".into(),
            Algorithm::SlhDsa => "slh-dsa".into(),
            Algorithm::Hybrid(s) => format!("hybrid:{}", s.to_lowercase()),
            Algorithm::Other(s) => format!("other:{}", s.to_lowercase()),
        }
    }
}

impl Serialize for Algorithm {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.name())
    }
}

/// What the cryptographic primitive is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Usage {
    KeyGeneration,
    KeyExchange,
    Signature,
    Encryption,
    Hash,
    Mac,
    Kdf,
    Random,
    Other,
}

/// Resolved or unknown parameters of a cryptographic use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Params {
    pub key_bits: Param<u32>,
    pub curve: Param<String>,
    pub mode: Param<String>,
    /// Named parameter set, e.g. `ML-KEM-768`.
    pub parameter_set: Param<String>,
}

impl Params {
    /// All parameters unknown: the honest starting point for a detector.
    pub fn unknown() -> Self {
        Params {
            key_bits: Param::Unknown,
            curve: Param::Unknown,
            mode: Param::Unknown,
            parameter_set: Param::Unknown,
        }
    }
}

/// Quantum exposure of a cryptographic use, set by policy from the algorithm.
///
/// CycloneDX has no "quantum-vulnerable" flag; exposure is derived from the
/// algorithm and recorded with `nistQuantumSecurityLevel` in the CBOM.
/// Symmetric primitives with at least 128 bits of classical strength are
/// `Resistant` per NIST IR 8547; classically broken primitives are flagged
/// separately by policy, not here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QuantumExposure {
    /// Broken by Shor's algorithm (RSA, ECDSA, ECDH, DH, DSA).
    Vulnerable,
    /// Post-quantum, hybrid with a post-quantum part, or symmetric with
    /// at least 128 bits of classical strength.
    Resistant,
    /// Not classified, or outside the registry; detectors emit this and
    /// policy fills it in.
    Unknown,
}

/// How sure the detector is that the match is a real cryptographic use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

/// Where a finding is. Paths are relative with forward slashes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Location {
    pub path: String,
    pub line: u32,
    pub column: Option<u32>,
}

impl Location {
    pub fn new(path: &str, line: u32, column: Option<u32>) -> Self {
        let mut p = path.replace('\\', "/");
        while let Some(rest) = p.strip_prefix("./") {
            p = rest.to_string();
        }
        Location {
            path: p,
            line,
            column,
        }
    }
}

/// One cryptographic use found in a scanned target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub algorithm: Algorithm,
    pub usage: Usage,
    pub params: Params,
    pub exposure: QuantumExposure,
    pub confidence: Confidence,
    pub location: Location,
    /// Enclosing function/type, when the detector can name it.
    pub symbol: Option<String>,
    /// Hash of the normalized evidence snippet; the snippet is never stored.
    pub evidence_hash: Option<String>,
    /// Set when a suppression applies; the finding stays in the report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppression: Option<crate::suppress::Suppression>,
    /// Set from the repository's policy file (`.vantage.toml`); never serialized or fingerprinted.
    #[serde(skip)]
    pub policy_weak: bool,
}

impl Finding {
    /// A finding as a detector emits it: exposure not yet classified.
    pub fn new(
        rule_id: &str,
        algorithm: Algorithm,
        usage: Usage,
        params: Params,
        confidence: Confidence,
        location: Location,
    ) -> Self {
        Finding {
            rule_id: rule_id.to_string(),
            algorithm,
            usage,
            params,
            exposure: QuantumExposure::Unknown,
            confidence,
            location,
            symbol: None,
            evidence_hash: None,
            suppression: None,
            policy_weak: false,
        }
    }

    /// Stable identity for baselines and SARIF `partialFingerprints`.
    ///
    /// Built from rule, algorithm, enclosing symbol and evidence hash; never
    /// the path or line, so it survives renames and line churn. Identical
    /// findings in different files share a fingerprint and are disambiguated
    /// by ordinal in the diff phase.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        for part in [
            self.rule_id.as_str(),
            &self.algorithm.name(),
            self.symbol.as_deref().unwrap_or(""),
            self.evidence_hash.as_deref().unwrap_or(""),
        ] {
            h.update((part.len() as u64).to_le_bytes());
            h.update(part.as_bytes());
        }
        hex16(&h.finalize())
    }
}

/// Hash of normalized evidence (whitespace removed), as stored in
/// [`Finding::evidence_hash`]. The evidence itself is never kept.
pub fn evidence_hash(evidence: &str) -> String {
    let normalized: String = evidence.split_whitespace().collect();
    hex16(&Sha256::digest(normalized.as_bytes()))
}

/// First 16 bytes of a digest as lowercase hex.
fn hex16(digest: &[u8]) -> String {
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// Deterministic output order: path, line, column, rule id.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| -> Ordering {
        a.location
            .cmp(&b.location)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(path: &str, line: u32) -> Finding {
        let mut f = Finding::new(
            "go.rsa.keygen",
            Algorithm::Rsa,
            Usage::Signature,
            Params::unknown(),
            Confidence::High,
            Location::new(path, line, None),
        );
        f.symbol = Some("signToken".into());
        f.evidence_hash = Some("abc123".into());
        f
    }

    #[test]
    fn unknown_param_serializes_as_string_never_a_number() {
        let json = serde_json::to_value(sample("a.go", 1)).unwrap();
        assert_eq!(json["params"]["key_bits"], "unknown");
        assert_eq!(json["params"]["curve"], "unknown");
    }

    #[test]
    fn known_param_serializes_as_value() {
        let mut f = sample("a.go", 1);
        f.params.key_bits = Param::Known(2048);
        let json = serde_json::to_value(f).unwrap();
        assert_eq!(json["params"]["key_bits"], 2048);
    }

    #[test]
    fn json_shape_is_stable() {
        let json = serde_json::to_value(sample("a.go", 7)).unwrap();
        assert_eq!(json["algorithm"], "rsa");
        assert_eq!(json["usage"], "signature");
        assert_eq!(json["exposure"], "unknown");
        assert_eq!(json["confidence"], "high");
        assert_eq!(json["location"]["line"], 7);
    }

    #[test]
    fn fingerprint_ignores_path_and_line() {
        assert_eq!(
            sample("a/token.go", 10).fingerprint(),
            sample("b/renamed.go", 99).fingerprint()
        );
    }

    #[test]
    fn fingerprint_changes_with_algorithm_symbol_and_evidence() {
        let base = sample("a.go", 1);
        let mut other_algo = base.clone();
        other_algo.algorithm = Algorithm::Ecdsa;
        let mut other_sym = base.clone();
        other_sym.symbol = Some("other".into());
        let mut other_ev = base.clone();
        other_ev.evidence_hash = Some("zzz".into());
        for f in [other_algo, other_sym, other_ev] {
            assert_ne!(base.fingerprint(), f.fingerprint());
        }
    }

    #[test]
    fn fingerprint_is_length_prefixed_so_fields_cannot_blur() {
        let mut a = sample("a.go", 1);
        a.symbol = Some("ab".into());
        a.evidence_hash = Some("c".into());
        let mut b = sample("a.go", 1);
        b.symbol = Some("a".into());
        b.evidence_hash = Some("bc".into());
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn evidence_hash_ignores_whitespace_but_not_content() {
        assert_eq!(
            evidence_hash("rsa.GenerateKey( r,  2048 )"),
            evidence_hash("rsa.GenerateKey(r,\n2048)")
        );
        assert_ne!(
            evidence_hash("rsa.GenerateKey(r, 2048)"),
            evidence_hash("rsa.GenerateKey(r, 4096)")
        );
        assert_eq!(evidence_hash("x").len(), 32);
    }

    #[test]
    fn fingerprint_is_32_hex_chars() {
        let fp = sample("a.go", 1).fingerprint();
        assert_eq!(fp.len(), 32);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn location_normalizes_separators_and_dot_prefix() {
        assert_eq!(Location::new(".\\src\\a.go", 1, None).path, "src/a.go");
        assert_eq!(Location::new("./././a.go", 1, None).path, "a.go");
    }

    #[test]
    fn sort_is_deterministic_by_path_line_rule() {
        let mut v = vec![sample("b.go", 1), sample("a.go", 9), sample("a.go", 2)];
        sort_findings(&mut v);
        let order: Vec<_> = v
            .iter()
            .map(|f| (f.location.path.clone(), f.location.line))
            .collect();
        assert_eq!(
            order,
            vec![("a.go".into(), 2), ("a.go".into(), 9), ("b.go".into(), 1)]
        );
    }

    #[test]
    fn other_algorithm_names_are_namespaced_and_lowercased() {
        assert_eq!(Algorithm::Other("Blowfish".into()).name(), "other:blowfish");
        assert_eq!(
            Algorithm::Hybrid("X25519-MLKEM768".into()).name(),
            "hybrid:x25519-mlkem768"
        );
    }
}
