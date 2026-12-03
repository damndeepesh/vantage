//! The normalized finding every detector emits and every writer consumes.

use serde::Serialize;

/// Quantum exposure of a cryptographic use, derived from the algorithm.
///
/// CycloneDX has no "quantum-vulnerable" flag; we derive it from the
/// algorithm and record `nistQuantumSecurityLevel` in the CBOM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum QuantumExposure {
    /// Broken by Shor's algorithm (RSA, ECDSA, ECDH, DH, DSA).
    Vulnerable,
    /// Weakened by Grover's algorithm; key or digest size matters.
    Weakened,
    /// Post-quantum or hybrid algorithm.
    Resistant,
    /// Parameters could not be resolved; never guessed.
    Unknown,
}

/// One cryptographic use found in a scanned target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub algorithm: String,
    pub exposure: QuantumExposure,
    pub path: String,
    pub line: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finding_serializes_exposure_as_kebab_case() {
        let f = Finding {
            algorithm: "RSA-2048".into(),
            exposure: QuantumExposure::Vulnerable,
            path: "auth/token.go".into(),
            line: 42,
        };
        let json = serde_json::to_string(&f).unwrap();
        assert!(json.contains(r#""exposure":"vulnerable""#));
    }
}
