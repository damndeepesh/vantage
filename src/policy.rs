//! Policy: derive quantum exposure and transition dates from the registry.
//!
//! Detectors emit findings with unknown exposure; policy fills it in. Rules
//! are data in the registry, so updating them is a data release.

use crate::finding::{Algorithm, Finding, Param, QuantumExposure};
use crate::registry::{Basis, Family, Registry, Transition};

/// What the registry says about one algorithm.
#[derive(Debug, Clone, Copy)]
pub struct Classification<'a> {
    pub exposure: QuantumExposure,
    pub classically_weak: bool,
    pub transition: Option<Transition>,
    pub basis: Option<&'a Basis>,
}

impl Classification<'_> {
    /// Outside the registry: nothing is claimed.
    const UNKNOWN: Classification<'static> = Classification {
        exposure: QuantumExposure::Unknown,
        classically_weak: false,
        transition: None,
        basis: None,
    };
}

/// Registry family id for an algorithm, if it has one.
fn family_id(algorithm: &Algorithm) -> Option<String> {
    let name = algorithm.name();
    if name.starts_with("other:") {
        None
    } else if name.starts_with("hybrid:") {
        Some("hybrid".to_string())
    } else {
        Some(name)
    }
}

/// True when a hybrid's name includes a post-quantum component.
fn has_post_quantum_component(algorithm: &Algorithm) -> bool {
    match algorithm {
        Algorithm::Hybrid(name) => {
            let n = name.to_ascii_lowercase();
            ["mlkem", "ml-kem", "kyber", "sntrup"]
                .iter()
                .any(|k| n.contains(k))
        }
        _ => false,
    }
}

/// Classify an algorithm using the registry.
pub fn classify<'a>(registry: &'a Registry, algorithm: &Algorithm) -> Classification<'a> {
    let Some(family) = family_id(algorithm).and_then(|id| registry.family(&id)) else {
        return Classification::UNKNOWN;
    };
    let exposure = match algorithm {
        // A hybrid is only as good as its parts: resistant needs a PQ part.
        Algorithm::Hybrid(_) if has_post_quantum_component(algorithm) => QuantumExposure::Resistant,
        Algorithm::Hybrid(_) => QuantumExposure::Unknown,
        _ => family.exposure,
    };
    from_family(family, exposure)
}

fn from_family(family: &Family, exposure: QuantumExposure) -> Classification<'_> {
    Classification {
        exposure,
        classically_weak: family.classically_weak,
        transition: family.transition,
        basis: Some(&family.basis),
    }
}

/// CycloneDX `nistQuantumSecurityLevel` for a finding: the parameter set's
/// category when it is named and known, else the family's level.
pub fn nist_quantum_level(registry: &Registry, finding: &Finding) -> Option<u8> {
    if let Param::Known(name) = &finding.params.parameter_set
        && let Some(set) = registry.parameter_set(name)
    {
        return Some(set.nist_category);
    }
    family_id(&finding.algorithm)
        .and_then(|id| registry.family(&id))
        .and_then(|f| f.nist_quantum_level)
}

/// The `[policy]` table of `.vantage.toml`: a repository's own rules on top of the built-in ones.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Default gate (`vulnerable`, `weak` or `any`); the command line wins. Needs a baseline.
    pub fail_on: Option<String>,
    /// Raise the floor for RSA, DH and DSA key sizes above NIST's 2048 (for example 3072).
    pub min_key_bits: Option<u32>,
    /// Algorithms this repository forbids outright, by name (`sha1`, `rsa`, `3des` ...).
    #[serde(default)]
    pub deny: Vec<String>,
}

impl PolicyConfig {
    /// Reject values that cannot mean what the author intended.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(rule) = &self.fail_on
            && !["vulnerable", "weak", "any"].contains(&rule.as_str())
        {
            return Err(format!(
                "policy.fail_on must be vulnerable, weak or any, got `{rule}`"
            ));
        }
        if let Some(bits) = self.min_key_bits
            && !(1024..=16384).contains(&bits)
        {
            return Err(format!(
                "policy.min_key_bits {bits} is outside 1024..=16384"
            ));
        }
        for name in &self.deny {
            if name.trim().is_empty() || *name != name.to_ascii_lowercase() {
                return Err(format!(
                    "policy.deny entries are lowercase algorithm names, got `{name}`"
                ));
            }
        }
        Ok(())
    }

    /// Mark findings this policy forbids; they then count as weak everywhere.
    pub fn apply(&self, findings: &mut [Finding]) {
        for f in findings {
            let denied = self.deny.iter().any(|d| *d == f.algorithm.name());
            let small = matches!(f.algorithm, Algorithm::Rsa | Algorithm::Dh | Algorithm::Dsa)
                && matches!(&f.params.key_bits, Param::Known(b) if self.min_key_bits.is_some_and(|min| *b < min));
            f.policy_weak = denied || small;
        }
    }
}

/// Smallest public-key size NIST still allows for RSA, DH and DSA (SP 800-131A Rev. 2).
const MIN_FINITE_FIELD_BITS: u32 = 2048;
/// Elliptic curves below 224 bits are not approved (SP 800-186); these names are the ones seen.
const WEAK_CURVES: [&str; 6] = [
    "P-192",
    "P-160",
    "secp160r1",
    "secp192r1",
    "secp192k1",
    "prime192v1",
];

/// Broken or disallowed *today*, independent of quantum computers: the family is weak
/// (MD5, SHA-1, DES, RC4 ...), or a known parameter is below NIST's floor. An unknown
/// parameter never counts: that would be a guess.
pub fn is_weak(registry: &Registry, finding: &Finding) -> bool {
    if finding.policy_weak
        || classify(registry, &finding.algorithm).classically_weak
        || is_deprecated_protocol(&finding.algorithm)
    {
        return true;
    }
    let small_modulus =
        matches!(&finding.params.key_bits, Param::Known(bits) if *bits < MIN_FINITE_FIELD_BITS);
    match finding.algorithm {
        Algorithm::Rsa | Algorithm::Dh | Algorithm::Dsa => small_modulus,
        Algorithm::Ecdsa | Algorithm::Ecdh => {
            matches!(&finding.params.curve, Param::Known(c) if WEAK_CURVES.iter().any(|w| w.eq_ignore_ascii_case(c)))
        }
        _ => false,
    }
}

/// Protocol versions the IETF has deprecated or prohibited: TLS 1.0 and 1.1 (RFC 8996), SSL 3.0
/// (RFC 7568) and SSL 2.0 (RFC 6176). They are findings named `other:tls1.0` and so on, not
/// registry families, so the check is by name.
fn is_deprecated_protocol(algorithm: &Algorithm) -> bool {
    matches!(algorithm, Algorithm::Other(n) if matches!(n.as_str(), "tls1.0" | "tls1.1" | "sslv3" | "sslv2"))
}

/// Set the finding's exposure from the registry.
pub fn apply(registry: &Registry, finding: &mut Finding) {
    finding.exposure = classify(registry, &finding.algorithm).exposure;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Confidence, Location, Params, Usage};

    fn reg() -> &'static Registry {
        Registry::embedded()
    }

    fn finding(algorithm: Algorithm) -> Finding {
        Finding::new(
            "test.rule",
            algorithm,
            Usage::Other,
            Params::unknown(),
            Confidence::High,
            Location::new("a.go", 1, None),
        )
    }

    #[test]
    fn deprecated_protocol_versions_are_weak() {
        for v in ["tls1.0", "tls1.1", "sslv3", "sslv2"] {
            assert!(is_weak(reg(), &finding(Algorithm::Other(v.into()))), "{v}");
        }
        assert!(!is_weak(reg(), &finding(Algorithm::Other("tls1.2".into()))));
    }

    #[test]
    fn shor_vulnerable_families_are_vulnerable_with_transition() {
        for alg in [
            Algorithm::Rsa,
            Algorithm::Ecdsa,
            Algorithm::Ecdh,
            Algorithm::Dh,
            Algorithm::Ed25519,
            Algorithm::X25519,
            Algorithm::Dsa,
        ] {
            let c = classify(reg(), &alg);
            assert_eq!(c.exposure, QuantumExposure::Vulnerable, "{alg:?}");
            assert!(!c.classically_weak);
        }
        let rsa = classify(reg(), &Algorithm::Rsa);
        assert_eq!(rsa.transition.unwrap().disallowed_after, 2035);
    }

    #[test]
    fn weakness_follows_known_parameters_and_never_guesses() {
        let mut rsa = finding(Algorithm::Rsa);
        assert!(!is_weak(reg(), &rsa), "unknown size is not weak");
        rsa.params.key_bits = Param::Known(1024);
        assert!(is_weak(reg(), &rsa));
        rsa.params.key_bits = Param::Known(2048);
        assert!(!is_weak(reg(), &rsa));
        let mut ec = finding(Algorithm::Ecdsa);
        ec.params.curve = Param::Known("P-192".into());
        assert!(is_weak(reg(), &ec));
        ec.params.curve = Param::Known("P-256".into());
        assert!(!is_weak(reg(), &ec));
        assert!(is_weak(reg(), &finding(Algorithm::Md5)));
    }

    #[test]
    fn a_policy_file_can_raise_the_floor_and_deny_algorithms() {
        let policy: PolicyConfig =
            toml::from_str("min_key_bits = 3072\ndeny = [\"sha1\"]\nfail_on = \"weak\"").unwrap();
        policy.validate().unwrap();
        let mut rsa = finding(Algorithm::Rsa);
        rsa.params.key_bits = Param::Known(2048);
        let unknown = finding(Algorithm::Rsa);
        let sha1 = finding(Algorithm::Sha1);
        let mut aes = finding(Algorithm::Aes);
        aes.params.key_bits = Param::Known(128);
        let mut all = [rsa, unknown, sha1, aes];
        policy.apply(&mut all);
        let weak: Vec<_> = all.iter().map(|f| is_weak(reg(), f)).collect();
        assert_eq!(
            weak,
            [true, false, true, false],
            "unknown sizes are never guessed weak"
        );
        for bad in [
            "fail_on = \"sometimes\"",
            "min_key_bits = 10",
            "deny = [\"SHA1\"]",
            "nope = 1",
        ] {
            let parsed: Result<PolicyConfig, _> = toml::from_str(bad);
            assert!(parsed.map_or(true, |p| p.validate().is_err()), "{bad}");
        }
    }

    #[test]
    fn dsa_has_no_transition_date_from_ir_8547() {
        assert!(classify(reg(), &Algorithm::Dsa).transition.is_none());
    }

    #[test]
    fn symmetric_and_hashes_with_128_bits_are_not_flagged() {
        for alg in [
            Algorithm::Aes,
            Algorithm::ChaCha20,
            Algorithm::Sha2,
            Algorithm::Sha3,
            Algorithm::Hmac,
        ] {
            assert_eq!(
                classify(reg(), &alg).exposure,
                QuantumExposure::Resistant,
                "{alg:?}"
            );
        }
    }

    #[test]
    fn md5_and_sha1_are_classically_weak_not_quantum_flagged() {
        for alg in [Algorithm::Md5, Algorithm::Sha1] {
            let c = classify(reg(), &alg);
            assert!(c.classically_weak, "{alg:?}");
            assert_eq!(c.exposure, QuantumExposure::Unknown);
        }
    }

    #[test]
    fn post_quantum_algorithms_are_resistant() {
        for alg in [Algorithm::MlKem, Algorithm::MlDsa, Algorithm::SlhDsa] {
            assert_eq!(classify(reg(), &alg).exposure, QuantumExposure::Resistant);
        }
    }

    #[test]
    fn hybrid_is_resistant_only_with_a_post_quantum_component() {
        let pq = classify(reg(), &Algorithm::Hybrid("X25519MLKEM768".into()));
        assert_eq!(pq.exposure, QuantumExposure::Resistant);
        let classical = classify(reg(), &Algorithm::Hybrid("x25519-p256".into()));
        assert_eq!(classical.exposure, QuantumExposure::Unknown);
        // NTRU Prime is post-quantum by design (the OpenSSH 9 default) but not a NIST standard.
        let ntru = classify(reg(), &Algorithm::Hybrid("sntrup761-x25519".into()));
        assert_eq!(ntru.exposure, QuantumExposure::Resistant);
    }

    #[test]
    fn unmodelled_algorithms_claim_nothing() {
        let c = classify(reg(), &Algorithm::Other("Blowfish".into()));
        assert_eq!(c.exposure, QuantumExposure::Unknown);
        assert!(c.basis.is_none());
        assert!(!c.classically_weak);
    }

    #[test]
    fn classification_cites_its_basis() {
        let c = classify(reg(), &Algorithm::Rsa);
        assert!(c.basis.unwrap().source.contains("IR 8547"));
    }

    #[test]
    fn apply_sets_exposure_on_the_finding() {
        let mut f = finding(Algorithm::Ecdsa);
        assert_eq!(f.exposure, QuantumExposure::Unknown);
        apply(reg(), &mut f);
        assert_eq!(f.exposure, QuantumExposure::Vulnerable);
    }

    #[test]
    fn nist_level_is_zero_for_vulnerable_and_parameter_set_for_pq() {
        assert_eq!(nist_quantum_level(reg(), &finding(Algorithm::Rsa)), Some(0));

        let mut kem = finding(Algorithm::MlKem);
        assert_eq!(nist_quantum_level(reg(), &kem), None);
        kem.params.parameter_set = Param::Known("ML-KEM-1024".into());
        assert_eq!(nist_quantum_level(reg(), &kem), Some(5));
    }

    #[test]
    fn unknown_parameter_set_name_falls_back_to_family() {
        let mut kem = finding(Algorithm::MlKem);
        kem.params.parameter_set = Param::Known("ML-KEM-9999".into());
        assert_eq!(nist_quantum_level(reg(), &kem), None);
    }
}
