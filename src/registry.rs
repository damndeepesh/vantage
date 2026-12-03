//! Algorithm registry: versioned data about cryptographic algorithm families
//! and post-quantum parameter sets.
//!
//! The data lives in `data/algorithms.json` and is embedded at build time.
//! Every entry carries its basis: the source and how well it was verified.

use std::fmt;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::finding::QuantumExposure;

const EMBEDDED: &str = include_str!("../data/algorithms.json");
const SUPPORTED_SCHEMA: u32 = 1;

/// How well a registry entry is backed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Evidence {
    /// Read from the primary document.
    Primary,
    /// Reported by a research pass that opened the source.
    Lane,
    /// Derived by us from other facts; the basis says how.
    Derived,
    /// Not yet backed by a source.
    Unverified,
}

/// Where an entry's classification comes from.
#[derive(Debug, Clone, Deserialize)]
pub struct Basis {
    pub source: String,
    pub url: Option<String>,
    pub evidence: Evidence,
}

/// Deprecation and disallowance years from NIST IR 8547.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transition {
    pub deprecated_after: u16,
    pub disallowed_after: u16,
}

/// Broad kind of primitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    PublicKey,
    Symmetric,
    Hash,
    Mac,
    PostQuantum,
    Hybrid,
}

/// One algorithm family.
#[derive(Debug, Clone, Deserialize)]
pub struct Family {
    pub id: String,
    pub kind: Kind,
    pub exposure: QuantumExposure,
    /// Broken or deprecated for classical reasons, independent of quantum.
    pub classically_weak: bool,
    /// CycloneDX `nistQuantumSecurityLevel`, when it applies to the family.
    pub nist_quantum_level: Option<u8>,
    pub transition: Option<Transition>,
    pub basis: Basis,
    pub note: Option<String>,
}

/// One named post-quantum parameter set.
#[derive(Debug, Clone, Deserialize)]
pub struct ParameterSet {
    pub name: String,
    pub family: String,
    pub nist_category: u8,
    pub oid: Option<String>,
    pub public_key_bytes: u32,
    /// Ciphertext size for KEMs, signature size for signature schemes.
    pub output_bytes: u32,
}

/// Why the registry data was rejected.
#[derive(Debug)]
pub enum RegistryError {
    Parse(serde_json::Error),
    UnsupportedSchema(u32),
    DuplicateFamily(String),
    UnknownFamily {
        parameter_set: String,
        family: String,
    },
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistryError::Parse(e) => write!(f, "registry JSON is invalid: {e}"),
            RegistryError::UnsupportedSchema(v) => {
                write!(f, "unsupported registry schema version {v}")
            }
            RegistryError::DuplicateFamily(id) => write!(f, "duplicate family id `{id}`"),
            RegistryError::UnknownFamily {
                parameter_set,
                family,
            } => write!(
                f,
                "parameter set `{parameter_set}` references unknown family `{family}`"
            ),
        }
    }
}

impl std::error::Error for RegistryError {}

#[derive(Debug, Deserialize)]
struct RawRegistry {
    schema_version: u32,
    families: Vec<Family>,
    parameter_sets: Vec<ParameterSet>,
}

/// Validated registry data with lookups.
#[derive(Debug)]
pub struct Registry {
    families: Vec<Family>,
    parameter_sets: Vec<ParameterSet>,
}

impl Registry {
    /// Parse and validate registry JSON.
    pub fn load(json: &str) -> Result<Self, RegistryError> {
        let raw: RawRegistry = serde_json::from_str(json).map_err(RegistryError::Parse)?;
        if raw.schema_version != SUPPORTED_SCHEMA {
            return Err(RegistryError::UnsupportedSchema(raw.schema_version));
        }
        for (i, family) in raw.families.iter().enumerate() {
            if raw.families[..i].iter().any(|f| f.id == family.id) {
                return Err(RegistryError::DuplicateFamily(family.id.clone()));
            }
        }
        for set in &raw.parameter_sets {
            if !raw.families.iter().any(|f| f.id == set.family) {
                return Err(RegistryError::UnknownFamily {
                    parameter_set: set.name.clone(),
                    family: set.family.clone(),
                });
            }
        }
        Ok(Registry {
            families: raw.families,
            parameter_sets: raw.parameter_sets,
        })
    }

    /// The registry embedded in the binary.
    ///
    /// # Panics
    /// Never in a released build: a unit test loads the embedded data.
    pub fn embedded() -> &'static Registry {
        static CELL: OnceLock<Registry> = OnceLock::new();
        CELL.get_or_init(|| Registry::load(EMBEDDED).expect("embedded registry data is valid"))
    }

    pub fn family(&self, id: &str) -> Option<&Family> {
        self.families.iter().find(|f| f.id == id)
    }

    /// Case-insensitive lookup of a parameter set such as `ml-kem-768`.
    pub fn parameter_set(&self, name: &str) -> Option<&ParameterSet> {
        self.parameter_sets
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
    }

    pub fn families(&self) -> &[Family] {
        &self.families
    }

    pub fn parameter_sets(&self) -> &[ParameterSet] {
        &self.parameter_sets
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_registry_loads() {
        let reg = Registry::embedded();
        assert!(!reg.families().is_empty());
        assert!(!reg.parameter_sets().is_empty());
    }

    #[test]
    fn rsa_is_vulnerable_with_nist_transition() {
        let rsa = Registry::embedded().family("rsa").unwrap();
        assert_eq!(rsa.exposure, QuantumExposure::Vulnerable);
        assert_eq!(rsa.nist_quantum_level, Some(0));
        assert_eq!(
            rsa.transition,
            Some(Transition {
                deprecated_after: 2030,
                disallowed_after: 2035
            })
        );
        assert_eq!(rsa.basis.evidence, Evidence::Primary);
    }

    #[test]
    fn every_vulnerable_family_has_quantum_level_zero() {
        for f in Registry::embedded().families() {
            if f.exposure == QuantumExposure::Vulnerable {
                assert_eq!(f.nist_quantum_level, Some(0), "{}", f.id);
            }
        }
    }

    #[test]
    fn parameter_set_lookup_ignores_case() {
        let set = Registry::embedded().parameter_set("ml-kem-768").unwrap();
        assert_eq!(set.nist_category, 3);
        assert_eq!(set.public_key_bytes, 1184);
        assert_eq!(set.output_bytes, 1088);
        assert_eq!(set.oid.as_deref(), Some("2.16.840.1.101.3.4.4.2"));
    }

    #[test]
    fn slh_dsa_has_twelve_parameter_sets() {
        let n = Registry::embedded()
            .parameter_sets()
            .iter()
            .filter(|p| p.family == "slh-dsa")
            .count();
        assert_eq!(n, 12);
    }

    #[test]
    fn rejects_unknown_schema_version() {
        let err = Registry::load(r#"{"schema_version":99,"families":[],"parameter_sets":[]}"#)
            .unwrap_err();
        assert!(matches!(err, RegistryError::UnsupportedSchema(99)));
    }

    #[test]
    fn rejects_duplicate_family_ids() {
        let family = r#"{"id":"x","kind":"hash","exposure":"unknown","classically_weak":false,
            "nist_quantum_level":null,"transition":null,
            "basis":{"source":"s","url":null,"evidence":"derived"},"note":null}"#;
        let json =
            format!(r#"{{"schema_version":1,"families":[{family},{family}],"parameter_sets":[]}}"#);
        assert!(matches!(
            Registry::load(&json).unwrap_err(),
            RegistryError::DuplicateFamily(_)
        ));
    }

    #[test]
    fn rejects_parameter_set_with_unknown_family() {
        let json = r#"{"schema_version":1,"families":[],"parameter_sets":[
            {"name":"X","family":"nope","nist_category":1,"oid":null,
             "public_key_bytes":1,"output_bytes":1}]}"#;
        assert!(matches!(
            Registry::load(json).unwrap_err(),
            RegistryError::UnknownFamily { .. }
        ));
    }

    #[test]
    fn rejects_malformed_json() {
        assert!(matches!(
            Registry::load("{").unwrap_err(),
            RegistryError::Parse(_)
        ));
    }
}
