//! Shared helpers for integration tests.
#![allow(dead_code)] // each test binary uses a subset of these helpers

use std::path::PathBuf;

use jsonschema::Validator;
use serde_json::Value;

fn schema(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/schemas")
        .join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Resolves `http://cyclonedx.org/schema/<name>` from `tests/schemas`, never the network.
struct LocalSchemas;

impl jsonschema::Retrieve for LocalSchemas {
    fn retrieve(
        &self,
        uri: &jsonschema::Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        let name = uri
            .as_str()
            .strip_prefix("http://cyclonedx.org/schema/")
            .ok_or_else(|| format!("refusing to fetch {uri}"))?;
        Ok(schema(name))
    }
}

/// Validator for CycloneDX 1.6, resolving its sibling schemas from disk (no network).
pub fn cyclonedx_validator() -> Validator {
    jsonschema::options()
        .with_retriever(LocalSchemas)
        .build(&schema("bom-1.6.schema.json"))
        .expect("CycloneDX schema compiles")
}

pub fn sarif_validator() -> Validator {
    jsonschema::options()
        .build(&schema("sarif-schema-2.1.0.json"))
        .expect("SARIF schema compiles")
}

/// Panic with every violation, so a failing test shows what to fix.
pub fn assert_valid(validator: &Validator, doc: &Value) {
    let errors: Vec<String> = validator
        .iter_errors(doc)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();
    assert!(
        errors.is_empty(),
        "schema violations:\n{}",
        errors.join("\n")
    );
}
