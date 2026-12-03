//! Go source detector.
//!
//! Parses with tree-sitter, resolves import aliases to import paths, and
//! matches `pkg.Function` selectors against the rule table. Parameters are
//! read from literals and package constants; anything else stays `unknown`.
//! Syntax errors are reported as warnings so a scan never looks complete when
//! findings may be missing.

use std::collections::HashMap;

use tree_sitter::{Node, Parser};

use super::go_rules::{self, ParamSource, Rule};
use crate::detector::{DetectError, Detection, Detector};
use crate::finding::{Confidence, Finding, Location, Param, Params, evidence_hash};

pub struct GoDetector;

impl Detector for GoDetector {
    fn id(&self) -> &'static str {
        "go"
    }

    fn handles(&self, path: &str) -> bool {
        path.ends_with(".go") && !is_vendored(path)
    }

    fn detect(&self, path: &str, source: &str) -> Result<Detection, DetectError> {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .map_err(|e| DetectError(format!("cannot load the Go grammar: {e}")))?;
        let tree = parser
            .parse(source, None)
            .ok_or_else(|| DetectError("the parser produced no tree".into()))?;
        let root = tree.root_node();

        let file = FileContext::new(root, source.as_bytes());
        let low_confidence = is_test_file(path);
        let mut detection = Detection::default();
        if root.has_error() {
            detection
                .warnings
                .push("syntax errors; results may be incomplete".into());
        }

        for_each_node(root, |node| {
            if node.kind() == "selector_expression" {
                if let Some(finding) = file.finding_for(node, path, low_confidence) {
                    detection.findings.push(finding);
                }
            }
        });
        Ok(detection)
    }
}

/// Vendored dependencies are not the project's own crypto choices.
fn is_vendored(path: &str) -> bool {
    path.starts_with("vendor/") || path.contains("/vendor/")
}

/// Test code and fixtures are reported with low confidence.
fn is_test_file(path: &str) -> bool {
    path.ends_with("_test.go") || path.starts_with("testdata/") || path.contains("/testdata/")
}

/// Per-file facts needed to resolve identifiers.
struct FileContext<'s> {
    source: &'s [u8],
    /// Import alias to import path.
    imports: HashMap<String, String>,
    /// Package-level and local integer constants.
    consts: HashMap<String, u32>,
}

impl<'s> FileContext<'s> {
    fn new(root: Node<'_>, source: &'s [u8]) -> Self {
        let mut ctx = FileContext {
            source,
            imports: HashMap::new(),
            consts: HashMap::new(),
        };
        for_each_node(root, |node| match node.kind() {
            "import_spec" => ctx.record_import(node),
            "const_spec" => ctx.record_consts(node),
            _ => {}
        });
        ctx
    }

    fn text(&self, node: Node<'_>) -> &str {
        node.utf8_text(self.source).unwrap_or("")
    }

    fn record_import(&mut self, spec: Node<'_>) {
        let Some(path_node) = spec.child_by_field_name("path") else {
            return;
        };
        let path = self.text(path_node).trim_matches(|c| c == '"' || c == '`');
        if path.is_empty() {
            return;
        }
        let alias = match spec.child_by_field_name("name") {
            Some(name) => self.text(name),
            None => path.rsplit('/').next().unwrap_or(path),
        };
        // Dot and blank imports expose no `pkg.Func` selector to match.
        if alias != "." && alias != "_" {
            self.imports.insert(alias.to_string(), path.to_string());
        }
    }

    fn record_consts(&mut self, spec: Node<'_>) {
        let mut name_cursor = spec.walk();
        let names: Vec<Node<'_>> = spec
            .children_by_field_name("name", &mut name_cursor)
            .collect();
        let Some(values_node) = spec.child_by_field_name("value") else {
            return;
        };
        let mut value_cursor = values_node.walk();
        let values: Vec<Node<'_>> = values_node.named_children(&mut value_cursor).collect();
        for (name, value) in names.iter().zip(values.iter()) {
            if value.kind() == "int_literal" {
                if let Some(n) = parse_go_int(self.text(*value)) {
                    self.consts.insert(self.text(*name).to_string(), n);
                }
            }
        }
    }

    /// Package import path for an identifier node, if it names an import.
    fn package_of(&self, ident: Node<'_>) -> Option<&str> {
        if ident.kind() != "identifier" {
            return None;
        }
        self.imports.get(self.text(ident)).map(String::as_str)
    }

    /// Resolve a `pkg.Function` selector to a rule and its package/function.
    fn resolve_selector(&self, selector: Node<'_>) -> Option<(&str, &str, &'static Rule)> {
        let operand = selector.child_by_field_name("operand")?;
        let field = selector.child_by_field_name("field")?;
        let package = self.package_of(operand)?;
        let function = self.text(field);
        let rule = go_rules::find(package, function)?;
        Some((package, function, rule))
    }

    fn finding_for(&self, selector: Node<'_>, path: &str, low_confidence: bool) -> Option<Finding> {
        let (package, function, rule) = self.resolve_selector(selector)?;
        let call = enclosing_call(selector);
        let anchor = call.unwrap_or(selector);

        let confidence = if low_confidence {
            Confidence::Low
        } else if call.is_some() {
            Confidence::High
        } else {
            Confidence::Medium
        };
        let position = anchor.start_position();
        let line = u32::try_from(position.row + 1).unwrap_or(u32::MAX);
        let column = u32::try_from(position.column + 1).unwrap_or(u32::MAX);
        let short = package.rsplit('/').next().unwrap_or(package);

        let mut finding = Finding::new(
            &format!("go.{short}.{function}"),
            rule.algorithm.to_algorithm(),
            rule.usage,
            self.resolve_params(rule, call),
            confidence,
            Location::new(path, line, Some(column)),
        );
        finding.symbol = enclosing_symbol(selector, self);
        finding.evidence_hash = Some(evidence_hash(self.text(anchor)));
        Some(finding)
    }

    fn resolve_params(&self, rule: &Rule, call: Option<Node<'_>>) -> Params {
        let mut params = Params::unknown();
        match rule.params {
            ParamSource::None => {}
            ParamSource::Curve(curve) => params.curve = Param::Known(curve.to_string()),
            ParamSource::Set(set) => params.parameter_set = Param::Known(set.to_string()),
            ParamSource::KeyBitsArg(i) => {
                if let Some(bits) = call
                    .and_then(|c| argument(c, i))
                    .and_then(|a| self.int_value(a))
                {
                    params.key_bits = Param::Known(bits);
                }
            }
            ParamSource::CurveArg(i) => {
                if let Some(curve) = call
                    .and_then(|c| argument(c, i))
                    .and_then(|a| self.elliptic_curve(a))
                {
                    params.curve = Param::Known(curve.to_string());
                }
            }
            ParamSource::DsaSizesArg(i) => {
                if let Some(bits) = call
                    .and_then(|c| argument(c, i))
                    .and_then(|a| self.dsa_modulus_bits(a))
                {
                    params.key_bits = Param::Known(bits);
                }
            }
        }
        params
    }

    /// An integer literal, or an identifier naming an integer constant.
    fn int_value(&self, node: Node<'_>) -> Option<u32> {
        match node.kind() {
            "int_literal" => parse_go_int(self.text(node)),
            "identifier" => self.consts.get(self.text(node)).copied(),
            _ => None,
        }
    }

    /// `elliptic.P256()` and friends, as a curve name.
    fn elliptic_curve(&self, node: Node<'_>) -> Option<&'static str> {
        let selector = match node.kind() {
            "call_expression" => node.child_by_field_name("function")?,
            _ => return None,
        };
        let operand = selector.child_by_field_name("operand")?;
        let field = selector.child_by_field_name("field")?;
        (self.package_of(operand)? == "crypto/elliptic")
            .then(|| go_rules::elliptic_curve_name(self.text(field)))
            .flatten()
    }

    /// `dsa.L2048N256` as the modulus size 2048.
    fn dsa_modulus_bits(&self, node: Node<'_>) -> Option<u32> {
        if node.kind() != "selector_expression" {
            return None;
        }
        let operand = node.child_by_field_name("operand")?;
        let field = node.child_by_field_name("field")?;
        if self.package_of(operand)? != "crypto/dsa" {
            return None;
        }
        let rest = self.text(field).strip_prefix('L')?;
        let (digits, tail) = rest.split_once('N')?;
        tail.chars()
            .all(|c| c.is_ascii_digit())
            .then(|| digits.parse().ok())
            .flatten()
    }
}

/// The call this selector is the callee of, if any.
fn enclosing_call(selector: Node<'_>) -> Option<Node<'_>> {
    let parent = selector.parent()?;
    let is_callee = parent.kind() == "call_expression"
        && parent
            .child_by_field_name("function")
            .is_some_and(|f| f.id() == selector.id());
    is_callee.then_some(parent)
}

/// The `index`th argument of a call, ignoring comments.
fn argument(call: Node<'_>, index: usize) -> Option<Node<'_>> {
    let args = call.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    args.named_children(&mut cursor)
        .filter(|n| n.kind() != "comment")
        .nth(index)
}

/// Name of the function or method containing `node`.
fn enclosing_symbol(node: Node<'_>, file: &FileContext<'_>) -> Option<String> {
    let mut current = node.parent();
    while let Some(n) = current {
        if matches!(n.kind(), "function_declaration" | "method_declaration") {
            return n
                .child_by_field_name("name")
                .map(|name| file.text(name).to_string());
        }
        current = n.parent();
    }
    None
}

/// Parse a Go integer literal: decimal, hex, binary, octal, `_` separators.
fn parse_go_int(text: &str) -> Option<u32> {
    let clean: String = text
        .chars()
        .filter(|c| *c != '_')
        .collect::<String>()
        .to_ascii_lowercase();
    let (digits, radix) = if let Some(rest) = clean.strip_prefix("0x") {
        (rest, 16)
    } else if let Some(rest) = clean.strip_prefix("0b") {
        (rest, 2)
    } else if let Some(rest) = clean.strip_prefix("0o") {
        (rest, 8)
    } else if clean.len() > 1 && clean.starts_with('0') {
        (&clean[1..], 8)
    } else {
        (clean.as_str(), 10)
    };
    u32::from_str_radix(digits, radix).ok()
}

/// Depth-first visit of every node, without recursion.
fn for_each_node<'t>(root: Node<'t>, mut visit: impl FnMut(Node<'t>)) {
    let mut cursor = root.walk();
    loop {
        visit(cursor.node());
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Algorithm, Usage};

    fn detect(path: &str, src: &str) -> Detection {
        GoDetector.detect(path, src).unwrap()
    }

    fn findings(src: &str) -> Vec<Finding> {
        detect("main.go", src).findings
    }

    #[test]
    fn rsa_generate_key_with_literal_size() {
        let f = findings(
            "package main\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\nfunc gen() {\n\trsa.GenerateKey(rand.Reader, 2048)\n}\n",
        );
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "go.rsa.GenerateKey");
        assert_eq!(f[0].algorithm, Algorithm::Rsa);
        assert_eq!(f[0].usage, Usage::KeyGeneration);
        assert_eq!(f[0].params.key_bits, Param::Known(2048));
        assert_eq!(f[0].confidence, Confidence::High);
        assert_eq!(f[0].location.line, 7);
        assert_eq!(f[0].symbol.as_deref(), Some("gen"));
        assert!(f[0].evidence_hash.is_some());
    }

    #[test]
    fn key_size_from_a_package_constant_and_hex_literal() {
        let src = "package main\nimport \"crypto/rsa\"\nconst bits = 3072\nfunc a() { rsa.GenerateKey(r, bits) }\nfunc b() { rsa.GenerateKey(r, 0x800) }\n";
        let f = findings(src);
        assert_eq!(f[0].params.key_bits, Param::Known(3072));
        assert_eq!(f[1].params.key_bits, Param::Known(2048));
    }

    #[test]
    fn unresolvable_key_size_stays_unknown() {
        let src = "package main\nimport \"crypto/rsa\"\nfunc a(n int) { rsa.GenerateKey(r, n) }\nfunc b() { bits := 2048; rsa.GenerateKey(r, bits) }\n";
        let f = findings(src);
        assert_eq!(f.len(), 2);
        assert!(f.iter().all(|f| f.params.key_bits == Param::Unknown));
    }

    #[test]
    fn aliased_import_is_resolved() {
        let f = findings(
            "package main\nimport r \"crypto/rsa\"\nfunc a() { r.GenerateKey(x, 4096) }\n",
        );
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].params.key_bits, Param::Known(4096));
    }

    #[test]
    fn a_different_package_with_the_same_name_is_not_matched() {
        let f = findings(
            "package main\nimport \"example.com/rsa\"\nfunc a() { rsa.GenerateKey(x, 2048) }\n",
        );
        assert!(f.is_empty());
    }

    #[test]
    fn dot_and_blank_imports_are_ignored() {
        let f = findings(
            "package main\nimport . \"crypto/rsa\"\nimport _ \"crypto/ecdsa\"\nfunc a() { GenerateKey(x, 2048) }\n",
        );
        assert!(f.is_empty());
    }

    #[test]
    fn ecdsa_curve_is_read_from_the_elliptic_call() {
        let src = "package main\nimport (\n\t\"crypto/ecdsa\"\n\t\"crypto/elliptic\"\n)\nfunc a() { ecdsa.GenerateKey(elliptic.P384(), r) }\nfunc b(c elliptic.Curve) { ecdsa.GenerateKey(c, r) }\n";
        let f = findings(src);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].params.curve, Param::Known("P-384".into()));
        assert_eq!(f[1].params.curve, Param::Unknown);
    }

    #[test]
    fn ecdh_constructors_fix_the_curve_and_x25519_is_its_own_algorithm() {
        let src = "package main\nimport \"crypto/ecdh\"\nfunc a() { ecdh.P256(); ecdh.X25519() }\n";
        let f = findings(src);
        assert_eq!(f[0].algorithm, Algorithm::Ecdh);
        assert_eq!(f[0].params.curve, Param::Known("P-256".into()));
        assert_eq!(f[1].algorithm, Algorithm::X25519);
    }

    #[test]
    fn mlkem_reports_the_parameter_set() {
        let f = findings(
            "package main\nimport \"crypto/mlkem\"\nfunc a() { mlkem.GenerateKey768() }\n",
        );
        assert_eq!(f[0].algorithm, Algorithm::MlKem);
        assert_eq!(f[0].params.parameter_set, Param::Known("ML-KEM-768".into()));
    }

    #[test]
    fn tls_group_constants_are_found_without_a_call() {
        let src = "package main\nimport \"crypto/tls\"\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}}\n";
        let f = findings(src);
        assert_eq!(f.len(), 3);
        assert_eq!(f[0].algorithm, Algorithm::Hybrid("x25519-mlkem768".into()));
        assert_eq!(f[1].algorithm, Algorithm::X25519);
        assert_eq!(f[2].algorithm, Algorithm::Ecdh);
        assert!(f.iter().all(|f| f.confidence == Confidence::Medium));
        assert!(f.iter().all(|f| f.symbol.is_none()));
    }

    #[test]
    fn dsa_modulus_is_parsed_from_the_sizes_constant() {
        let src = "package main\nimport \"crypto/dsa\"\nfunc a() { dsa.GenerateParameters(&p, r, dsa.L2048N256) }\n";
        let f = findings(src);
        assert_eq!(f[0].algorithm, Algorithm::Dsa);
        assert_eq!(f[0].params.key_bits, Param::Known(2048));
    }

    #[test]
    fn weak_primitives_are_reported() {
        let src = "package main\nimport (\n\t\"crypto/md5\"\n\t\"crypto/sha1\"\n\t\"crypto/des\"\n\t\"crypto/rc4\"\n)\nfunc a() { md5.Sum(d); sha1.New(); des.NewTripleDESCipher(k); rc4.NewCipher(k) }\n";
        let algos: Vec<_> = findings(src).into_iter().map(|f| f.algorithm).collect();
        assert_eq!(
            algos,
            [
                Algorithm::Md5,
                Algorithm::Sha1,
                Algorithm::TripleDes,
                Algorithm::Rc4
            ]
        );
    }

    #[test]
    fn test_files_are_low_confidence_and_vendor_is_not_handled() {
        let src = "package main\nimport \"crypto/rsa\"\nfunc a() { rsa.GenerateKey(r, 2048) }\n";
        let f = detect("auth/token_test.go", src).findings;
        assert_eq!(f[0].confidence, Confidence::Low);
        assert!(!GoDetector.handles("vendor/x/y.go"));
        assert!(!GoDetector.handles("a/vendor/x.go"));
        assert!(GoDetector.handles("a/b.go"));
        assert!(!GoDetector.handles("a/b.rs"));
    }

    #[test]
    fn syntax_errors_warn_but_still_report_findings() {
        let src = "package main\nimport \"crypto/rsa\"\nfunc a() { rsa.GenerateKey(r, 2048) }\nfunc broken( {\n";
        let d = detect("main.go", src);
        assert_eq!(d.findings.len(), 1);
        assert_eq!(d.warnings.len(), 1);
        assert!(d.warnings[0].contains("syntax errors"));
    }

    #[test]
    fn evidence_hash_and_symbol_survive_line_shifts() {
        let a = findings(
            "package main\nimport \"crypto/rsa\"\nfunc a() { rsa.GenerateKey(r, 2048) }\n",
        );
        let b = findings(
            "package main\n\n\n// moved\nimport \"crypto/rsa\"\nfunc a() {\n\trsa.GenerateKey(r,\n\t\t2048)\n}\n",
        );
        assert_ne!(a[0].location.line, b[0].location.line);
        assert_eq!(a[0].fingerprint(), b[0].fingerprint());
    }

    #[test]
    fn methods_report_their_name_as_the_symbol() {
        let src = "package main\nimport \"crypto/rsa\"\ntype S struct{}\nfunc (s *S) sign() { rsa.SignPSS(r, k, h, d, nil) }\n";
        assert_eq!(findings(src)[0].symbol.as_deref(), Some("sign"));
    }

    #[test]
    fn files_without_crypto_imports_yield_nothing() {
        assert!(findings("package main\nfunc main() { println(1) }\n").is_empty());
    }

    #[test]
    fn go_integer_literals() {
        assert_eq!(parse_go_int("2048"), Some(2048));
        assert_eq!(parse_go_int("0x800"), Some(2048));
        assert_eq!(parse_go_int("0b100"), Some(4));
        assert_eq!(parse_go_int("0o17"), Some(15));
        assert_eq!(parse_go_int("017"), Some(15));
        assert_eq!(parse_go_int("2_048"), Some(2048));
        assert_eq!(parse_go_int("99999999999"), None);
    }
}
