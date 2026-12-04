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
use crate::finding::{
    Algorithm, Confidence, Finding, Location, Param, Params, Usage, evidence_hash,
};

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
        let mut tree = parser
            .parse(source, None)
            .ok_or_else(|| DetectError("the parser produced no tree".into()))?;
        if tree.root_node().has_error() {
            // tree-sitter-go (0.25, the newest) predates Go 1.26 `new(expr)`.
            // Retry with `new(` spelled as a same-length call so every byte
            // offset, and therefore every line and snippet, stays valid.
            if let Some(retry) = rewrite_new_calls(source)
                && let Some(second) = parser.parse(&retry, None)
                && !second.root_node().has_error()
            {
                tree = second;
            }
        }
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
            if node.kind() == "comment" {
                let line = u32::try_from(node.start_position().row + 1).unwrap_or(u32::MAX);
                match crate::suppress::parse_comment(file.text(node), line) {
                    Some(Ok(directive)) => detection.directives.push(directive),
                    Some(Err(why)) => detection
                        .warnings
                        .push(format!("line {line}: invalid vantage:ignore: {why}")),
                    None => {}
                }
            }
            if matches!(
                node.kind(),
                "interpreted_string_literal" | "raw_string_literal"
            ) {
                detection.findings.extend(file.string_finding(node, path));
            }
            if node.kind() == "selector_expression" {
                if let Some(finding) = file.finding_for(node, path, low_confidence) {
                    detection.findings.push(finding);
                }
                detection
                    .findings
                    .extend(file.cipher_suite_findings(node, path, low_confidence));
                detection
                    .findings
                    .extend(file.curve_constant_finding(node, path, low_confidence));
            }
        });
        Ok(detection)
    }
}

/// `source` with each builtin `new(` rewritten to `nex(` (same length), or
/// `None` when there is none. Only used as a parse fallback; text is always
/// read from the original source.
fn rewrite_new_calls(source: &str) -> Option<String> {
    let bytes = source.as_bytes();
    let mut out = bytes.to_vec();
    let mut changed = false;
    let mut at = 0;
    while let Some(found) = source[at..].find("new(") {
        let i = at + found;
        let word_start = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if word_start {
            out[i + 2] = b'x';
            changed = true;
        }
        at = i + 4;
    }
    // Only ASCII bytes were changed, so the result is still valid UTF-8.
    changed.then(|| String::from_utf8(out).expect("ASCII edit keeps UTF-8"))
}

/// The name an unaliased import binds. Go uses the package clause, which by convention is the
/// last path element, except that a major-version suffix (`/v5`, `.v2`) is skipped and a
/// `go-` prefix or `-go` suffix is dropped (`github.com/go-jose/go-jose/v4` is `jose`).
fn default_package_name(path: &str) -> &str {
    let mut elements = path.rsplit('/');
    let mut last = elements.next().unwrap_or(path);
    let is_major = |e: &str| {
        e.strip_prefix('v')
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    if is_major(last)
        && let Some(previous) = elements.next()
    {
        last = previous;
    }
    if let Some((name, version)) = last.rsplit_once(".v")
        && version.bytes().all(|b| b.is_ascii_digit())
    {
        last = name;
    }
    let last = last.strip_prefix("go-").unwrap_or(last);
    last.strip_suffix("-go").unwrap_or(last)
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
            None => default_package_name(path),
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
            if value.kind() == "int_literal"
                && let Some(n) = parse_go_int(self.text(*value))
            {
                self.consts.insert(self.text(*name).to_string(), n);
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

    /// True when a local declaration visible at `ident` binds the same name,
    /// hiding the import (`rsa := ring{}; rsa.GenerateKey()`).
    ///
    /// Walks the enclosing scopes outward and checks only what is in scope at
    /// the use: parameters of enclosing functions, statements of an enclosing
    /// block that come before it, and the header of an enclosing `if`, `for`
    /// or `switch`. A sibling closure's parameter or a later declaration does
    /// not hide the package.
    fn is_shadowed(&self, ident: Node<'_>) -> bool {
        let name = self.text(ident);
        let mut current = ident.parent();
        while let Some(scope) = current {
            if self.scope_binds(scope, ident, name) {
                return true;
            }
            current = scope.parent();
        }
        false
    }

    /// Whether `scope`, an ancestor of `ident`, introduces `name` before `ident`.
    fn scope_binds(&self, scope: Node<'_>, ident: Node<'_>, name: &str) -> bool {
        let before = |n: &Node<'_>| n.end_byte() <= ident.start_byte();
        match scope.kind() {
            "function_declaration" | "method_declaration" | "func_literal" => {
                ["receiver", "parameters", "result"].iter().any(|field| {
                    scope.child_by_field_name(field).is_some_and(|list| {
                        let mut cursor = list.walk();
                        list.named_children(&mut cursor)
                            .any(|param| self.declares(param, name))
                    })
                })
            }
            "statement_list" => {
                let mut cursor = scope.walk();
                scope
                    .named_children(&mut cursor)
                    .filter(before)
                    .any(|stmt| {
                        self.declares(stmt, name) || {
                            // `var a, b = ...` and `const c = ...` hold their names in specs.
                            let mut inner = stmt.walk();
                            matches!(stmt.kind(), "var_declaration" | "const_declaration")
                                && stmt
                                    .named_children(&mut inner)
                                    .any(|spec| self.declares(spec, name))
                        }
                    })
            }
            "if_statement"
            | "switch_statement"
            | "expression_switch_statement"
            | "type_switch_statement"
            | "select_statement" => {
                scope
                    .child_by_field_name("initializer")
                    .is_some_and(|init| self.declares(init, name))
                    || self.declares(scope, name)
            }
            "for_statement" => {
                let mut cursor = scope.walk();
                scope.named_children(&mut cursor).any(|clause| {
                    self.declares(clause, name)
                        || clause
                            .child_by_field_name("initializer")
                            .is_some_and(|init| self.declares(init, name))
                })
            }
            _ => false,
        }
    }

    /// Whether `node` is a declaration that binds `name`.
    fn declares(&self, node: Node<'_>, name: &str) -> bool {
        let names_in = |list: Node<'_>| -> bool {
            if list.kind() == "identifier" {
                return self.text(list) == name;
            }
            let mut cursor = list.walk();
            list.named_children(&mut cursor)
                .any(|c| c.kind() == "identifier" && self.text(c) == name)
        };
        match node.kind() {
            "short_var_declaration" | "range_clause" => {
                node.child_by_field_name("left").is_some_and(names_in)
            }
            "type_switch_statement" => node.child_by_field_name("alias").is_some_and(names_in),
            "var_spec"
            | "const_spec"
            | "parameter_declaration"
            | "variadic_parameter_declaration" => {
                let mut cursor = node.walk();
                node.children_by_field_name("name", &mut cursor)
                    .any(|c| self.text(c) == name)
            }
            _ => false,
        }
    }

    /// Resolve a `pkg.Function` selector to a rule and its package/function.
    fn resolve_selector(&self, selector: Node<'_>) -> Option<(&str, &str, &'static Rule)> {
        let operand = selector.child_by_field_name("operand")?;
        let field = selector.child_by_field_name("field")?;
        let package = self.package_of(operand)?;
        let function = self.text(field);
        let rule = go_rules::find(package, function)?;
        // Only now, for a real crypto candidate: the scope scan walks a whole function.
        if self.is_shadowed(operand) {
            return None;
        }
        Some((package, function, rule))
    }

    fn finding_for(&self, selector: Node<'_>, path: &str, low_confidence: bool) -> Option<Finding> {
        let (package, function, rule) = self.resolve_selector(selector)?;
        let call = enclosing_call(selector);
        let anchor = call.unwrap_or(selector);
        // `mldsa.MLDSA65()` handed straight to another call is that call's parameter, which its
        // own rule already reads; reporting it too would count one use twice.
        if package == "crypto/mldsa"
            && function.starts_with("MLDSA")
            && anchor.parent().is_some_and(|p| p.kind() == "argument_list")
        {
            return None;
        }

        let confidence = if low_confidence {
            Confidence::Low
        } else if call.is_some() {
            Confidence::High
        } else {
            Confidence::Medium
        };
        let short = rule.package.rsplit('/').next().unwrap_or(rule.package);

        Some(self.build_finding(
            &format!("go.{short}.{function}"),
            rule.algorithm.to_algorithm(),
            rule.usage,
            self.resolve_params(rule, call),
            confidence,
            selector,
            anchor,
            path,
        ))
    }

    /// An exact SSH or JOSE algorithm name as a string literal: weaker evidence than a call
    /// (it may be a label or a log line), so always low confidence.
    fn string_finding(&self, node: Node<'_>, path: &str) -> Option<Finding> {
        if node
            .parent()
            .is_some_and(|p| p.kind().starts_with("import_spec"))
        {
            return None;
        }
        let raw = self.text(node);
        let body = raw
            .strip_prefix('"')
            .and_then(|r| r.strip_suffix('"'))
            .or_else(|| raw.strip_prefix('`').and_then(|r| r.strip_suffix('`')))?;
        let (kind, algorithm, curve, bits) = go_rules::string_literal_algorithm(body)?;
        let mut params = Params::unknown();
        if let Some(c) = curve {
            params.curve = Param::Known(c.to_string());
        }
        if let Some(b) = bits {
            params.key_bits = Param::Known(b);
        }
        Some(self.build_finding(
            &format!("go.string.{kind}.{body}"),
            algorithm,
            Usage::Other,
            params,
            Confidence::Low,
            node,
            node,
            path,
        ))
    }

    /// Findings for a `tls.TLS_*` cipher-suite constant: one per algorithm the name contains.
    fn cipher_suite_findings(
        &self,
        selector: Node<'_>,
        path: &str,
        low_confidence: bool,
    ) -> Vec<Finding> {
        let (Some(operand), Some(field)) = (
            selector.child_by_field_name("operand"),
            selector.child_by_field_name("field"),
        ) else {
            return Vec::new();
        };
        let name = self.text(field);
        if !name.starts_with("TLS_") || self.package_of(operand) != Some("crypto/tls") {
            return Vec::new();
        }
        let algorithms = go_rules::cipher_suite_algorithms(name);
        if algorithms.is_empty() || self.is_shadowed(operand) {
            return Vec::new();
        }
        let confidence = if low_confidence {
            Confidence::Low
        } else {
            Confidence::Medium
        };
        // Anchored at the constant itself: it usually sits in a list, not in a call.
        algorithms
            .into_iter()
            .map(|(algorithm, usage)| {
                self.build_finding(
                    &format!("go.tls.{name}"),
                    algorithm,
                    usage,
                    Params::unknown(),
                    confidence,
                    selector,
                    selector,
                    path,
                )
            })
            .collect()
    }

    /// `elliptic.P256()` used as a value (a struct field, a return, an assignment).
    ///
    /// Passed straight into a call it is skipped: the callee's own rule already
    /// reads the curve from it, so reporting it again would double count. The
    /// curve says nothing about ECDSA versus ECDH; both share one exposure, and
    /// it is reported as ECDSA (D-014).
    fn curve_constant_finding(
        &self,
        selector: Node<'_>,
        path: &str,
        low_confidence: bool,
    ) -> Option<Finding> {
        let (Some(operand), Some(field)) = (
            selector.child_by_field_name("operand"),
            selector.child_by_field_name("field"),
        ) else {
            return None;
        };
        if self.package_of(operand)? != "crypto/elliptic" {
            return None;
        }
        let curve = go_rules::elliptic_curve_name(self.text(field))?;
        let value = enclosing_call(selector).unwrap_or(selector);
        if value.parent().is_some_and(|p| p.kind() == "argument_list") || self.is_shadowed(operand)
        {
            return None;
        }
        let confidence = if low_confidence {
            Confidence::Low
        } else {
            Confidence::Medium
        };
        let mut params = Params::unknown();
        params.curve = Param::Known(curve.to_string());
        Some(self.build_finding(
            &format!("go.elliptic.{}", self.text(field)),
            Algorithm::Ecdsa,
            Usage::Other,
            params,
            confidence,
            selector,
            value,
            path,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_finding(
        &self,
        rule_id: &str,
        algorithm: Algorithm,
        usage: Usage,
        params: Params,
        confidence: Confidence,
        selector: Node<'_>,
        anchor: Node<'_>,
        path: &str,
    ) -> Finding {
        let position = anchor.start_position();
        let line = u32::try_from(position.row + 1).unwrap_or(u32::MAX);
        let column = u32::try_from(position.column + 1).unwrap_or(u32::MAX);
        let mut finding = Finding::new(
            rule_id,
            algorithm,
            usage,
            params,
            confidence,
            Location::new(path, line, Some(column)),
        );
        finding.symbol = enclosing_symbol(selector, self);
        finding.evidence_hash = Some(evidence_hash(self.text(anchor)));
        finding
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
            ParamSource::MlDsaSetArg(i) => {
                if let Some(set) = call
                    .and_then(|c| argument(c, i))
                    .and_then(|a| self.mldsa_parameter_set(a))
                {
                    params.parameter_set = Param::Known(set.to_string());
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
    /// For a call `pkg.Func(...)` where `pkg` is the import of `package` (and
    /// not shadowed), the text of `Func`.
    fn package_call(&self, node: Node<'_>, package: &str) -> Option<&str> {
        if node.kind() != "call_expression" {
            return None;
        }
        let selector = node.child_by_field_name("function")?;
        let operand = selector.child_by_field_name("operand")?;
        let field = selector.child_by_field_name("field")?;
        (self.package_of(operand)? == package && !self.is_shadowed(operand))
            .then(|| self.text(field))
    }

    /// `elliptic.P256()` as the curve `P-256`.
    fn elliptic_curve(&self, node: Node<'_>) -> Option<&'static str> {
        go_rules::elliptic_curve_name(self.package_call(node, "crypto/elliptic")?)
    }

    /// `mldsa.MLDSA65()` as the parameter set `ML-DSA-65`.
    fn mldsa_parameter_set(&self, node: Node<'_>) -> Option<&'static str> {
        go_rules::mldsa_parameter_set(self.package_call(node, "crypto/mldsa")?)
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
    fn unaliased_imports_bind_the_package_name_not_the_version_suffix() {
        for (path, name) in [
            ("crypto/rsa", "rsa"),
            ("github.com/golang-jwt/jwt/v5", "jwt"),
            ("github.com/go-jose/go-jose/v4", "jose"),
            ("gopkg.in/square/go-jose.v2", "jose"),
            ("golang.org/x/crypto/ssh", "ssh"),
            ("github.com/x/foo-go", "foo"),
        ] {
            assert_eq!(default_package_name(path), name, "{path}");
        }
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
    fn a_local_variable_shadowing_the_import_is_not_a_finding() {
        for src in [
            "package p\nimport \"crypto/rsa\"\nfunc a() { rsa := ring{}; rsa.GenerateKey(1, 2) }\n",
            "package p\nimport \"crypto/rsa\"\nfunc a(rsa ring) { rsa.GenerateKey(1, 2) }\n",
            "package p\nimport \"crypto/rsa\"\nfunc a() { var rsa ring; rsa.GenerateKey(1, 2) }\n",
            "package p\nimport \"crypto/rsa\"\nfunc a(xs []ring) { for _, rsa := range xs { rsa.GenerateKey(1, 2) } }\n",
            "package p\nimport \"crypto/rsa\"\nfunc a(x any) { switch rsa := x.(type) { case ring: rsa.GenerateKey(1, 2) } }\n",
            "package p\nimport \"crypto/rsa\"\nfunc a() { f := func(rsa ring) { rsa.GenerateKey(1, 2) }; f(ring{}) }\n",
        ] {
            assert!(findings(src).is_empty(), "{src}");
        }
    }

    #[test]
    fn shadowing_in_one_function_does_not_hide_the_import_in_another() {
        let src = "package p\nimport \"crypto/rsa\"\nfunc a() { rsa := ring{}; rsa.GenerateKey(1, 2) }\nfunc b() { rsa.GenerateKey(r, 2048) }\n";
        let f = findings(src);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].location.line, 4);
    }

    #[test]
    fn mldsa_rules_read_the_parameter_set_from_the_constructor() {
        let src = "package p\nimport \"crypto/mldsa\"\nfunc a(p mldsa.Parameters) {\n\tmldsa.GenerateKey(mldsa.MLDSA65())\n\tmldsa.NewPrivateKey(mldsa.MLDSA87(), seed)\n\tmldsa.GenerateKey(p)\n\tmldsa.Verify(pub, msg, sig, nil)\n}\n";
        let f = findings(src);
        assert_eq!(f.len(), 4, "{f:?}");
        assert_eq!(f[0].rule_id, "go.mldsa.GenerateKey");
        assert_eq!(f[0].algorithm, Algorithm::MlDsa);
        assert_eq!(f[0].params.parameter_set, Param::Known("ML-DSA-65".into()));
        assert_eq!(f[1].params.parameter_set, Param::Known("ML-DSA-87".into()));
        assert_eq!(f[2].params.parameter_set, Param::Unknown);
        assert_eq!(f[3].rule_id, "go.mldsa.Verify");
    }

    #[test]
    fn ecdsa_key_parsing_and_elliptic_generate_key_read_the_curve() {
        let src = "package p\nimport (\n\t\"crypto/ecdsa\"\n\t\"crypto/elliptic\"\n)\nfunc a() {\n\tecdsa.ParseUncompressedPublicKey(elliptic.P256(), b)\n\telliptic.GenerateKey(elliptic.P384(), r)\n}\n";
        let f = findings(src);
        assert_eq!(f.len(), 2, "{f:?}");
        assert_eq!(f[0].params.curve, Param::Known("P-256".into()));
        assert_eq!(f[1].algorithm, Algorithm::Ecdh);
        assert_eq!(f[1].params.curve, Param::Known("P-384".into()));
    }

    #[test]
    fn a_sibling_closure_parameter_does_not_hide_the_package() {
        let src = "package p\nimport \"crypto/rsa\"\nfunc f() {\n\tg := func(rsa ring) { rsa.Noop() }\n\t_ = g\n\trsa.GenerateKey(r, 1024)\n}\n";
        let f = findings(src);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].params.key_bits, Param::Known(1024));
    }

    #[test]
    fn a_declaration_after_the_use_does_not_hide_the_package() {
        let src = "package p\nimport \"crypto/rsa\"\nfunc f() {\n\trsa.GenerateKey(r, 2048)\n\trsa := ring{}\n\t_ = rsa\n}\n";
        assert_eq!(findings(src).len(), 1);
    }

    #[test]
    fn a_binding_in_an_unrelated_if_branch_does_not_hide_the_package() {
        let src = "package p\nimport \"crypto/rsa\"\nfunc f(c bool) {\n\tif c {\n\t\trsa := ring{}\n\t\t_ = rsa\n\t}\n\trsa.GenerateKey(r, 2048)\n}\n";
        assert_eq!(findings(src).len(), 1);
    }

    #[test]
    fn an_if_initializer_and_enclosing_block_binding_do_hide_it() {
        for src in [
            "package p\nimport \"crypto/rsa\"\nfunc f() {\n\tif rsa := mk(); rsa != nil { rsa.GenerateKey(r, 2048) }\n}\n",
            "package p\nimport \"crypto/rsa\"\nfunc f() {\n\tvar rsa ring\n\tif true { rsa.GenerateKey(r, 2048) }\n}\n",
        ] {
            assert!(findings(src).is_empty(), "{src}");
        }
    }

    #[test]
    fn a_shadowed_parameter_set_helper_is_not_resolved() {
        let src = "package p\nimport \"crypto/mldsa\"\nfunc f(mldsa cfg) {\n}\nfunc g() {\n\tmldsa := cfg{}\n\tmldsa.GenerateKey(mldsa.MLDSA65())\n}\n";
        assert!(findings(src).is_empty());
    }

    #[test]
    fn a_cipher_suite_constant_yields_one_finding_per_named_algorithm() {
        let src = "package p\nimport \"crypto/tls\"\nvar s = []uint16{\n\ttls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,\n\ttls.TLS_AES_128_GCM_SHA256,\n\ttls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,\n}\n";
        let d = detect("a.go", src);
        let got: Vec<(u32, String)> = d
            .findings
            .iter()
            .map(|f| (f.location.line, f.algorithm.name()))
            .collect();
        assert_eq!(
            got,
            [
                (4, "ecdh".to_string()),
                (4, "rsa".to_string()),
                (6, "rsa".to_string()),
                (6, "3des".to_string())
            ]
        );
    }

    #[test]
    fn a_shadowed_tls_package_has_no_cipher_suite_findings() {
        let src = "package p\nimport \"crypto/tls\"\nfunc f(tls struct{ TLS_RSA_WITH_RC4_128_SHA int }) { _ = tls.TLS_RSA_WITH_RC4_128_SHA }\nvar _ = tls.Config{}\n";
        assert!(detect("a.go", src).findings.is_empty());
    }

    #[test]
    fn a_curve_value_is_reported_once_and_a_curve_argument_is_not_double_counted() {
        let src = "package p\nimport (\n\t\"crypto/ecdsa\"\n\t\"crypto/elliptic\"\n)\nfunc f(r R) {\n\tecdsa.GenerateKey(elliptic.P256(), r)\n\t_ = ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P384()}}\n}\n";
        let d = detect("a.go", src);
        let got: Vec<(u32, &str)> = d
            .findings
            .iter()
            .map(|f| (f.location.line, f.rule_id.as_str()))
            .collect();
        assert_eq!(got, [(7, "go.ecdsa.GenerateKey"), (8, "go.elliptic.P384")]);
    }

    #[test]
    fn go_1_26_new_with_an_expression_parses_without_a_syntax_warning() {
        let src = "package p\nimport \"crypto/rsa\"\nfunc f() {\n\tx := new(10)\n\ty := new(uint64(2))\n\t_, _ = x, y\n\trsa.GenerateKey(r, 2048)\n}\n";
        let d = detect("a.go", src);
        assert!(d.warnings.is_empty(), "{:?}", d.warnings);
        assert_eq!(d.findings.len(), 1);
        assert_eq!(d.findings[0].location.line, 7);
    }

    #[test]
    fn a_genuine_syntax_error_still_warns_and_new_of_a_type_is_untouched() {
        let d = detect(
            "a.go",
            "package p\nfunc f() { p := new(int); _ = p; if { }\n",
        );
        assert_eq!(d.warnings.len(), 1);
        let src = "package p\nfunc f() { _ = new(int); renew(1) }\n";
        assert!(rewrite_new_calls(src).unwrap().contains("nex(int)"));
        assert!(rewrite_new_calls(src).unwrap().contains("renew(1)"));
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
