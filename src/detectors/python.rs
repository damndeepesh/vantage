//! Python source detector (experimental: not yet measured against a labelled corpus).
//!
//! Parses with tree-sitter, resolves imports to fully qualified names, and matches calls
//! against the rule table. Parameters come from literals and module-level integer
//! constants; anything else stays `unknown`. Imports are collected file-wide (an import
//! inside a function is treated as visible everywhere), and a name rebound in the
//! enclosing function is not treated as the import.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use tree_sitter::{Node, Parser};

use super::python_rules::{self as rules, Choice, Param as Source, Rule};
use crate::detector::{DetectError, Detection, Detector};
use crate::finding::{Algorithm, Confidence, Finding, Location, Param, Params, evidence_hash};

pub struct PythonDetector;

impl Detector for PythonDetector {
    fn id(&self) -> &'static str {
        "python"
    }

    fn handles(&self, path: &str) -> bool {
        path.ends_with(".py") && !is_environment(path)
    }

    fn detect(&self, path: &str, source: &str) -> Result<Detection, DetectError> {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .map_err(|e| DetectError(format!("cannot load the Python grammar: {e}")))?;
        let tree = parser
            .parse(source, None)
            .ok_or_else(|| DetectError("the parser produced no tree".into()))?;
        let root = tree.root_node();
        let file = File::new(root, source.as_bytes());
        let low_confidence = is_test_file(path);
        let mut detection = Detection::default();
        if root.has_error() {
            detection
                .warnings
                .push("syntax errors; results may be incomplete".into());
        }
        for_each_node(root, |node| match node.kind() {
            "comment" => {
                let line = u32::try_from(node.start_position().row + 1).unwrap_or(u32::MAX);
                match crate::suppress::parse_comment(file.text(node), line) {
                    Some(Ok(directive)) => detection.directives.push(directive),
                    Some(Err(why)) => detection
                        .warnings
                        .push(format!("line {line}: invalid vantage:ignore: {why}")),
                    None => {}
                }
            }
            "call" => detection
                .findings
                .extend(file.findings_for(node, path, low_confidence)),
            _ => {}
        });
        Ok(detection)
    }
}

/// Installed packages and virtual environments are not the project's own choices.
fn is_environment(path: &str) -> bool {
    path.split('/')
        .any(|part| matches!(part, "site-packages" | ".venv" | "venv" | "__pypackages__"))
}

fn is_test_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.starts_with("test_")
        || name.ends_with("_test.py")
        || name == "conftest.py"
        || path.split('/').any(|p| p == "tests" || p == "test")
}

struct File<'s> {
    source: &'s [u8],
    /// Local name to the fully qualified name it was imported as.
    imports: HashMap<String, String>,
    /// Module-level `NAME = <int>` constants.
    consts: HashMap<String, u32>,
    /// Names bound inside each function, computed once per function (keyed by node id).
    bindings: RefCell<HashMap<usize, HashSet<String>>>,
}

impl<'s> File<'s> {
    fn new(root: Node<'_>, source: &'s [u8]) -> Self {
        let mut file = File {
            source,
            imports: HashMap::new(),
            consts: HashMap::new(),
            bindings: RefCell::new(HashMap::new()),
        };
        for_each_node(root, |node| match node.kind() {
            "import_statement" => file.record_import(node),
            "import_from_statement" => file.record_from_import(node),
            _ => {}
        });
        let mut cursor = root.walk();
        for statement in root.named_children(&mut cursor) {
            file.record_const(statement);
        }
        file
    }

    fn text(&self, node: Node<'_>) -> &str {
        node.utf8_text(self.source).unwrap_or("")
    }

    fn bind(&mut self, local: &str, full: &str) {
        let full = full
            .strip_prefix("Cryptodome")
            .map_or_else(|| full.to_string(), |rest| format!("Crypto{rest}"));
        self.imports.insert(local.to_string(), full);
    }

    /// `import a.b.c` binds `a`; `import a.b.c as x` binds `x` to `a.b.c`.
    fn record_import(&mut self, node: Node<'_>) {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            match child.kind() {
                "dotted_name" => {
                    let full = self.text(child).to_string();
                    let first = full.split('.').next().unwrap_or(&full).to_string();
                    self.bind(&first, &first);
                }
                "aliased_import" => {
                    let (Some(name), Some(alias)) = (
                        child.child_by_field_name("name"),
                        child.child_by_field_name("alias"),
                    ) else {
                        continue;
                    };
                    let (name, alias) = (self.text(name).to_string(), self.text(alias).to_string());
                    self.bind(&alias, &name);
                }
                _ => {}
            }
        }
    }

    /// `from a.b import c [as d]` binds `c` (or `d`) to `a.b.c`.
    fn record_from_import(&mut self, node: Node<'_>) {
        let Some(module) = node.child_by_field_name("module_name") else {
            return;
        };
        let module = self.text(module).to_string();
        if module.starts_with('.') {
            return; // relative import: a project module, not a crypto package
        }
        let mut cursor = node.walk();
        for child in node.children_by_field_name("name", &mut cursor) {
            let (name, local) = match child.kind() {
                "dotted_name" => {
                    let n = self.text(child).to_string();
                    (n.clone(), n)
                }
                "aliased_import" => {
                    let (Some(n), Some(a)) = (
                        child.child_by_field_name("name"),
                        child.child_by_field_name("alias"),
                    ) else {
                        continue;
                    };
                    (self.text(n).to_string(), self.text(a).to_string())
                }
                _ => continue,
            };
            self.bind(&local, &format!("{module}.{name}"));
        }
    }

    fn record_const(&mut self, statement: Node<'_>) {
        if statement.kind() != "expression_statement" {
            return;
        }
        let Some(assign) = statement
            .named_child(0)
            .filter(|n| n.kind() == "assignment")
        else {
            return;
        };
        let (Some(left), Some(right)) = (
            assign.child_by_field_name("left"),
            assign.child_by_field_name("right"),
        ) else {
            return;
        };
        if left.kind() == "identifier"
            && let Some(n) = parse_int(self.text(right), right.kind())
        {
            self.consts.insert(self.text(left).to_string(), n);
        }
    }

    /// `rsa.generate_private_key` as `cryptography....rsa.generate_private_key`.
    fn qualified(&self, callee: Node<'_>) -> Option<(String, String)> {
        let mut parts = Vec::new();
        let mut node = callee;
        loop {
            match node.kind() {
                "attribute" => {
                    parts.push(
                        self.text(node.child_by_field_name("attribute")?)
                            .to_string(),
                    );
                    node = node.child_by_field_name("object")?;
                }
                "identifier" => {
                    let root = self.text(node).to_string();
                    parts.reverse();
                    let base = self.imports.get(&root)?;
                    let mut full = base.clone();
                    for p in parts {
                        full.push('.');
                        full.push_str(&p);
                    }
                    return Some((root, full));
                }
                _ => return None,
            }
        }
    }

    fn findings_for(&self, call: Node<'_>, path: &str, low_confidence: bool) -> Vec<Finding> {
        let Some(callee) = call.child_by_field_name("function") else {
            return Vec::new();
        };
        let Some((root, full)) = self.qualified(callee) else {
            return Vec::new();
        };
        let Some(rule) = rules::find(&full) else {
            return Vec::new();
        };
        if self.is_shadowed(call, &root) {
            return Vec::new();
        }
        let confidence = if low_confidence {
            Confidence::Low
        } else {
            Confidence::High
        };
        let make = |algorithm: Algorithm, params: Params| {
            self.build(rule, &full, algorithm, params, confidence, call, path)
        };
        match &rule.choice {
            Choice::Fixed(a) => vec![make(a.clone(), self.params(rule, call))],
            Choice::HashName => self
                .argument(call, Some(0), "name")
                .and_then(|n| self.string(n))
                .and_then(|name| match name.to_ascii_lowercase().as_str() {
                    "md5" => Some(Algorithm::Md5),
                    "sha1" | "sha-1" => Some(Algorithm::Sha1),
                    _ => None,
                })
                .map(|a| vec![make(a, Params::unknown())])
                .unwrap_or_default(),
            Choice::JwtEncode => self
                .argument(call, Some(2), "algorithm")
                .and_then(|n| self.string(n))
                .and_then(|name| self.jose(&name))
                .map(|(a, p)| vec![make(a, p)])
                .unwrap_or_default(),
            Choice::JwtDecode => {
                let Some(list) = self.argument(call, None, "algorithms") else {
                    return Vec::new();
                };
                let mut cursor = list.walk();
                list.named_children(&mut cursor)
                    .filter_map(|n| self.string(n))
                    .filter_map(|name| self.jose(&name))
                    .map(|(a, p)| make(a, p))
                    .collect()
            }
        }
    }

    fn jose(&self, name: &str) -> Option<(Algorithm, Params)> {
        let (a, curve) = rules::jose_algorithm(name)?;
        let mut params = Params::unknown();
        if let Some(c) = curve {
            params.curve = Param::Known(c.to_string());
        }
        Some((a, params))
    }

    fn params(&self, rule: &Rule, call: Node<'_>) -> Params {
        let mut params = Params::unknown();
        match rule.param {
            Source::None => {}
            Source::KeyBits(index, keyword) => {
                if let Some(bits) = self
                    .argument(call, Some(index), keyword)
                    .and_then(|n| self.int(n))
                {
                    params.key_bits = Param::Known(bits);
                }
            }
            Source::Curve(index, keyword) => {
                if let Some(node) = self.argument(call, index, keyword) {
                    // `ec.SECP256R1()` (cryptography) or "P-256" (PyCryptodome).
                    let name = match node.kind() {
                        "call" => node.child_by_field_name("function").and_then(|f| {
                            f.child_by_field_name("attribute")
                                .or(Some(f))
                                .map(|n| self.text(n).to_string())
                        }),
                        _ => self.string(node),
                    };
                    if let Some(curve) = name.as_deref().and_then(rules::curve_name) {
                        params.curve = Param::Known(curve.to_string());
                    }
                }
            }
        }
        params
    }

    /// Positional argument `index` or keyword `name`.
    fn argument<'t>(&self, call: Node<'t>, index: Option<usize>, name: &str) -> Option<Node<'t>> {
        let args = call.child_by_field_name("arguments")?;
        let mut cursor = args.walk();
        let mut position = 0;
        for arg in args.named_children(&mut cursor) {
            match arg.kind() {
                "comment" => {}
                "keyword_argument" => {
                    if arg
                        .child_by_field_name("name")
                        .is_some_and(|n| self.text(n) == name)
                    {
                        return arg.child_by_field_name("value");
                    }
                }
                "list_splat" | "dictionary_splat" => return None, // arguments unknowable
                _ => {
                    if Some(position) == index {
                        return Some(arg);
                    }
                    position += 1;
                }
            }
        }
        None
    }

    fn int(&self, node: Node<'_>) -> Option<u32> {
        match node.kind() {
            "integer" => parse_int(self.text(node), "integer"),
            "identifier" => self.consts.get(self.text(node)).copied(),
            _ => None,
        }
    }

    fn string(&self, node: Node<'_>) -> Option<String> {
        if node.kind() != "string" {
            return None;
        }
        let raw = self.text(node);
        // Only plain literals: no f-strings, byte strings or implicit concatenation.
        let body = raw
            .strip_prefix('"')
            .and_then(|r| r.strip_suffix('"'))
            .or_else(|| raw.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')))?;
        (!body.contains(['"', '\'', '\\', '{'])).then(|| body.to_string())
    }

    /// True when `name` is rebound (parameter or assignment) in an enclosing function.
    fn is_shadowed(&self, node: Node<'_>, name: &str) -> bool {
        let mut current = node.parent();
        while let Some(n) = current {
            if n.kind() == "function_definition" && self.binds(n, name) {
                return true;
            }
            current = n.parent();
        }
        false
    }

    fn binds(&self, function: Node<'_>, name: &str) -> bool {
        if let Some(names) = self.bindings.borrow().get(&function.id()) {
            return names.contains(name);
        }
        let mut bound = HashSet::new();
        for_each_node(function, |n| match n.kind() {
            "parameters" | "lambda_parameters" => {
                let mut cursor = n.walk();
                for p in n.named_children(&mut cursor) {
                    if let Some(id) = parameter_name(p) {
                        bound.insert(self.text(id).to_string());
                    }
                }
            }
            "assignment" | "augmented_assignment" | "for_statement" | "as_pattern" => {
                if let Some(left) = n
                    .child_by_field_name("left")
                    .or_else(|| n.child_by_field_name("alias"))
                    && left.kind() == "identifier"
                {
                    bound.insert(self.text(left).to_string());
                }
            }
            _ => {}
        });
        let found = bound.contains(name);
        self.bindings.borrow_mut().insert(function.id(), bound);
        found
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        &self,
        rule: &Rule,
        full: &str,
        algorithm: Algorithm,
        params: Params,
        confidence: Confidence,
        call: Node<'_>,
        path: &str,
    ) -> Finding {
        let mut parts = full.rsplit('.');
        let function = parts.next().unwrap_or(full);
        let module = parts.next().unwrap_or("");
        let position = call.start_position();
        let mut finding = Finding::new(
            &format!("py.{module}.{function}"),
            algorithm,
            rule.usage,
            params,
            confidence,
            Location::new(
                path,
                u32::try_from(position.row + 1).unwrap_or(u32::MAX),
                Some(u32::try_from(position.column + 1).unwrap_or(u32::MAX)),
            ),
        );
        finding.symbol = enclosing_symbol(call, self);
        finding.evidence_hash = Some(evidence_hash(self.text(call)));
        finding
    }
}

fn parameter_name(parameter: Node<'_>) -> Option<Node<'_>> {
    match parameter.kind() {
        "identifier" => Some(parameter),
        "default_parameter" | "typed_parameter" | "typed_default_parameter" => parameter
            .child_by_field_name("name")
            .or_else(|| parameter.named_child(0))
            .filter(|n| n.kind() == "identifier"),
        _ => None,
    }
}

fn enclosing_symbol(node: Node<'_>, file: &File<'_>) -> Option<String> {
    let mut names = Vec::new();
    let mut current = node.parent();
    while let Some(n) = current {
        if matches!(n.kind(), "function_definition" | "class_definition")
            && let Some(name) = n.child_by_field_name("name")
        {
            names.push(file.text(name).to_string());
        }
        current = n.parent();
    }
    names.reverse();
    (!names.is_empty()).then(|| names.join("."))
}

fn parse_int(text: &str, kind: &str) -> Option<u32> {
    if kind != "integer" {
        return None;
    }
    let clean: String = text
        .chars()
        .filter(|c| *c != '_')
        .collect::<String>()
        .to_ascii_lowercase();
    if let Some(hex) = clean.strip_prefix("0x") {
        u32::from_str_radix(hex, 16).ok()
    } else if let Some(bin) = clean.strip_prefix("0b") {
        u32::from_str_radix(bin, 2).ok()
    } else if let Some(oct) = clean.strip_prefix("0o") {
        u32::from_str_radix(oct, 8).ok()
    } else {
        clean.parse().ok()
    }
}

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

    fn run(path: &str, source: &str) -> Detection {
        PythonDetector.detect(path, source).unwrap()
    }

    fn found(source: &str) -> Vec<(String, String, Params)> {
        run("app.py", source)
            .findings
            .into_iter()
            .map(|f| (f.rule_id, f.algorithm.name(), f.params))
            .collect()
    }

    #[test]
    fn rsa_key_size_is_read_from_positional_keyword_and_constant() {
        let src = "from cryptography.hazmat.primitives.asymmetric import rsa\nBITS = 3072\n\
                   a = rsa.generate_private_key(65537, 2048)\n\
                   b = rsa.generate_private_key(public_exponent=65537, key_size=4096)\n\
                   c = rsa.generate_private_key(65537, BITS)\n\
                   d = rsa.generate_private_key(65537, size)\n";
        let f = found(src);
        let bits: Vec<_> = f.iter().map(|x| x.2.key_bits.clone()).collect();
        assert_eq!(
            bits,
            [
                Param::Known(2048),
                Param::Known(4096),
                Param::Known(3072),
                Param::Unknown
            ]
        );
        assert_eq!(f[0].0, "py.rsa.generate_private_key");
    }

    #[test]
    fn imports_resolve_through_every_spelling() {
        for src in [
            "import hashlib\nhashlib.md5(b'x')\n",
            "import hashlib as h\nh.md5(b'x')\n",
            "from hashlib import md5\nmd5(b'x')\n",
            "from hashlib import md5 as m\nm(b'x')\n",
        ] {
            let f = found(src);
            assert_eq!(f.len(), 1, "{src}");
            assert_eq!(f[0].1, "md5");
        }
        let f = found(
            "import cryptography.hazmat.primitives.hashes\ncryptography.hazmat.primitives.hashes.SHA1()\n",
        );
        assert_eq!(f[0].1, "sha1");
    }

    #[test]
    fn hashlib_new_reads_a_literal_name_and_never_guesses() {
        let f = found(
            "import hashlib\nhashlib.new('md5')\nhashlib.new(\"SHA1\")\nhashlib.new('sha256')\nhashlib.new(name)\nhashlib.new(f'{x}')\n",
        );
        let algs: Vec<_> = f.iter().map(|x| x.1.as_str()).collect();
        assert_eq!(algs, ["md5", "sha1"]);
    }

    #[test]
    fn elliptic_curves_and_pycryptodome_names() {
        let f = found(
            "from cryptography.hazmat.primitives.asymmetric import ec\nec.generate_private_key(ec.SECP384R1())\nec.generate_private_key(curve)\n",
        );
        assert_eq!(f[0].2.curve, Param::Known("P-384".into()));
        assert_eq!(f[1].2.curve, Param::Unknown);
        let f = found(
            "from Cryptodome.PublicKey import ECC, RSA\nECC.generate(curve='P-256')\nRSA.generate(bits=1024)\n",
        );
        assert_eq!(f[0].2.curve, Param::Known("P-256".into()));
        assert_eq!(f[1].2.key_bits, Param::Known(1024));
    }

    #[test]
    fn pycryptodome_legacy_ciphers_and_hashes() {
        let f = found(
            "from Crypto.Cipher import DES, DES3, ARC4\nfrom Crypto.Hash import MD5, SHA1\nDES.new(k, DES.MODE_ECB)\nDES3.new(k)\nARC4.new(k)\nMD5.new()\nSHA1.new()\n",
        );
        let algs: Vec<_> = f.iter().map(|x| x.1.as_str()).collect();
        assert_eq!(algs, ["des", "3des", "rc4", "md5", "sha1"]);
    }

    #[test]
    fn jwt_algorithms_come_from_literals_and_hmac_is_ignored() {
        let f = found(
            "import jwt\njwt.encode(p, k, algorithm='RS256')\njwt.encode(p, k, 'ES384')\njwt.encode(p, k, algorithm='HS256')\njwt.decode(t, k, algorithms=['RS256', 'ES256', 'HS256'])\n",
        );
        let algs: Vec<_> = f.iter().map(|x| x.1.as_str()).collect();
        assert_eq!(algs, ["rsa", "ecdsa", "rsa", "ecdsa"]);
        assert_eq!(f[1].2.curve, Param::Known("P-384".into()));
    }

    #[test]
    fn look_alikes_and_rebound_names_are_not_findings() {
        // Not imported from a crypto package.
        assert!(
            found("import myhash\nmyhash.md5(b'x')\nrsa.generate_private_key(1, 2048)\n")
                .is_empty()
        );
        // A parameter named like the import.
        assert!(
            found("import hashlib\ndef f(hashlib):\n    return hashlib.md5(b'x')\n").is_empty()
        );
        // A local assignment.
        assert!(
            found("import hashlib\ndef f():\n    hashlib = Foo()\n    return hashlib.md5(b'x')\n")
                .is_empty()
        );
        // Comments and strings.
        assert!(found("import hashlib\n# hashlib.md5(x)\ns = \"hashlib.md5(x)\"\n").is_empty());
        // Relative imports are project modules.
        assert!(found("from . import hashlib\nhashlib.md5(b'x')\n").is_empty());
        // Unpacked arguments make the parameter unknowable, not guessed.
        let f = found(
            "from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(*args)\n",
        );
        assert_eq!(f[0].2.key_bits, Param::Unknown);
    }

    #[test]
    fn tests_are_low_confidence_and_environments_are_skipped() {
        let d = run("tests/test_a.py", "import hashlib\nhashlib.md5(b'x')\n");
        assert_eq!(d.findings[0].confidence, Confidence::Low);
        assert!(!PythonDetector.handles("venv/lib/python3.12/site-packages/x.py"));
        assert!(!PythonDetector.handles(".venv/a.py"));
        assert!(PythonDetector.handles("src/a.py"));
        assert!(!PythonDetector.handles("src/a.pyc"));
    }

    #[test]
    fn symbol_survives_line_shifts_and_suppressions_use_hash_comments() {
        let a = run(
            "a.py",
            "import hashlib\nclass C:\n    def m(self):\n        hashlib.md5(b'x')\n",
        );
        let b = run(
            "a.py",
            "import hashlib\n\n\n# moved\nclass C:\n    def m(self):\n        hashlib.md5(b'x')\n",
        );
        assert_eq!(a.findings[0].symbol.as_deref(), Some("C.m"));
        assert_eq!(a.findings[0].fingerprint(), b.findings[0].fingerprint());
        let d = run(
            "a.py",
            "import hashlib\n# vantage:ignore py.hashlib.md5 reason=\"legacy checksum\"\nhashlib.md5(b'x')\n",
        );
        assert_eq!(d.directives.len(), 1);
        assert_eq!(d.directives[0].rule, "py.hashlib.md5");
    }

    #[test]
    fn a_function_full_of_crypto_calls_is_scanned_in_linear_time() {
        let mut src = String::from("import hashlib\ndef f():\n");
        for _ in 0..20_000 {
            src.push_str("    hashlib.md5(b'x')\n");
        }
        let start = std::time::Instant::now();
        assert_eq!(run("a.py", &src).findings.len(), 20_000);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn a_syntax_error_is_a_warning_not_silence() {
        let d = run("a.py", "import hashlib\nhashlib.md5(b'x'\n");
        assert!(d.warnings.iter().any(|w| w.contains("syntax")));
    }
}
