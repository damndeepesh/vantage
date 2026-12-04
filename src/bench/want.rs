//! Inline expectations in fixture source: `// want: <rule_id> [key=value ...]`.
//!
//! A trailing comment labels its own line. A comment-only line labels the next
//! line that is not itself a comment, so a long call can be labelled above it.
//! Several expectations on one line are separated by `;`. A fixture line with
//! no `want` is a negative: any finding there is a false positive.

use std::collections::BTreeMap;
use std::fmt;

const MARKER: &str = "// want:";

/// One expected finding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Expectation {
    pub path: String,
    pub line: u32,
    pub rule_id: String,
    /// Expected parameters by name (`key_bits`, `curve`, `mode`, `parameter_set`).
    /// The value `unknown` asserts the detector must not resolve the parameter.
    pub params: BTreeMap<String, String>,
}

/// A malformed label. Labels are test data: a typo must fail loudly, never be skipped.
#[derive(Debug, PartialEq, Eq)]
pub struct WantError {
    pub path: String,
    pub line: u32,
    pub message: String,
}

impl fmt::Display for WantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}: {}", self.path, self.line, self.message)
    }
}

impl std::error::Error for WantError {}

/// Position of the first `// want:` that is real comment text, not inside a string literal.
///
/// String contents are blanked (same byte length) before searching, so positions stay valid.
fn find_marker(line: &str) -> Option<usize> {
    let mut blanked = String::with_capacity(line.len());
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in line.chars() {
        let inside = quote.is_some();
        match quote {
            Some(_) if escaped => escaped = false,
            Some(q) if c == '\\' && q != '`' => escaped = true,
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if matches!(c, '"' | '`' | '\'') => quote = Some(c),
            None => {}
        }
        if inside || quote.is_some() {
            // Contents and the opening quote are hidden; a closing quote ends the string.
            blanked.extend(std::iter::repeat_n(' ', c.len_utf8()));
        } else {
            blanked.push(c);
        }
    }
    blanked.find(MARKER)
}

/// A rule id and its expected parameters, before a line is attached.
type Want = (String, BTreeMap<String, String>);

/// Parameter names a label may use.
pub const PARAM_NAMES: [&str; 4] = ["key_bits", "curve", "mode", "parameter_set"];

/// Parse every expectation in `source`, a file at `path`.
pub fn parse(path: &str, source: &str) -> Result<Vec<Expectation>, WantError> {
    let mut out = Vec::new();
    // Comment-only lines waiting for the next code line.
    let mut pending: Vec<(u32, Vec<Want>)> = Vec::new();

    for (index, text) in source.lines().enumerate() {
        let line = index as u32 + 1;
        let err = |message: String| WantError {
            path: path.to_string(),
            line,
            message,
        };
        let trimmed = text.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        let comment_only = trimmed.starts_with("//");
        let wants = match find_marker(text) {
            Some(at) => parse_wants(&text[at + MARKER.len()..]).map_err(err)?,
            None => Vec::new(),
        };

        if comment_only {
            if !wants.is_empty() {
                pending.push((line, wants));
            }
            continue;
        }
        for (_, queued) in pending.drain(..) {
            push(&mut out, path, line, queued);
        }
        push(&mut out, path, line, wants);
    }
    if let Some((line, _)) = pending.first() {
        return Err(WantError {
            path: path.to_string(),
            line: *line,
            message: "`want:` comment is not followed by a code line".into(),
        });
    }
    out.sort();
    Ok(out)
}

fn push(out: &mut Vec<Expectation>, path: &str, line: u32, wants: Vec<Want>) {
    for (rule_id, params) in wants {
        out.push(Expectation {
            path: path.to_string(),
            line,
            rule_id,
            params,
        });
    }
}

fn parse_wants(text: &str) -> Result<Vec<Want>, String> {
    let mut wants = Vec::new();
    for part in text.split(';') {
        let mut words = part.split_whitespace();
        let Some(rule_id) = words.next() else {
            return Err("empty `want:` entry".into());
        };
        if rule_id.contains('=') {
            return Err(format!("`{rule_id}`: expected a rule id before parameters"));
        }
        let mut params = BTreeMap::new();
        for word in words {
            let Some((name, value)) = word.split_once('=') else {
                return Err(format!("`{word}`: expected name=value"));
            };
            if !PARAM_NAMES.contains(&name) {
                return Err(format!(
                    "unknown parameter `{name}` (known: {})",
                    PARAM_NAMES.join(", ")
                ));
            }
            if value.is_empty() {
                return Err(format!("`{name}` has no value"));
            }
            if params.insert(name.to_string(), value.to_string()).is_some() {
                return Err(format!("`{name}` given twice"));
            }
        }
        wants.push((rule_id.to_string(), params));
    }
    Ok(wants)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_ok(src: &str) -> Vec<Expectation> {
        parse("a.go", src).unwrap()
    }

    #[test]
    fn trailing_comment_labels_its_own_line() {
        let e =
            parse_ok("x := rsa.GenerateKey(r, 2048) // want: go.rsa.GenerateKey key_bits=2048\n");
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].line, 1);
        assert_eq!(e[0].rule_id, "go.rsa.GenerateKey");
        assert_eq!(e[0].params["key_bits"], "2048");
    }

    #[test]
    fn comment_only_line_labels_the_next_code_line() {
        let e = parse_ok("// want: go.md5.New\n\nh := md5.New()\n");
        assert_eq!(e[0].line, 3);
    }

    #[test]
    fn stacked_comments_all_apply_to_the_next_code_line() {
        let e = parse_ok("// want: a.one\n// want: b.two\ncall()\n");
        let rules: Vec<_> = e.iter().map(|x| x.rule_id.as_str()).collect();
        assert_eq!(rules, ["a.one", "b.two"]);
        assert!(e.iter().all(|x| x.line == 3));
    }

    #[test]
    fn several_expectations_on_one_line() {
        let e = parse_ok("f() // want: a.one; b.two curve=P-256\n");
        assert_eq!(e.len(), 2);
        assert_eq!(e[1].params["curve"], "P-256");
    }

    #[test]
    fn unlabelled_lines_and_plain_comments_are_negatives() {
        assert!(parse_ok("// md5 is mentioned here\nx := 1\n").is_empty());
    }

    #[test]
    fn unknown_is_a_legal_value() {
        let e = parse_ok("f() // want: a.rule key_bits=unknown\n");
        assert_eq!(e[0].params["key_bits"], "unknown");
    }

    #[test]
    fn malformed_labels_fail_with_file_and_line() {
        for (src, needle) in [
            ("f() // want:\n", "empty"),
            ("f() // want: a.rule bits=1\n", "unknown parameter"),
            ("f() // want: a.rule key_bits\n", "name=value"),
            ("f() // want: a.rule key_bits=\n", "no value"),
            ("f() // want: a.rule curve=P-256 curve=P-384\n", "twice"),
            ("f() // want: key_bits=1\n", "rule id"),
            ("// want: a.rule\n", "not followed"),
        ] {
            let e = parse("a.go", src).unwrap_err();
            assert!(e.message.contains(needle), "{src:?} -> {e}");
            assert_eq!(e.path, "a.go");
        }
    }

    #[test]
    fn expectations_are_sorted_by_position() {
        let e = parse_ok("a() // want: z.last\nb() // want: a.first\n");
        assert_eq!(e[0].line, 1);
        assert_eq!(e[1].line, 2);
    }

    #[test]
    fn a_marker_inside_a_string_literal_is_not_a_label() {
        assert!(parse_ok("fmt.Println(\"// want: go.md5.New\")\n").is_empty());
        assert!(parse_ok("x := `// want: go.md5.New`\n").is_empty());
        let e = parse_ok("fmt.Println(\"a\") // want: go.md5.New\n");
        assert_eq!(e.len(), 1);
    }
}
