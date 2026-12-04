//! Suppressions: inline `// vantage:ignore` comments and `.vantage.toml`.
//!
//! A suppression needs a reason. An expired one stops applying and is
//! reported. Suppressed findings stay in the report, marked, never dropped.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::detector::ScanReport;

/// Why a finding is suppressed, kept with the finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Suppression {
    pub reason: String,
    pub expires: Option<String>,
    /// `inline` or `config`.
    pub source: &'static str,
}

/// A parsed `// vantage:ignore <rule> reason="..." [expires=YYYY-MM-DD]` comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directive {
    pub line: u32,
    pub rule: String,
    pub reason: String,
    pub expires: Option<String>,
}

const MARKER: &str = "vantage:ignore";

/// `None` when the comment is not a directive; `Some(Err)` when it is but is malformed.
pub fn parse_comment(text: &str, line: u32) -> Option<Result<Directive, String>> {
    let body = text
        .strip_prefix("//")
        .or_else(|| text.strip_prefix('#'))?
        .trim();
    let rest = body.strip_prefix(MARKER)?;
    if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
        return None;
    }
    Some(
        parse_fields(rest.trim()).map(|(rule, reason, expires)| Directive {
            line,
            rule,
            reason,
            expires,
        }),
    )
}

type Fields = (String, String, Option<String>);

fn parse_fields(rest: &str) -> Result<Fields, String> {
    let (rule, tail) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
    if rule.is_empty() || rule.contains('=') {
        return Err("name the rule to ignore, e.g. `go.rsa.GenerateKey`".into());
    }
    let tail = tail.trim();
    let after = tail
        .strip_prefix("reason=\"")
        .ok_or("a reason is required: reason=\"...\"")?;
    let (reason, tail) = after
        .split_once('"')
        .ok_or("the reason is missing its closing quote")?;
    if reason.trim().is_empty() {
        return Err("the reason is empty".into());
    }
    let tail = tail.trim();
    let expires = if tail.is_empty() {
        None
    } else {
        let date = tail
            .strip_prefix("expires=")
            .ok_or_else(|| format!("unexpected text `{tail}`"))?;
        Some(checked_date(date)?)
    };
    Ok((rule.to_string(), reason.to_string(), expires))
}

/// `YYYY-MM-DD`, validated so that string comparison orders dates.
pub fn checked_date(s: &str) -> Result<String, String> {
    let ok = s.len() == 10
        && s.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
        && matches!(s[5..7].parse::<u32>(), Ok(1..=12))
        && matches!(s[8..10].parse::<u32>(), Ok(1..=31));
    if ok {
        Ok(s.to_string())
    } else {
        Err(format!("`{s}` is not a date (YYYY-MM-DD)"))
    }
}

/// Today's UTC date as `YYYY-MM-DD`.
pub fn today() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    civil(i64::try_from(secs / 86_400).unwrap_or(0))
}

/// Civil date of a day count since 1970-01-01 (Hinnant's algorithm).
fn civil(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    #[serde(default)]
    suppress: Vec<ConfigRule>,
    #[serde(default)]
    policy: crate::policy::PolicyConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigRule {
    rule: String,
    /// A file, or a directory prefix ending in `/`. Omitted: every file.
    path: Option<String>,
    reason: String,
    expires: Option<String>,
}

/// Suppressions from `.vantage.toml`.
#[derive(Debug, Default)]
pub struct Config {
    rules: Vec<ConfigRule>,
    pub policy: crate::policy::PolicyConfig,
}

impl Config {
    /// Parse `.vantage.toml` text.
    pub fn parse(text: &str) -> Result<Config, String> {
        let file: ConfigFile = toml::from_str(text).map_err(|e| e.to_string())?;
        for r in &file.suppress {
            if r.reason.trim().is_empty() {
                return Err(format!("suppression for `{}` has an empty reason", r.rule));
            }
            if let Some(d) = &r.expires {
                checked_date(d).map_err(|e| format!("suppression for `{}`: {e}", r.rule))?;
            }
        }
        file.policy.validate()?;
        Ok(Config {
            rules: file.suppress,
            policy: file.policy,
        })
    }

    /// Load `.vantage.toml` from `dir`; no file means no suppressions.
    pub fn load(dir: &Path) -> Result<Config, String> {
        let path = dir.join(".vantage.toml");
        match fs::read_to_string(&path) {
            Ok(text) => Config::parse(&text).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("cannot read {}: {e}", path.display())),
        }
    }
}

fn path_matches(pattern: &Option<String>, path: &str) -> bool {
    match pattern {
        None => true,
        Some(p) if p.ends_with('/') => path.starts_with(p.as_str()),
        Some(p) => path == p,
    }
}

/// Mark suppressed findings and add notes for expired or unused suppressions.
pub fn apply(report: &mut ScanReport, config: &Config, today: &str) {
    let mut used_inline = vec![false; report.directives.len()];
    let mut used_config = vec![false; config.rules.len()];
    let mut notes = Vec::new();
    for finding in &mut report.findings {
        let inline = report.directives.iter().position(|(path, d)| {
            *path == finding.location.path
                && d.rule == finding.rule_id
                && (finding.location.line == d.line || finding.location.line == d.line + 1)
        });
        let (reason, expires, source, slot) = if let Some(i) = inline {
            let d = &report.directives[i].1;
            (
                d.reason.clone(),
                d.expires.clone(),
                "inline",
                Some((true, i)),
            )
        } else if let Some(i) = config.rules.iter().position(|r| {
            r.rule == finding.rule_id && path_matches(&r.path, &finding.location.path)
        }) {
            let r = &config.rules[i];
            (
                r.reason.clone(),
                r.expires.clone(),
                "config",
                Some((false, i)),
            )
        } else {
            continue;
        };
        if let Some((is_inline, i)) = slot {
            if is_inline {
                used_inline[i] = true;
            } else {
                used_config[i] = true;
            }
        }
        if expires.as_deref().is_some_and(|d| d < today) {
            notes.push(format!(
                "suppression expired on {} and no longer applies: {} ({}:{})",
                expires.unwrap_or_default(),
                finding.rule_id,
                finding.location.path,
                finding.location.line
            ));
            continue;
        }
        finding.suppression = Some(Suppression {
            reason,
            expires,
            source,
        });
    }
    for (i, (path, d)) in report.directives.iter().enumerate() {
        if !used_inline[i] {
            notes.push(format!(
                "unused suppression `{}` at {path}:{}",
                d.rule, d.line
            ));
        }
    }
    for (i, r) in config.rules.iter().enumerate() {
        if !used_config[i] {
            notes.push(format!("unused suppression `{}` in .vantage.toml", r.rule));
        }
    }
    report.notes.extend(notes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Algorithm, Confidence, Finding, Location, Params, Usage};

    fn report(findings: Vec<Finding>, directives: Vec<(String, Directive)>) -> ScanReport {
        ScanReport {
            findings,
            directives,
            ..ScanReport::default()
        }
    }

    fn directive(line: u32, expires: Option<&str>) -> (String, Directive) {
        (
            "a.go".into(),
            Directive {
                line,
                rule: "go.rsa.GenerateKey".into(),
                reason: "ok".into(),
                expires: expires.map(String::from),
            },
        )
    }

    fn finding(path: &str, line: u32) -> Finding {
        Finding::new(
            "go.rsa.GenerateKey",
            Algorithm::Rsa,
            Usage::KeyGeneration,
            Params::unknown(),
            Confidence::High,
            Location::new(path, line, None),
        )
    }

    #[test]
    fn a_directive_needs_a_rule_and_a_reason() {
        let ok = parse_comment(
            "// vantage:ignore go.rsa.GenerateKey reason=\"legacy HSM, ticket 42\" expires=2027-03-01",
            7,
        );
        let d = ok.unwrap().unwrap();
        assert_eq!(d.rule, "go.rsa.GenerateKey");
        assert_eq!(d.reason, "legacy HSM, ticket 42");
        assert_eq!(d.expires.as_deref(), Some("2027-03-01"));
        for bad in [
            "// vantage:ignore",
            "// vantage:ignore go.rsa.GenerateKey",
            "// vantage:ignore go.rsa.GenerateKey reason=\"\"",
            "// vantage:ignore go.rsa.GenerateKey reason=\"x\" expires=soon",
            "// vantage:ignore go.rsa.GenerateKey reason=\"x\" extra",
            "// vantage:ignore reason=\"x\"",
        ] {
            assert!(parse_comment(bad, 1).unwrap().is_err(), "{bad}");
        }
        assert!(parse_comment("// vantage:ignored foo", 1).is_none());
        assert!(parse_comment("// a normal comment", 1).is_none());
        assert!(parse_comment("/* vantage:ignore x */", 1).is_none());
    }

    #[test]
    fn dates_are_validated_and_today_is_a_date() {
        assert!(checked_date("2027-02-28").is_ok());
        assert!(checked_date("2027-13-01").is_err());
        assert!(checked_date("27-1-1").is_err());
        assert_eq!(civil(0), "1970-01-01");
        assert_eq!(civil(20_000), "2024-10-04");
        assert!(checked_date(&today()).is_ok());
    }

    #[test]
    fn inline_directive_covers_its_line_and_the_next() {
        let mut r = report(
            vec![finding("a.go", 5), finding("a.go", 9)],
            vec![directive(4, None)],
        );
        apply(&mut r, &Config::default(), "2026-12-04");
        assert!(r.findings[0].suppression.is_some());
        assert!(r.findings[1].suppression.is_none());
        assert!(r.notes.is_empty());
    }

    #[test]
    fn expired_suppressions_do_not_apply_and_are_noted() {
        let mut r = report(
            vec![finding("a.go", 5)],
            vec![directive(5, Some("2026-01-01"))],
        );
        apply(&mut r, &Config::default(), "2026-12-04");
        assert!(r.findings[0].suppression.is_none());
        assert!(r.notes[0].contains("expired"));
    }

    #[test]
    fn config_rules_match_by_rule_and_path_and_unused_ones_are_noted() {
        let cfg = Config::parse(
            "[[suppress]]\nrule = \"go.rsa.GenerateKey\"\npath = \"legacy/\"\nreason = \"vendor code\"\n\n[[suppress]]\nrule = \"go.dsa.GenerateKey\"\nreason = \"x\"\n",
        )
        .unwrap();
        let mut r = report(
            vec![finding("legacy/a.go", 1), finding("new/b.go", 1)],
            vec![],
        );
        apply(&mut r, &cfg, "2026-12-04");
        assert_eq!(r.findings[0].suppression.as_ref().unwrap().source, "config");
        assert!(r.findings[1].suppression.is_none());
        assert!(r.notes.iter().any(|n| n.contains("go.dsa.GenerateKey")));
    }

    #[test]
    fn a_bad_config_is_rejected() {
        assert!(Config::parse("[[suppress]]\nrule = \"x\"\nreason = \" \"\n").is_err());
        assert!(Config::parse("[[suppress]]\nrule = \"x\"\n").is_err());
        assert!(
            Config::parse("[[suppress]]\nrule = \"x\"\nreason = \"r\"\nexpires = \"nope\"\n")
                .is_err()
        );
        assert!(Config::parse("[[suppress]]\nrule = \"x\"\nreason = \"r\"\nbogus = 1\n").is_err());
        assert!(
            Config::load(tempfile::tempdir().unwrap().path())
                .unwrap()
                .rules
                .is_empty()
        );
    }
}
