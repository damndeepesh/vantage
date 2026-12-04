//! Host allow-list: a file naming the hosts a probe run may touch. A target not on
//! the list stops the whole run before any connection is made.

use super::Target;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    host: String,
    /// `*.example.com` matches any subdomain, not the apex.
    wildcard: bool,
    port: Option<u16>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowList(Vec<Entry>);

impl AllowList {
    /// One entry per line: `host`, `host:port`, `[v6]:port` or `*.domain`; `#` starts a comment.
    pub fn parse(text: &str) -> Result<AllowList, String> {
        let mut entries = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let at = |why: &str| format!("line {}: `{line}`: {why}", i + 1);
            let (pattern, wildcard) = match line.strip_prefix("*.") {
                Some(rest) => (rest, true),
                None => (line, false),
            };
            if pattern.contains('*') || pattern.starts_with('.') {
                return Err(at("`*` is only allowed as a leading `*.`"));
            }
            let t = Target::parse(pattern, 1).map_err(|e| at(&e.to_string()))?;
            // The port is explicit exactly when a different default does not change it.
            let explicit = Target::parse(pattern, 2).is_ok_and(|other| other.port == t.port);
            entries.push(Entry {
                host: t.host.to_ascii_lowercase(),
                wildcard,
                port: explicit.then_some(t.port),
            });
        }
        if entries.is_empty() {
            return Err("the allow list has no entries".into());
        }
        Ok(AllowList(entries))
    }

    pub fn allows(&self, target: &Target) -> bool {
        let host = target.host.to_ascii_lowercase();
        self.0.iter().any(|e| {
            let host_ok = if e.wildcard {
                host.strip_suffix(e.host.as_str())
                    .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.'))
            } else {
                host == e.host
            };
            host_ok && e.port.is_none_or(|p| p == target.port)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(host: &str, port: u16) -> Target {
        Target {
            host: host.into(),
            port,
        }
    }

    #[test]
    fn exact_wildcard_and_port_entries_match_as_written() {
        let list = AllowList::parse(
            "# production edge\nexample.com\n*.internal.example.org  # all subdomains\nbastion.example.net:2222\n[::1]:4433\n10.0.0.5\n",
        )
        .unwrap();
        assert!(list.allows(&t("example.com", 443)) && list.allows(&t("EXAMPLE.com", 22)));
        assert!(
            !list.allows(&t("www.example.com", 443)),
            "no implicit subdomains"
        );
        assert!(list.allows(&t("a.internal.example.org", 443)));
        assert!(list.allows(&t("a.b.internal.example.org", 443)));
        assert!(
            !list.allows(&t("internal.example.org", 443)),
            "wildcard excludes the apex"
        );
        assert!(!list.allows(&t("evilinternal.example.org", 443)));
        assert!(list.allows(&t("bastion.example.net", 2222)));
        assert!(!list.allows(&t("bastion.example.net", 22)));
        assert!(list.allows(&t("::1", 4433)) && !list.allows(&t("::1", 443)));
        assert!(list.allows(&t("10.0.0.5", 8443)));
    }

    #[test]
    fn bad_lists_are_rejected_with_a_line_number() {
        for (text, needle) in [
            ("", "no entries"),
            ("# only a comment\n", "no entries"),
            ("ok.example\n*\n", "line 2"),
            ("a*.example.com\n", "line 1"),
            ("http://x\n", "line 1"),
            ("host:0\n", "line 1"),
            ("ok.example\n[2001:db8::1]8443\n", "line 2"),
        ] {
            let e = AllowList::parse(text).unwrap_err();
            assert!(e.contains(needle), "{text:?}: {e}");
        }
    }
}
