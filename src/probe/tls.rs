//! TLS probing: protocol versions, key-exchange groups (including post-quantum)
//! and TLS 1.2 cipher suites, found by sending one small ClientHello per question.
//!
//! Group support uses HelloRetryRequest (RFC 8446 section 4.1.1): offering a single
//! group with no key share makes a supporting server name that group in a retry, so no
//! valid public key is needed. Certificates are not read here (TLS 1.3 encrypts them).

use super::wire::{self, Hello, Reply, TLS_1_0, TLS_1_1, TLS_1_2, TLS_1_3};
use super::{ProbeError, Transport};
use crate::detectors::cipher_suite_algorithms;
use crate::finding::{Algorithm, Confidence, Finding, Location, Param, Params, Usage};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    X25519,
    Nist(&'static str),
    /// Classical + ML-KEM hybrid, named like the Go rules (`x25519-mlkem768`).
    Hybrid(&'static str),
    MlKem(&'static str),
    Ffdhe(u32),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Group {
    pub id: u16,
    pub name: &'static str,
    pub kind: GroupKind,
}

/// Named groups probed. Hybrids are RFC 10024; pure ML-KEM is still a draft
/// (draft-ietf-tls-mlkem); codepoints re-verified against the IANA registry 2026-12-04.
pub const GROUPS: &[Group] = &[
    Group {
        id: 0x001D,
        name: "x25519",
        kind: GroupKind::X25519,
    },
    Group {
        id: 0x0017,
        name: "secp256r1",
        kind: GroupKind::Nist("P-256"),
    },
    Group {
        id: 0x0018,
        name: "secp384r1",
        kind: GroupKind::Nist("P-384"),
    },
    Group {
        id: 0x0019,
        name: "secp521r1",
        kind: GroupKind::Nist("P-521"),
    },
    Group {
        id: 0x0100,
        name: "ffdhe2048",
        kind: GroupKind::Ffdhe(2048),
    },
    Group {
        id: 0x0101,
        name: "ffdhe3072",
        kind: GroupKind::Ffdhe(3072),
    },
    Group {
        id: 0x11EC,
        name: "X25519MLKEM768",
        kind: GroupKind::Hybrid("x25519-mlkem768"),
    },
    Group {
        id: 0x11EB,
        name: "SecP256r1MLKEM768",
        kind: GroupKind::Hybrid("secp256r1-mlkem768"),
    },
    Group {
        id: 0x11ED,
        name: "SecP384r1MLKEM1024",
        kind: GroupKind::Hybrid("secp384r1-mlkem1024"),
    },
    Group {
        id: 0x0200,
        name: "MLKEM512",
        kind: GroupKind::MlKem("ML-KEM-512"),
    },
    Group {
        id: 0x0201,
        name: "MLKEM768",
        kind: GroupKind::MlKem("ML-KEM-768"),
    },
    Group {
        id: 0x0202,
        name: "MLKEM1024",
        kind: GroupKind::MlKem("ML-KEM-1024"),
    },
];

#[derive(Debug, PartialEq, Eq)]
pub struct Suite {
    pub id: u16,
    /// IANA name with the `TLS_` prefix, identical to Go's `crypto/tls` constants.
    pub name: &'static str,
}

/// TLS 1.2 suites probed: modern ones plus the weak ones an inventory must surface.
pub const SUITES: &[Suite] = &[
    Suite {
        id: 0xC02F,
        name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    },
    Suite {
        id: 0xC030,
        name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    },
    Suite {
        id: 0xC02B,
        name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    },
    Suite {
        id: 0xC02C,
        name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    },
    Suite {
        id: 0xCCA8,
        name: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    },
    Suite {
        id: 0xCCA9,
        name: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    },
    Suite {
        id: 0xC013,
        name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    },
    Suite {
        id: 0xC014,
        name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    },
    Suite {
        id: 0xC009,
        name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    },
    Suite {
        id: 0xC00A,
        name: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    },
    Suite {
        id: 0x009C,
        name: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    },
    Suite {
        id: 0x009D,
        name: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    },
    Suite {
        id: 0x002F,
        name: "TLS_RSA_WITH_AES_128_CBC_SHA",
    },
    Suite {
        id: 0x0035,
        name: "TLS_RSA_WITH_AES_256_CBC_SHA",
    },
    Suite {
        id: 0x000A,
        name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    },
    Suite {
        id: 0xC012,
        name: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    },
    Suite {
        id: 0x0005,
        name: "TLS_RSA_WITH_RC4_128_SHA",
    },
    Suite {
        id: 0xC011,
        name: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    },
];

/// Classical groups offered alongside suite and version probes.
const COMMON_GROUPS: [u16; 4] = [0x001D, 0x0017, 0x0018, 0x0019];

/// What a TLS endpoint offers.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TlsResult {
    /// Supported protocol versions, newest first, e.g. `TLS 1.3`.
    pub versions: Vec<&'static str>,
    pub groups: Vec<&'static Group>,
    pub suites: Vec<&'static Suite>,
    /// Whose cipher-suite order wins for TLS 1.2, when at least two suites are accepted.
    pub suite_preference: Option<SuitePreference>,
    /// Connections that failed after the first one answered (rate limits, resets). Each is
    /// treated as "not offered", so a non-zero count means the result may be incomplete.
    pub failed_exchanges: usize,
}

/// Who decides between two acceptable TLS 1.2 suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuitePreference {
    /// The server picks its own favourite whatever order the client lists; this is it.
    Server(&'static Suite),
    /// The server takes the client's first acceptable suite.
    Client,
}

fn reply(t: &dyn Transport, hello: &Hello<'_>) -> Result<Reply, ProbeError> {
    Ok(wire::parse_reply(&t.exchange(&wire::client_hello(hello))?))
}

/// A question after the first answered one: a failed connection (a rate-limited mail server,
/// a reset) must not throw away what was already learned, so it counts as "not offered".
fn later(t: &dyn Transport, hello: &Hello<'_>, failed: &std::cell::Cell<usize>) -> Reply {
    reply(t, hello).unwrap_or_else(|_| {
        failed.set(failed.get() + 1);
        Reply::Unrecognised
    })
}

/// Probe `t`. Fails only when the endpoint cannot be reached at all; a refusal
/// or silence on one question just means "not offered".
pub fn probe(t: &dyn Transport, server_name: Option<&str>) -> Result<TlsResult, ProbeError> {
    let mut result = TlsResult::default();
    let failed = std::cell::Cell::new(0);
    let all_suites: Vec<u16> = SUITES.iter().map(|s| s.id).collect();

    let v13 = reply(
        t,
        &Hello {
            server_name,
            client_version: TLS_1_2,
            suites: &wire::TLS13_SUITES,
            groups: &COMMON_GROUPS,
            versions: Some(&[TLS_1_3]),
        },
    )?;
    let has_13 = matches!(&v13, Reply::Hello(h) if h.version == TLS_1_3);
    if has_13 {
        result.versions.push("TLS 1.3");
    }

    let mut has_12 = false;
    for (version, label) in [
        (TLS_1_2, "TLS 1.2"),
        (TLS_1_1, "TLS 1.1"),
        (TLS_1_0, "TLS 1.0"),
    ] {
        let r = later(
            t,
            &Hello {
                server_name,
                client_version: version,
                suites: &all_suites,
                groups: &COMMON_GROUPS,
                versions: None,
            },
            &failed,
        );
        if matches!(&r, Reply::Hello(h) if h.version == version) {
            result.versions.push(label);
            has_12 |= version == TLS_1_2;
        }
    }

    if has_13 {
        for group in GROUPS {
            let r = later(
                t,
                &Hello {
                    server_name,
                    client_version: TLS_1_2,
                    suites: &wire::TLS13_SUITES,
                    groups: &[group.id],
                    versions: Some(&[TLS_1_3]),
                },
                &failed,
            );
            if matches!(&r, Reply::Hello(h) if h.group == Some(group.id)) {
                result.groups.push(group);
            }
        }
    }

    if has_12 {
        for suite in SUITES {
            let r = later(
                t,
                &Hello {
                    server_name,
                    client_version: TLS_1_2,
                    suites: &[suite.id],
                    groups: &COMMON_GROUPS,
                    versions: None,
                },
                &failed,
            );
            if matches!(&r, Reply::Hello(h) if h.version == TLS_1_2 && h.cipher_suite == suite.id) {
                result.suites.push(suite);
            }
        }
    }
    if result.suites.len() >= 2 {
        result.suite_preference = suite_preference(t, server_name, &result.suites, &failed);
    }
    result.failed_exchanges = failed.get();
    Ok(result)
}

/// Offer the accepted suites in two opposite orders. The same answer both times means the
/// server chooses; answers that follow the client's order mean the client does.
fn suite_preference(
    t: &dyn Transport,
    server_name: Option<&str>,
    accepted: &[&'static Suite],
    failed: &std::cell::Cell<usize>,
) -> Option<SuitePreference> {
    let forward: Vec<u16> = accepted.iter().map(|s| s.id).collect();
    let backward: Vec<u16> = forward.iter().rev().copied().collect();
    let pick = |order: &[u16]| match later(
        t,
        &Hello {
            server_name,
            client_version: TLS_1_2,
            suites: order,
            groups: &COMMON_GROUPS,
            versions: None,
        },
        failed,
    ) {
        Reply::Hello(h) if h.version == TLS_1_2 => Some(h.cipher_suite),
        _ => None,
    };
    let (a, b) = (pick(&forward)?, pick(&backward)?);
    if a == b {
        accepted
            .iter()
            .find(|s| s.id == a)
            .map(|s| SuitePreference::Server(s))
    } else if a == forward[0] && b == backward[0] {
        Some(SuitePreference::Client)
    } else {
        None // inconsistent answers: say nothing rather than guess
    }
}

fn finding(
    path: &str,
    symbol: &str,
    rule: String,
    algorithm: Algorithm,
    usage: Usage,
    params: Params,
) -> Finding {
    let mut f = Finding::new(
        &rule,
        algorithm,
        usage,
        params,
        Confidence::High,
        Location::new(path, 1, None),
    );
    f.symbol = Some(symbol.to_string());
    f
}

/// Findings for one TLS endpoint. `path` is `tls://host:port`, `symbol` is `host:port`.
pub fn findings(path: &str, symbol: &str, r: &TlsResult) -> Vec<Finding> {
    let mut out = Vec::new();
    for g in &r.groups {
        let mut params = Params::unknown();
        let algorithm = match g.kind {
            GroupKind::X25519 => {
                params.curve = Param::Known("X25519".into());
                Algorithm::X25519
            }
            GroupKind::Nist(curve) => {
                params.curve = Param::Known(curve.into());
                Algorithm::Ecdh
            }
            GroupKind::Hybrid(name) => Algorithm::Hybrid(name.into()),
            GroupKind::MlKem(set) => {
                params.parameter_set = Param::Known(set.into());
                Algorithm::MlKem
            }
            GroupKind::Ffdhe(bits) => {
                params.key_bits = Param::Known(bits);
                Algorithm::Dh
            }
        };
        out.push(finding(
            path,
            symbol,
            format!("tls.group.{}", g.name),
            algorithm,
            Usage::KeyExchange,
            params,
        ));
    }
    for v in &r.versions {
        if matches!(*v, "TLS 1.0" | "TLS 1.1") {
            let short = v.trim_start_matches("TLS ");
            out.push(finding(
                path,
                symbol,
                format!("tls.version.{short}"),
                Algorithm::Other(format!("tls{short}")),
                Usage::Other,
                Params::unknown(),
            ));
        }
    }
    for s in &r.suites {
        for (algorithm, usage) in cipher_suite_algorithms(s.name) {
            out.push(finding(
                path,
                symbol,
                format!("tls.suite.{}", s.name),
                algorithm,
                usage,
                Params::unknown(),
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::wire::testing::{alert, read_client_hello, server_hello};

    /// A server that supports TLS 1.3 with some groups, TLS 1.2 with some suites.
    struct Fake {
        groups: &'static [u16],
        suites: &'static [u16],
        tls13: bool,
        legacy: &'static [u16],
    }

    impl Transport for Fake {
        fn exchange(&self, hello: &[u8]) -> Result<Vec<u8>, ProbeError> {
            let o = read_client_hello(hello);
            if o.versions.contains(&TLS_1_3) {
                if !self.tls13 {
                    return Ok(alert(70));
                }
                return Ok(match o.groups.iter().find(|g| self.groups.contains(g)) {
                    Some(g) => server_hello(TLS_1_3, 0x1301, Some(*g), true),
                    None => alert(40),
                });
            }
            let v = o.client_version;
            if !self.legacy.contains(&v) {
                return Ok(alert(70));
            }
            match o.suites.iter().find(|s| self.suites.contains(s)) {
                Some(s) => Ok(server_hello(v, *s, None, false)),
                None => Ok(alert(40)),
            }
        }
    }

    /// Prefers its own order (like `SSLHonorCipherOrder on`): the first of `order` the client offers.
    struct ServerOrder {
        order: &'static [u16],
    }

    impl Transport for ServerOrder {
        fn exchange(&self, hello: &[u8]) -> Result<Vec<u8>, ProbeError> {
            let o = read_client_hello(hello);
            if o.versions.contains(&TLS_1_3) || o.client_version != TLS_1_2 {
                return Ok(alert(70));
            }
            match self.order.iter().find(|s| o.suites.contains(s)) {
                Some(s) => Ok(server_hello(TLS_1_2, *s, None, false)),
                None => Ok(alert(40)),
            }
        }
    }

    #[test]
    fn server_and_client_cipher_preference_are_told_apart() {
        let server = ServerOrder {
            order: &[0xC030, 0xC02F],
        };
        let r = probe(&server, None).unwrap();
        assert!(
            matches!(r.suite_preference, Some(SuitePreference::Server(s)) if s.id == 0xC030),
            "{:?}",
            r.suite_preference
        );

        let client = Fake {
            groups: &[],
            suites: &[0xC02F, 0xC030],
            tls13: false,
            legacy: &[TLS_1_2],
        };
        assert_eq!(
            probe(&client, None).unwrap().suite_preference,
            Some(SuitePreference::Client)
        );

        // One suite: there is nothing to prefer between.
        let one = Fake {
            groups: &[],
            suites: &[0xC02F],
            tls13: false,
            legacy: &[TLS_1_2],
        };
        assert_eq!(probe(&one, None).unwrap().suite_preference, None);
    }

    #[test]
    fn a_pq_capable_server_is_reported_with_its_hybrid_group() {
        let fake = Fake {
            groups: &[0x11EC, 0x001D],
            suites: &[0xC02F, 0x000A],
            tls13: true,
            legacy: &[TLS_1_2, TLS_1_0],
        };
        let r = probe(&fake, Some("example.com")).unwrap();
        assert_eq!(r.versions, ["TLS 1.3", "TLS 1.2", "TLS 1.0"]);
        let groups: Vec<_> = r.groups.iter().map(|g| g.name).collect();
        assert_eq!(groups, ["x25519", "X25519MLKEM768"]);
        let suites: Vec<_> = r.suites.iter().map(|s| s.id).collect();
        assert_eq!(suites, [0xC02F, 0x000A]);
    }

    #[test]
    fn a_classical_only_tls12_server_has_no_groups_and_no_hybrid() {
        let fake = Fake {
            groups: &[],
            suites: &[0xC02F],
            tls13: false,
            legacy: &[TLS_1_2],
        };
        let r = probe(&fake, None).unwrap();
        assert_eq!(r.versions, ["TLS 1.2"]);
        assert!(r.groups.is_empty());
    }

    #[test]
    fn findings_cover_groups_legacy_versions_and_weak_suites() {
        let fake = Fake {
            groups: &[0x11EC, 0x0017],
            suites: &[0xC02F, 0x000A],
            tls13: true,
            legacy: &[TLS_1_2, TLS_1_0],
        };
        let r = probe(&fake, None).unwrap();
        let f = findings("tls://h:443", "h:443", &r);
        let rules: Vec<(String, String)> = f
            .iter()
            .map(|x| (x.rule_id.clone(), x.algorithm.name()))
            .collect();
        assert!(rules.contains(&(
            "tls.group.X25519MLKEM768".into(),
            "hybrid:x25519-mlkem768".into()
        )));
        assert!(rules.contains(&("tls.group.secp256r1".into(), "ecdh".into())));
        assert!(rules.contains(&("tls.version.1.0".into(), "other:tls1.0".into())));
        assert!(rules.contains(&(
            "tls.suite.TLS_RSA_WITH_3DES_EDE_CBC_SHA".into(),
            "3des".into()
        )));
        assert!(rules.contains(&(
            "tls.suite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into(),
            "rsa".into()
        )));
        assert!(
            f.iter()
                .all(|x| x.location.path == "tls://h:443" && x.symbol.as_deref() == Some("h:443"))
        );
        let p256 = f
            .iter()
            .find(|x| x.rule_id == "tls.group.secp256r1")
            .unwrap();
        assert_eq!(p256.params.curve, Param::Known("P-256".into()));
    }

    #[test]
    fn an_unreachable_endpoint_is_an_error_not_an_empty_result() {
        struct Down;
        impl Transport for Down {
            fn exchange(&self, _: &[u8]) -> Result<Vec<u8>, ProbeError> {
                Err(ProbeError::Unreachable("connection refused".into()))
            }
        }
        assert!(probe(&Down, None).is_err());
    }

    #[test]
    fn a_failure_after_the_first_answer_keeps_what_was_learned_and_is_counted() {
        use std::cell::Cell;
        /// Answers like a TLS 1.2 server for the first calls, then every connection fails.
        struct Flaky {
            inner: Fake,
            left: Cell<usize>,
        }
        impl Transport for Flaky {
            fn exchange(&self, hello: &[u8]) -> Result<Vec<u8>, ProbeError> {
                if self.left.get() == 0 {
                    return Err(ProbeError::Unreachable("421 too many connections".into()));
                }
                self.left.set(self.left.get() - 1);
                self.inner.exchange(hello)
            }
        }
        let flaky = Flaky {
            inner: Fake {
                groups: &[0x001D],
                suites: &[0xC02F],
                tls13: true,
                legacy: &[TLS_1_2],
            },
            left: Cell::new(6),
        };
        let r = probe(&flaky, None).unwrap();
        assert_eq!(
            r.versions,
            ["TLS 1.3", "TLS 1.2"],
            "learned before the failures"
        );
        assert!(r.failed_exchanges > 0);
        // A failure on the very first connection is still an error.
        let none = Flaky {
            inner: Fake {
                groups: &[],
                suites: &[],
                tls13: false,
                legacy: &[],
            },
            left: Cell::new(0),
        };
        assert!(probe(&none, None).is_err());
    }

    #[test]
    fn group_ids_and_suite_ids_are_unique() {
        let mut g: Vec<u16> = GROUPS.iter().map(|g| g.id).collect();
        g.sort_unstable();
        g.dedup();
        assert_eq!(g.len(), GROUPS.len());
        let mut s: Vec<u16> = SUITES.iter().map(|s| s.id).collect();
        s.sort_unstable();
        s.dedup();
        assert_eq!(s.len(), SUITES.len());
    }
}
