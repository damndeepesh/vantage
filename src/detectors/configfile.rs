//! Cryptographic settings in server and client configuration files.
//!
//! Covers nginx (`ssl_protocols`, `ssl_ciphers`, `ssl_ecdh_curve`), Apache (`SSLProtocol`,
//! `SSLCipherSuite`), OpenSSH (`KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`,
//! `CASignatureAlgorithms`, `Ciphers`) and OpenSSL (`openssl.cnf`: `MinProtocol`, `CipherString`,
//! `Groups`, `default_bits`, `default_md`). The vocabulary is the probe's, so a setting here and the
//! same thing observed on a live server give the same findings.
//!
//! Only what is written in the file is reported. Defaults that a missing directive would fall back
//! to depend on the build and version, so they are not guessed; a `-name` removal is honoured and
//! aliases such as `HIGH` are not expanded (said in a note, never silently resolved).

use crate::detector::{DetectError, Detection, Detector};
use crate::finding::{Algorithm, Confidence, Finding, Location, Param, Params, Usage};
use crate::probe::ssh::{classify_cipher, classify_host_key, classify_kex};

pub struct ConfigFileDetector;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Nginx,
    Apache,
    /// A `*ssl*.conf` / `*tls*.conf` snippet that could be either server: both directive sets apply
    /// (nginx's are lowercase `ssl_*`, Apache's are `SSL*`, so they never collide).
    WebServer,
    Ssh,
    OpenSsl,
}

fn kind_of(path: &str) -> Option<Kind> {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    let in_dir = |d: &str| lower.split('/').rev().skip(1).any(|c| c == d);
    if name == "sshd_config"
        || name == "ssh_config"
        || (name.ends_with(".conf") && (in_dir("sshd_config.d") || in_dir("ssh_config.d")))
    {
        Some(Kind::Ssh)
    } else if name == "nginx.conf" || (name.ends_with(".conf") && in_dir("nginx")) {
        Some(Kind::Nginx)
    } else if name == "httpd.conf"
        || name == "apache2.conf"
        || name == "ssl.conf"
        || (name.ends_with(".conf") && (in_dir("apache2") || in_dir("httpd")))
    {
        Some(Kind::Apache)
    } else if name.ends_with(".cnf") {
        // OpenSSL's own test configs (`10-resumption.cnf`) and `openssl.cnf` variants. Only
        // OpenSSL's directive names are read, so a `my.cnf` yields nothing.
        Some(Kind::OpenSsl)
    } else if is_template(name) {
        template_kind(name)
    } else if name.ends_with(".conf") {
        // Any other `.conf`: the server type is unknown (certbot's test vhosts sit in directories
        // named after nothing), so both directive sets apply. Only specific `ssl_*` / `SSL*`
        // directive names are read, so an unrelated `.conf` yields nothing.
        Some(Kind::WebServer)
    } else {
        None
    }
}

/// A server config kept as a template (`nginx.tmpl`, `sshd_config.j2`): the settings are ordinary
/// directive lines with template markup around them.
fn is_template(name: &str) -> bool {
    [".tmpl", ".j2", ".erb", ".template"]
        .iter()
        .any(|e| name.ends_with(e))
}

fn template_kind(name: &str) -> Option<Kind> {
    if name.contains("sshd") || name.contains("ssh_config") {
        Some(Kind::Ssh)
    } else if name.contains("nginx") {
        Some(Kind::Nginx)
    } else if name.contains("apache") || name.contains("httpd") {
        Some(Kind::Apache)
    } else if name.contains("ssl") || name.contains("tls") {
        Some(Kind::WebServer)
    } else {
        None
    }
}

impl Detector for ConfigFileDetector {
    fn id(&self) -> &'static str {
        "config"
    }

    fn handles(&self, path: &str) -> bool {
        kind_of(path).is_some()
    }

    /// A config with a stray non-UTF-8 byte (a Latin-1 comment) must still be read: skipping it
    /// would silently drop real settings. Directive names and values are ASCII, so a lossy decode
    /// loses nothing that matters.
    fn detect_bytes(&self, path: &str, bytes: &[u8]) -> Option<Result<Detection, DetectError>> {
        Some(self.detect(path, &String::from_utf8_lossy(bytes)))
    }

    fn detect(&self, path: &str, source: &str) -> Result<Detection, DetectError> {
        let kind =
            kind_of(path).ok_or_else(|| DetectError("not a recognised config file".into()))?;
        let mut d = Detection::default();
        let mut section = String::new();
        for (i, raw) in source.lines().enumerate() {
            let line_no = (i + 1) as u32;
            let line = strip_comment(raw).trim();
            if line.is_empty() {
                continue;
            }
            if kind == Kind::OpenSsl {
                if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                    section = name.trim().to_ascii_lowercase();
                    continue;
                }
                if let Some((key, value)) = line.split_once('=') {
                    openssl_setting(path, line_no, &section, key.trim(), value.trim(), &mut d);
                }
                continue;
            }
            let (directive, value) = match line.split_once(char::is_whitespace) {
                Some((k, v)) => (k, v.trim().trim_end_matches(';').trim()),
                None => continue,
            };
            let value = value.trim_matches('"').trim_matches('\'');
            let ctx = Ctx {
                path,
                line: line_no,
            };
            match kind {
                Kind::Nginx => nginx_setting(&ctx, directive, value, &mut d),
                Kind::Apache => apache_setting(&ctx, directive, value, &mut d),
                Kind::WebServer => {
                    nginx_setting(&ctx, directive, value, &mut d);
                    apache_setting(&ctx, directive, value, &mut d);
                }
                Kind::Ssh => ssh_setting(&ctx, directive, value, &mut d),
                Kind::OpenSsl => {}
            }
        }
        Ok(d)
    }
}

struct Ctx<'a> {
    path: &'a str,
    line: u32,
}

impl Ctx<'_> {
    fn finding(
        &self,
        rule: &str,
        symbol: &str,
        algorithm: Algorithm,
        usage: Usage,
        params: Params,
        confidence: Confidence,
    ) -> Finding {
        let mut f = Finding::new(
            rule,
            algorithm,
            usage,
            params,
            confidence,
            Location::new(self.path, self.line, None),
        );
        f.symbol = Some(symbol.to_string());
        f
    }
}

/// Drop a trailing `#` comment that is not inside quotes.
fn strip_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    for (i, c) in line.char_indices() {
        match (quote, c) {
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), c) if c == q => quote = None,
            (None, '#') => return &line[..i],
            _ => {}
        }
    }
    line
}

fn params_curve(curve: &str) -> Params {
    let mut p = Params::unknown();
    p.curve = Param::Known(curve.into());
    p
}

fn params_bits(bits: u32) -> Params {
    let mut p = Params::unknown();
    p.key_bits = Param::Known(bits);
    p
}

/// A protocol version name as written in nginx, Apache or OpenSSL config, when it is one that is
/// deprecated (`SSLv2`, `SSLv3`, `TLSv1`, `TLSv1.1`). Modern versions are not findings.
fn legacy_version(token: &str) -> Option<&'static str> {
    match token.trim_start_matches(['+', '-']) {
        "SSLv2" => Some("sslv2"),
        "SSLv3" => Some("sslv3"),
        "TLSv1" | "TLSv1.0" => Some("1.0"),
        "TLSv1.1" => Some("1.1"),
        _ => None,
    }
}

fn version_finding(ctx: &Ctx<'_>, directive: &str, short: &str) -> Finding {
    let name = if short.starts_with("ssl") {
        short.to_string()
    } else {
        format!("tls{short}")
    };
    ctx.finding(
        &format!("tls.version.{short}"),
        directive,
        Algorithm::Other(name),
        Usage::Other,
        Params::unknown(),
        Confidence::High,
    )
}

/// A TLS key-exchange group name as OpenSSL, nginx and the IANA registry spell it.
fn group(name: &str) -> Option<(Algorithm, Params, String)> {
    let n = name.trim();
    Some(match n.to_ascii_lowercase().as_str() {
        "x25519" => (Algorithm::X25519, params_curve("X25519"), "x25519".into()),
        "prime256v1" | "secp256r1" | "p-256" => {
            (Algorithm::Ecdh, params_curve("P-256"), "secp256r1".into())
        }
        "secp384r1" | "p-384" => (Algorithm::Ecdh, params_curve("P-384"), "secp384r1".into()),
        "secp521r1" | "p-521" => (Algorithm::Ecdh, params_curve("P-521"), "secp521r1".into()),
        "x25519mlkem768" => (
            Algorithm::Hybrid("x25519-mlkem768".into()),
            Params::unknown(),
            "x25519mlkem768".into(),
        ),
        "secp256r1mlkem768" => (
            Algorithm::Hybrid("secp256r1-mlkem768".into()),
            Params::unknown(),
            "secp256r1mlkem768".into(),
        ),
        "secp384r1mlkem1024" => (
            Algorithm::Hybrid("secp384r1-mlkem1024".into()),
            Params::unknown(),
            "secp384r1mlkem1024".into(),
        ),
        n if n.starts_with("brainpoolp") => {
            (Algorithm::Ecdh, params_curve(name.trim()), n.to_string())
        }
        "ffdhe2048" => (Algorithm::Dh, params_bits(2048), "ffdhe2048".into()),
        "ffdhe3072" => (Algorithm::Dh, params_bits(3072), "ffdhe3072".into()),
        "ffdhe4096" => (Algorithm::Dh, params_bits(4096), "ffdhe4096".into()),
        _ => return None,
    })
}

fn groups(ctx: &Ctx<'_>, directive: &str, value: &str, d: &mut Detection) {
    for token in value.split([':', ',']) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        match group(token) {
            Some((algorithm, params, name)) => d.findings.push(ctx.finding(
                &format!("tls.group.{name}"),
                directive,
                algorithm,
                Usage::KeyExchange,
                params,
                Confidence::High,
            )),
            None => d.notes.push(format!(
                "{}:{}: {directive} names `{token}`, which is not a group this tool models",
                ctx.path, ctx.line
            )),
        }
    }
}

/// Algorithms named by one OpenSSL cipher-suite name such as `ECDHE-RSA-AES128-GCM-SHA256`.
/// Mirrors the IANA-name mapping used for live probes: key exchange, authentication, and the
/// legacy bulk ciphers and hashes that are findings; AES, ChaCha and HMAC are out of scope.
fn openssl_cipher_algorithms(name: &str) -> Vec<(Algorithm, Usage)> {
    let parts: Vec<&str> = name.split('-').collect();
    let has = |t: &str| parts.contains(&t);
    let mut out = Vec::new();
    let ecdhe = has("ECDHE") || has("ECDH");
    let dhe = has("DHE") || has("EDH") || has("DH");
    if ecdhe {
        out.push((Algorithm::Ecdh, Usage::KeyExchange));
    } else if dhe {
        out.push((Algorithm::Dh, Usage::KeyExchange));
    } else if !has("PSK") && !has("SRP") && !name.starts_with("TLS_") {
        // No exchange token at all (`AES128-SHA`): plain RSA key transport.
        out.push((Algorithm::Rsa, Usage::KeyExchange));
    }
    if (ecdhe || dhe) && has("RSA") {
        out.push((Algorithm::Rsa, Usage::Signature));
    }
    if has("ECDSA") {
        out.push((Algorithm::Ecdsa, Usage::Signature));
    }
    if has("DSS") {
        out.push((Algorithm::Dsa, Usage::Signature));
    }
    if has("3DES") || (has("DES") && has("CBC3")) {
        out.push((Algorithm::TripleDes, Usage::Encryption));
    } else if has("DES") {
        out.push((Algorithm::Des, Usage::Encryption));
    }
    if has("RC4") {
        out.push((Algorithm::Rc4, Usage::Encryption));
    }
    if has("MD5") {
        out.push((Algorithm::Md5, Usage::Hash));
    }
    out
}

/// A cipher-list entry that is a concrete suite name, not an alias or a rule such as `HIGH`,
/// `kEECDH+aRSA`, `!aNULL` or `@STRENGTH`.
fn is_suite_name(token: &str) -> bool {
    token.contains('-')
        && !token.starts_with(['!', '-', '+', '@'])
        && !token.contains('+')
        && token
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// What one OpenSSL cipher-string alias part means for the inventory. Aliases such as `HIGH`
/// stay unresolved; the parts that name a key exchange, authentication or a legacy cipher do not.
fn alias_part(part: &str) -> Option<(Algorithm, Usage)> {
    Some(match part {
        "EECDH" | "ECDHE" | "kEECDH" | "kECDHE" | "ECDH" | "kECDH" => {
            (Algorithm::Ecdh, Usage::KeyExchange)
        }
        "EDH" | "DHE" | "kEDH" | "kDHE" | "DH" | "kDH" => (Algorithm::Dh, Usage::KeyExchange),
        "ECDSA" | "aECDSA" => (Algorithm::Ecdsa, Usage::Signature),
        "aRSA" => (Algorithm::Rsa, Usage::Signature),
        "kRSA" | "RSA" => (Algorithm::Rsa, Usage::KeyExchange),
        "DSS" | "aDSS" => (Algorithm::Dsa, Usage::Signature),
        "3DES" => (Algorithm::TripleDes, Usage::Encryption),
        "DES" => (Algorithm::Des, Usage::Encryption),
        "RC4" => (Algorithm::Rc4, Usage::Encryption),
        "MD5" => (Algorithm::Md5, Usage::Hash),
        _ => return None,
    })
}

fn cipher_list(ctx: &Ctx<'_>, directive: &str, value: &str, d: &mut Detection) {
    let mut aliases = false;
    for token in value.split([':', ',', ' ']) {
        // `AES128-SHA@SECLEVEL=0` carries a security-level suffix; the name is what precedes it.
        let token = token.split('@').next().unwrap_or("").trim();
        if token.is_empty() || token.starts_with(['!', '-', '+']) {
            continue; // exclusions remove suites; `+X` only reorders them
        }
        if is_suite_name(token) {
            for (algorithm, usage) in openssl_cipher_algorithms(token) {
                d.findings.push(ctx.finding(
                    &format!("tls.suite.{token}"),
                    directive,
                    algorithm,
                    usage,
                    Params::unknown(),
                    Confidence::Medium,
                ));
            }
            continue;
        }
        // `EECDH+aRSA+AESGCM` selects suites matching every part, so each part that names an
        // algorithm is one in use; `HIGH`, `AESGCM` and the like name none.
        let mut named = false;
        for part in token.split('+') {
            if let Some((algorithm, usage)) = alias_part(part) {
                named = true;
                d.findings.push(ctx.finding(
                    &format!("tls.alias.{token}"),
                    directive,
                    algorithm,
                    usage,
                    Params::unknown(),
                    Confidence::Medium,
                ));
            }
        }
        if !named {
            aliases = true;
        }
    }
    if aliases {
        d.notes.push(format!(
            "{}:{}: {directive} uses cipher aliases (HIGH, DEFAULT, ...); the suites they expand to are not resolved",
            ctx.path, ctx.line
        ));
    }
}

/// TLS signature-algorithm lists (`ECDSA+SHA256:ed25519`, `rsa_pss_rsae_sha256`): the signature
/// scheme and, when it is one of the findings, the hash.
fn signature_algorithms(ctx: &Ctx<'_>, directive: &str, value: &str, d: &mut Detection) {
    for token in value.split([':', ',']) {
        let t = token.trim().to_ascii_lowercase();
        if t.is_empty() {
            continue;
        }
        let (scheme, hash) = match t.split_once('+') {
            Some((a, b)) => (a.to_string(), b.to_string()),
            None => (t.clone(), t.clone()),
        };
        let algorithm = if scheme.starts_with("rsa") || scheme == "pss" {
            Some(Algorithm::Rsa)
        } else if scheme.starts_with("ecdsa") {
            Some(Algorithm::Ecdsa)
        } else if scheme == "ed25519" {
            Some(Algorithm::Ed25519)
        } else if scheme.starts_with("dsa") {
            Some(Algorithm::Dsa)
        } else if matches!(scheme.as_str(), "mldsa44" | "mldsa65" | "mldsa87") {
            let mut p = Params::unknown();
            p.parameter_set = Param::Known(format!("ML-DSA-{}", &scheme[5..]));
            d.findings.push(ctx.finding(
                &format!("tls.sigalg.{t}"),
                directive,
                Algorithm::MlDsa,
                Usage::Signature,
                p,
                Confidence::High,
            ));
            None
        } else {
            None
        };
        if let Some(a) = algorithm {
            d.findings.push(ctx.finding(
                &format!("tls.sigalg.{t}"),
                directive,
                a,
                Usage::Signature,
                Params::unknown(),
                Confidence::High,
            ));
        }
        let hash_alg = if hash.contains("sha1") {
            Some(Algorithm::Sha1)
        } else if hash.contains("md5") {
            Some(Algorithm::Md5)
        } else {
            None
        };
        if let Some(h) = hash_alg {
            d.findings.push(ctx.finding(
                &format!("tls.sigalg.{t}"),
                directive,
                h,
                Usage::Hash,
                Params::unknown(),
                Confidence::High,
            ));
        }
    }
}

fn nginx_setting(ctx: &Ctx<'_>, directive: &str, value: &str, d: &mut Detection) {
    match directive {
        "ssl_protocols" => {
            for token in value.split_whitespace() {
                if let Some(short) = legacy_version(token) {
                    d.findings.push(version_finding(ctx, directive, short));
                }
            }
        }
        "ssl_ciphers" => cipher_list(ctx, directive, value, d),
        "ssl_ecdh_curve" => groups(ctx, directive, value, d),
        _ => {}
    }
}

fn apache_setting(ctx: &Ctx<'_>, directive: &str, value: &str, d: &mut Detection) {
    match directive.to_ascii_lowercase().as_str() {
        "sslprotocol" => {
            let mut all = false;
            for token in value.split_whitespace() {
                if token.starts_with('-') {
                    continue; // explicitly disabled
                }
                if token.eq_ignore_ascii_case("all") {
                    all = true;
                } else if let Some(short) = legacy_version(token) {
                    d.findings.push(version_finding(ctx, directive, short));
                }
            }
            if all {
                d.notes.push(format!(
                    "{}:{}: SSLProtocol all enables whatever versions the OpenSSL build allows; the effective set is not resolved",
                    ctx.path, ctx.line
                ));
            }
        }
        "sslciphersuite" => cipher_list(ctx, directive, value, d),
        "sslopensslconfcmd" => {
            let (cmd, arg) = value.split_once(char::is_whitespace).unwrap_or((value, ""));
            let arg = arg.trim();
            match cmd.to_ascii_lowercase().as_str() {
                "curves" | "groups" | "ecdhparameters" => groups(ctx, directive, arg, d),
                "minprotocol" | "maxprotocol" => {
                    if let Some(short) = legacy_version(arg) {
                        d.findings.push(version_finding(ctx, directive, short));
                    }
                }
                _ => {}
            }
        }
        _ => {}
    }
}

/// An OpenSSH algorithm list: `+` appends to the defaults (which depend on the version), `-`
/// removes, `^` prepends. Names after `-` are not in use; wildcards are not expanded.
fn ssh_list(ctx: &Ctx<'_>, directive: &str, rule: &str, value: &str, d: &mut Detection) {
    let (removing, list) = match value.chars().next() {
        Some('-') => (true, &value[1..]),
        Some('+' | '^') => (false, &value[1..]),
        _ => (false, value),
    };
    if removing {
        return;
    }
    for name in list.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        if name.contains('*') || name.contains('?') {
            d.notes.push(format!(
                "{}:{}: {directive} uses the pattern `{name}`, which is not expanded",
                ctx.path, ctx.line
            ));
            continue;
        }
        let classified = match rule {
            "kex" => classify_kex(name),
            "cipher" => classify_cipher(name).map(|a| (a, Params::unknown())),
            _ => classify_host_key(name),
        };
        if let Some((algorithm, params)) = classified {
            let usage = match rule {
                "kex" => Usage::KeyExchange,
                "cipher" => Usage::Encryption,
                _ => Usage::Signature,
            };
            d.findings.push(ctx.finding(
                &format!("ssh.{rule}.{name}"),
                directive,
                algorithm,
                usage,
                params,
                Confidence::High,
            ));
        }
    }
}

fn ssh_setting(ctx: &Ctx<'_>, directive: &str, value: &str, d: &mut Detection) {
    let value = value.trim_start_matches('=').trim();
    match directive.to_ascii_lowercase().as_str() {
        "kexalgorithms" => ssh_list(ctx, directive, "kex", value, d),
        "ciphers" => ssh_list(ctx, directive, "cipher", value, d),
        "hostkeyalgorithms"
        | "pubkeyacceptedalgorithms"
        | "pubkeyacceptedkeytypes"
        | "casignaturealgorithms"
        | "hostbasedacceptedalgorithms" => ssh_list(ctx, directive, "hostkey", value, d),
        _ => {}
    }
}

fn openssl_setting(
    path: &str,
    line: u32,
    section: &str,
    key: &str,
    value: &str,
    d: &mut Detection,
) {
    let ctx = Ctx { path, line };
    let value = value.trim_matches('"');
    match key.to_ascii_lowercase().as_str() {
        // A maximum of TLS 1.0 means TLS 1.0 is what gets negotiated, so it is a use like a minimum.
        "minprotocol" | "maxprotocol" => {
            if let Some(short) = legacy_version(value) {
                d.findings.push(version_finding(&ctx, key, short));
            }
        }
        k if k.ends_with("cipherstring") || k.ends_with("ciphers") => {
            cipher_list(&ctx, key, value, d)
        }
        "signaturealgorithms" | "clientsignaturealgorithms" => {
            signature_algorithms(&ctx, key, value, d)
        }
        // OpenSSL's TSA section: the digests a time-stamp request may use.
        "digests" => {
            for name in value.split(',').map(str::trim) {
                let hash = match name.to_ascii_lowercase().as_str() {
                    "md5" => Some(Algorithm::Md5),
                    "sha1" => Some(Algorithm::Sha1),
                    _ => None,
                };
                if let Some(h) = hash {
                    d.findings.push(ctx.finding(
                        "config.openssl.digests",
                        key,
                        h,
                        Usage::Hash,
                        Params::unknown(),
                        Confidence::High,
                    ));
                }
            }
        }
        "groups" | "curves" => groups(&ctx, key, value, d),
        // The RSA key size `openssl req` generates by default, from the `[req]` section only.
        "default_bits" if section == "req" => match value.parse::<u32>() {
            Ok(bits) => d.findings.push(ctx.finding(
                "config.openssl.default_bits",
                key,
                Algorithm::Rsa,
                Usage::KeyGeneration,
                params_bits(bits),
                Confidence::High,
            )),
            Err(_) => d.warnings.push(format!(
                "{path}:{line}: default_bits `{value}` is not a number"
            )),
        },
        "default_md" => {
            let hash = match value.to_ascii_lowercase().as_str() {
                "md5" => Some(Algorithm::Md5),
                "sha1" => Some(Algorithm::Sha1),
                _ => None,
            };
            if let Some(h) = hash {
                d.findings.push(ctx.finding(
                    "config.openssl.default_md",
                    key,
                    h,
                    Usage::Hash,
                    Params::unknown(),
                    Confidence::High,
                ));
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(path: &str, text: &str) -> Detection {
        ConfigFileDetector.detect(path, text).unwrap()
    }

    fn rules(d: &Detection) -> Vec<String> {
        d.findings.iter().map(|f| f.rule_id.clone()).collect()
    }

    #[test]
    fn recognises_config_files_by_name_and_directory() {
        let d = ConfigFileDetector;
        for p in [
            "etc/ssh/sshd_config",
            "etc/ssh/sshd_config.d/10-crypto.conf",
            "nginx.conf",
            "etc/nginx/conf.d/tls.conf",
            "etc/httpd/conf.d/ssl.conf",
            "ssl/openssl.cnf",
            "test/ssl-tests/10-resumption.cnf",
            "conf/nginx.tmpl",
            "httpd-ssl.conf",
            "snippets/ssl-params.conf",
            "h5bp/tls/policy_strict.conf",
        ] {
            assert!(d.handles(p), "{p}");
        }
        assert!(
            d.handles("app/settings.conf"),
            "any .conf is read, for specific directives only"
        );
        assert!(!d.handles("main.go"));
    }

    #[test]
    fn nginx_versions_curves_and_ciphers() {
        let d = scan(
            "nginx.conf",
            "ssl_protocols TLSv1 TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519:prime256v1;\nssl_ciphers \"ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA:RC4-MD5:!aNULL\";\n",
        );
        let r = rules(&d);
        assert!(r.contains(&"tls.version.1.0".to_string()));
        assert!(!r.iter().any(|x| x == "tls.version.1.2"));
        let old = scan("nginx.conf", "ssl_protocols SSLv2 SSLv3;\n");
        assert_eq!(rules(&old), ["tls.version.sslv2", "tls.version.sslv3"]);
        let dss = scan("nginx.conf", "ssl_ciphers DHE-DSS-AES128-SHA;\n");
        assert!(dss.findings.iter().any(|f| f.algorithm == Algorithm::Dsa));
        assert!(r.contains(&"tls.group.x25519".to_string()));
        assert!(r.contains(&"tls.group.secp256r1".to_string()));
        assert!(r.contains(&"tls.suite.RC4-MD5".to_string()));
        let plain_rsa = d.findings.iter().any(|f| {
            f.rule_id == "tls.suite.AES128-SHA"
                && f.algorithm == Algorithm::Rsa
                && f.usage == Usage::KeyExchange
        });
        assert!(plain_rsa, "AES128-SHA is RSA key transport");
    }

    #[test]
    fn ssl_snippets_of_unknown_server_use_both_directive_sets() {
        let d = scan(
            "ssl-params.conf",
            "ssl_protocols TLSv1.1;\nSSLProtocol +TLSv1\n",
        );
        assert_eq!(rules(&d), ["tls.version.1.1", "tls.version.1.0"]);
    }

    #[test]
    fn aliases_are_noted_not_expanded() {
        let d = scan("nginx.conf", "ssl_ciphers HIGH:!aNULL:!MD5;\n");
        assert!(d.findings.is_empty());
        assert!(d.notes.iter().any(|n| n.contains("aliases")));
    }

    #[test]
    fn exclusions_and_comments_are_not_uses() {
        let d = scan(
            "nginx.conf",
            "# ssl_protocols TLSv1;\nssl_ciphers 'ECDHE-ECDSA-AES256-GCM-SHA384:!RC4-MD5'; # trailing\n",
        );
        assert!(
            !rules(&d).iter().any(|r| r.contains("RC4")),
            "{:?}",
            rules(&d)
        );
        assert!(!rules(&d).iter().any(|r| r.starts_with("tls.version")));
    }

    #[test]
    fn sshd_lists_follow_openssh_modifiers() {
        let d = scan(
            "sshd_config",
            "KexAlgorithms mlkem768x25519-sha256,ecdh-sha2-nistp256\nHostKeyAlgorithms ssh-ed25519,ssh-rsa\nCiphers -3des-cbc\nPubkeyAcceptedAlgorithms +ssh-dss\n",
        );
        let r = rules(&d);
        assert!(r.contains(&"ssh.kex.mlkem768x25519-sha256".to_string()));
        assert!(r.contains(&"ssh.kex.ecdh-sha2-nistp256".to_string()));
        assert!(r.contains(&"ssh.hostkey.ssh-rsa".to_string()));
        assert!(r.contains(&"ssh.hostkey.ssh-dss".to_string()));
        assert!(
            !r.iter().any(|x| x.contains("3des")),
            "a removed cipher is not in use"
        );
    }

    #[test]
    fn ssh_wildcards_are_not_expanded() {
        let d = scan("ssh_config", "KexAlgorithms diffie-hellman-group*\n");
        assert!(d.findings.is_empty());
        assert!(d.notes.iter().any(|n| n.contains("not expanded")));
    }

    #[test]
    fn openssl_conf_reads_key_size_hash_and_protocol() {
        let d = scan(
            "openssl.cnf",
            "[ req ]\ndefault_bits = 1024\ndefault_md = sha1\n[ system_default_sect ]\nMinProtocol = TLSv1\nGroups = X25519:P-256\n",
        );
        let bits = d
            .findings
            .iter()
            .find(|f| f.rule_id == "config.openssl.default_bits")
            .unwrap();
        assert_eq!(bits.params.key_bits, Param::Known(1024));
        let r = rules(&d);
        assert!(r.contains(&"config.openssl.default_md".to_string()));
        assert!(r.contains(&"tls.version.1.0".to_string()));
        assert!(r.contains(&"tls.group.x25519".to_string()));
    }

    #[test]
    fn a_maximum_protocol_of_tls10_is_a_use() {
        let d = scan(
            "10-resumption.cnf",
            "[s]\nMaxProtocol = TLSv1\nMinProtocol = TLSv1.2\n",
        );
        assert_eq!(rules(&d), ["tls.version.1.0"]);
    }

    #[test]
    fn default_bits_outside_the_req_section_is_ignored() {
        let d = scan("openssl.cnf", "[ other ]\ndefault_bits = 1024\n");
        assert!(d.findings.is_empty());
    }

    #[test]
    fn apache_all_is_noted_and_legacy_versions_are_found() {
        let d = scan(
            "httpd.conf",
            "SSLProtocol all -SSLv3 +TLSv1\nSSLCipherSuite HIGH:!aNULL\n",
        );
        assert!(rules(&d).contains(&"tls.version.1.0".to_string()));
        assert!(d.notes.iter().any(|n| n.contains("SSLProtocol all")));
    }

    #[test]
    fn old_style_alias_combinations_name_their_algorithms() {
        let d = scan(
            "nginx.conf",
            "ssl_ciphers EECDH+aRSA+AESGCM:RC4+RSA:+HIGH:!aNULL;\n",
        );
        let algs: Vec<_> = d.findings.iter().map(|f| f.algorithm.clone()).collect();
        assert!(algs.contains(&Algorithm::Ecdh));
        assert!(algs.contains(&Algorithm::Rc4));
        assert!(algs.contains(&Algorithm::Rsa));
        assert!(
            d.notes.is_empty(),
            "AESGCM and +HIGH are not unresolved aliases: {:?}",
            d.notes
        );
    }

    #[test]
    fn an_unrelated_conf_file_yields_nothing() {
        let d = scan(
            "app/supervisord.conf",
            "[program:x]\ncommand=/bin/run --ciphers fast\nSSLNote hi\n",
        );
        assert!(d.findings.is_empty() && d.notes.is_empty());
    }

    #[test]
    fn pss_and_ml_dsa_signature_schemes_are_read() {
        let d = scan("1.cnf", "[s]\nSignatureAlgorithms = pSs+SHA256:MLdsA44\n");
        let algs: Vec<_> = d.findings.iter().map(|f| f.algorithm.clone()).collect();
        assert!(algs.contains(&Algorithm::Rsa) && algs.contains(&Algorithm::MlDsa));
    }

    #[test]
    fn a_security_level_suffix_is_not_part_of_the_suite_name() {
        let d = scan(
            "1.cnf",
            "[s]\nCipherString = AES128-SHA@SECLEVEL=0\nRenegotiateCiphers = AES128-SHA\n",
        );
        assert_eq!(d.findings.len(), 2);
    }

    #[test]
    fn openssl_signature_algorithm_lists_are_read() {
        let d = scan(
            "1.cnf",
            "[s]\nSignatureAlgorithms = ecdSA+SHA256:RSA+SHA1:eD25519:rsa_pss_rsae_sha256\n",
        );
        let algs: Vec<_> = d.findings.iter().map(|f| f.algorithm.clone()).collect();
        for a in [
            Algorithm::Ecdsa,
            Algorithm::Rsa,
            Algorithm::Sha1,
            Algorithm::Ed25519,
        ] {
            assert!(algs.contains(&a), "{a:?}");
        }
    }

    #[test]
    fn apache_openssl_conf_commands_and_tsa_digests_are_read() {
        let d = scan(
            "ssl.conf",
            "SSLOpenSSLConfCmd Curves X25519:brainpoolP256r1\n",
        );
        assert_eq!(rules(&d), ["tls.group.x25519", "tls.group.brainpoolp256r1"]);
        let t = scan(
            "openssl.cnf",
            "[tsa]\ndigests = sha1, sha256\ndefault_md = md5\n",
        );
        assert_eq!(t.findings.len(), 2);
    }

    #[test]
    fn a_stray_non_utf8_byte_does_not_hide_settings() {
        let mut bytes = b"# caf\xe9 comment\nssl_protocols TLSv1;\n".to_vec();
        bytes.extend_from_slice(b"ssl_ciphers RC4-MD5;\n");
        let d = ConfigFileDetector
            .detect_bytes("nginx.conf", &bytes)
            .unwrap()
            .unwrap();
        let r: Vec<_> = d.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(
            r.contains(&"tls.version.1.0") && r.contains(&"tls.suite.RC4-MD5"),
            "{r:?}"
        );
    }
}
