//! SSH probing: read the server's KEXINIT, which lists every key-exchange, host-key
//! and cipher algorithm it supports in plaintext (RFC 4253 section 7.1), before any
//! key exchange happens. We send only our version banner.

use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use super::{ProbeError, Target};
use crate::finding::{Algorithm, Confidence, Finding, Location, Param, Params, Usage};

/// What an SSH server offers.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SshResult {
    pub banner: String,
    pub kex: Vec<String>,
    pub host_keys: Vec<String>,
    pub ciphers: Vec<String>,
}

const OUR_BANNER: &[u8] = b"SSH-2.0-vantage-probe\r\n";
const MAX_PACKET: usize = 35_000;

fn name_list(r: &mut &[u8]) -> Option<Vec<String>> {
    let len = usize::try_from(u32::from_be_bytes(r.get(..4)?.try_into().ok()?)).ok()?;
    let list = r.get(4..4 + len)?;
    *r = &r[4 + len..];
    let text = std::str::from_utf8(list).ok()?;
    Some(
        text.split(',')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
    )
}

/// Parse the server's banner line and its first packet (the KEXINIT).
pub fn parse(bytes: &[u8]) -> Result<SshResult, String> {
    // Servers may send text before the banner; the banner starts with `SSH-`.
    let mut rest = bytes;
    let banner = loop {
        let end = rest
            .iter()
            .position(|b| *b == b'\n')
            .ok_or("no SSH banner")?;
        let line = String::from_utf8_lossy(&rest[..end]).trim_end().to_string();
        rest = &rest[end + 1..];
        if line.starts_with("SSH-") {
            break line;
        }
    };
    if !banner.starts_with("SSH-2.0-") && !banner.starts_with("SSH-1.99-") {
        return Err(format!("unsupported SSH version: {banner}"));
    }
    let len = usize::try_from(u32::from_be_bytes(
        rest.get(..4)
            .ok_or("no key exchange packet")?
            .try_into()
            .map_err(|_| "short packet")?,
    ))
    .map_err(|_| "bad packet length")?;
    if len > MAX_PACKET {
        return Err("key exchange packet too large".into());
    }
    let packet = rest
        .get(4..4 + len)
        .ok_or("truncated key exchange packet")?;
    let padding = usize::from(*packet.first().ok_or("empty packet")?);
    let payload = packet
        .get(1..len.checked_sub(padding).ok_or("bad padding")?)
        .ok_or("bad padding")?;
    if payload.first() != Some(&20) || payload.len() < 17 {
        return Err("first packet is not KEXINIT".into());
    }
    let mut r = &payload[17..];
    let mut lists = Vec::new();
    for _ in 0..4 {
        lists.push(name_list(&mut r).ok_or("malformed name list")?);
    }
    // Client-to-server and server-to-client ciphers are listed separately.
    let mut ciphers = lists[2].clone();
    for c in &lists[3] {
        if !ciphers.contains(c) {
            ciphers.push(c.clone());
        }
    }
    Ok(SshResult {
        banner,
        kex: lists.remove(0),
        host_keys: lists.remove(0),
        ciphers,
    })
}

/// Connect, send our banner, read the banner and KEXINIT.
pub fn fetch(target: &Target, timeout: Duration) -> Result<SshResult, ProbeError> {
    let addr = (target.host.as_str(), target.port)
        .to_socket_addrs()
        .map_err(|e| ProbeError::Unreachable(format!("cannot resolve {}: {e}", target.host)))?
        .next()
        .ok_or_else(|| ProbeError::Unreachable("no address".into()))?;
    let mut s = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| ProbeError::Unreachable(e.to_string()))?;
    let deadline = Instant::now() + timeout;
    let _ = s.set_write_timeout(Some(timeout));
    s.write_all(OUR_BANNER)
        .map_err(|e| ProbeError::Unreachable(e.to_string()))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while buf.len() < MAX_PACKET + 1024 {
        match super::read_by(&mut s, deadline, &mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        if parse(&buf).is_ok() {
            break;
        }
    }
    parse(&buf)
        .map_err(|e| ProbeError::Unreachable(format!("not an SSH server or no KEXINIT: {e}")))
}

fn params(curve: Option<&str>, bits: Option<u32>) -> Params {
    let mut p = Params::unknown();
    if let Some(c) = curve {
        p.curve = Param::Known(c.into());
    }
    if let Some(b) = bits {
        p.key_bits = Param::Known(b);
    }
    p
}

/// Key-exchange algorithm name to what it is, or `None` for signalling names.
pub fn classify_kex(name: &str) -> Option<(Algorithm, Params)> {
    let base = name.split('@').next().unwrap_or(name);
    Some(match base {
        "mlkem768x25519-sha256" => (
            Algorithm::Hybrid("x25519-mlkem768".into()),
            params(None, None),
        ),
        "mlkem768nistp256-sha256" => (
            Algorithm::Hybrid("secp256r1-mlkem768".into()),
            params(None, None),
        ),
        "mlkem1024nistp384-sha384" => (
            Algorithm::Hybrid("secp384r1-mlkem1024".into()),
            params(None, None),
        ),
        "sntrup761x25519-sha512" => (
            Algorithm::Hybrid("sntrup761-x25519".into()),
            params(None, None),
        ),
        "curve25519-sha256" => (Algorithm::X25519, params(Some("X25519"), None)),
        "ecdh-sha2-nistp256" => (Algorithm::Ecdh, params(Some("P-256"), None)),
        "ecdh-sha2-nistp384" => (Algorithm::Ecdh, params(Some("P-384"), None)),
        "ecdh-sha2-nistp521" => (Algorithm::Ecdh, params(Some("P-521"), None)),
        "diffie-hellman-group1-sha1" => (Algorithm::Dh, params(None, Some(1024))),
        "diffie-hellman-group14-sha1" | "diffie-hellman-group14-sha256" => {
            (Algorithm::Dh, params(None, Some(2048)))
        }
        "diffie-hellman-group15-sha512" => (Algorithm::Dh, params(None, Some(3072))),
        "diffie-hellman-group16-sha512" => (Algorithm::Dh, params(None, Some(4096))),
        "diffie-hellman-group17-sha512" => (Algorithm::Dh, params(None, Some(6144))),
        "diffie-hellman-group18-sha512" => (Algorithm::Dh, params(None, Some(8192))),
        "diffie-hellman-group-exchange-sha1" | "diffie-hellman-group-exchange-sha256" => {
            (Algorithm::Dh, params(None, None))
        }
        _ => return None,
    })
}

/// Host-key algorithm name to what it is. Certificate and security-key variants
/// classify by their base algorithm.
pub fn classify_host_key(name: &str) -> Option<(Algorithm, Params)> {
    let base = name.split('@').next().unwrap_or(name);
    let base = base.strip_prefix("sk-").unwrap_or(base);
    let base = base.strip_suffix("-cert-v01").unwrap_or(base);
    Some(match base {
        "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512" => (Algorithm::Rsa, params(None, None)),
        "ssh-dss" => (Algorithm::Dsa, params(None, None)),
        "ssh-ed25519" => (Algorithm::Ed25519, params(None, None)),
        "ecdsa-sha2-nistp256" => (Algorithm::Ecdsa, params(Some("P-256"), None)),
        "ecdsa-sha2-nistp384" => (Algorithm::Ecdsa, params(Some("P-384"), None)),
        "ecdsa-sha2-nistp521" => (Algorithm::Ecdsa, params(Some("P-521"), None)),
        _ => return None,
    })
}

/// Only legacy ciphers are findings; AES and ChaCha are out of scope.
pub fn classify_cipher(name: &str) -> Option<Algorithm> {
    if name.starts_with("3des") {
        Some(Algorithm::TripleDes)
    } else if name.starts_with("arcfour") {
        Some(Algorithm::Rc4)
    } else {
        None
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

/// Findings for one SSH endpoint. These are what the server offers, not what a
/// given client would negotiate.
pub fn findings(path: &str, symbol: &str, r: &SshResult) -> Vec<Finding> {
    let mut out = Vec::new();
    for n in &r.kex {
        if let Some((a, p)) = classify_kex(n) {
            out.push(finding(
                path,
                symbol,
                format!("ssh.kex.{n}"),
                a,
                Usage::KeyExchange,
                p,
            ));
        }
    }
    for n in &r.host_keys {
        if let Some((a, p)) = classify_host_key(n) {
            out.push(finding(
                path,
                symbol,
                format!("ssh.hostkey.{n}"),
                a,
                Usage::Signature,
                p,
            ));
        }
    }
    for n in &r.ciphers {
        if let Some(a) = classify_cipher(n) {
            out.push(finding(
                path,
                symbol,
                format!("ssh.cipher.{n}"),
                a,
                Usage::Encryption,
                Params::unknown(),
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;

    fn list(items: &[&str]) -> Vec<u8> {
        let text = items.join(",");
        let mut v = u32::try_from(text.len()).unwrap().to_be_bytes().to_vec();
        v.extend_from_slice(text.as_bytes());
        v
    }

    /// A server's banner followed by a KEXINIT packet.
    fn server(kex: &[&str], hostkeys: &[&str], enc: &[&str]) -> Vec<u8> {
        let mut payload = vec![20];
        payload.extend_from_slice(&[0; 16]);
        for l in [
            kex,
            hostkeys,
            enc,
            enc,
            &["hmac-sha2-256"],
            &["hmac-sha2-256"],
            &["none"],
            &["none"],
            &[],
            &[],
        ] {
            payload.extend(list(l));
        }
        payload.extend_from_slice(&[0, 0, 0, 0, 0]);
        let padding = 8 - (payload.len() + 5) % 8;
        let mut packet = vec![u8::try_from(padding).unwrap()];
        packet.extend_from_slice(&payload);
        packet.extend(std::iter::repeat_n(0u8, padding));
        let mut out = b"Welcome\r\nSSH-2.0-OpenSSH_10.0\r\n".to_vec();
        out.extend_from_slice(&u32::try_from(packet.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&packet);
        out
    }

    #[test]
    fn a_kexinit_is_parsed_after_pre_banner_text() {
        let bytes = server(
            &["mlkem768x25519-sha256", "curve25519-sha256", "ext-info-s"],
            &["ssh-ed25519", "rsa-sha2-512"],
            &["chacha20-poly1305@openssh.com", "3des-cbc"],
        );
        let r = parse(&bytes).unwrap();
        assert_eq!(r.banner, "SSH-2.0-OpenSSH_10.0");
        assert_eq!(r.kex[0], "mlkem768x25519-sha256");
        assert_eq!(r.host_keys, ["ssh-ed25519", "rsa-sha2-512"]);
        assert_eq!(r.ciphers, ["chacha20-poly1305@openssh.com", "3des-cbc"]);
    }

    #[test]
    fn garbage_and_truncation_are_errors_never_panics() {
        assert!(parse(b"").is_err());
        assert!(parse(b"HTTP/1.1 200 OK\r\n\r\n").is_err());
        assert!(parse(b"SSH-1.5-old\r\n").is_err());
        let good = server(&["curve25519-sha256"], &["ssh-ed25519"], &["aes128-ctr"]);
        for cut in 0..good.len() {
            let _ = parse(&good[..cut]);
        }
        let mut huge = b"SSH-2.0-x\r\n".to_vec();
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse(&huge).is_err());
    }

    #[test]
    fn algorithms_are_classified_and_signalling_names_ignored() {
        let (a, _) = classify_kex("mlkem768x25519-sha256").unwrap();
        assert_eq!(a.name(), "hybrid:x25519-mlkem768");
        let (a, p) = classify_kex("sntrup761x25519-sha512@openssh.com").unwrap();
        assert_eq!(a.name(), "hybrid:sntrup761-x25519");
        assert_eq!(p.curve, Param::Unknown);
        assert_eq!(
            classify_kex("diffie-hellman-group14-sha256")
                .unwrap()
                .1
                .key_bits,
            Param::Known(2048)
        );
        assert_eq!(
            classify_kex("ecdh-sha2-nistp384").unwrap().1.curve,
            Param::Known("P-384".into())
        );
        assert!(
            classify_kex("ext-info-s").is_none()
                && classify_kex("kex-strict-s-v00@openssh.com").is_none()
        );
        assert_eq!(
            classify_host_key("ssh-rsa-cert-v01@openssh.com")
                .unwrap()
                .0
                .name(),
            "rsa"
        );
        assert_eq!(
            classify_host_key("sk-ssh-ed25519@openssh.com")
                .unwrap()
                .0
                .name(),
            "ed25519"
        );
        assert_eq!(classify_host_key("ssh-dss").unwrap().0.name(), "dsa");
        assert!(classify_host_key("ssh-ed448").is_none());
        assert_eq!(classify_cipher("3des-cbc").unwrap().name(), "3des");
        assert_eq!(classify_cipher("arcfour256").unwrap().name(), "rc4");
        assert!(classify_cipher("aes256-gcm@openssh.com").is_none());
    }

    #[test]
    fn findings_carry_the_endpoint_as_path_and_symbol() {
        let r = parse(&server(
            &["mlkem768x25519-sha256", "ecdh-sha2-nistp256"],
            &["ssh-rsa"],
            &["arcfour"],
        ))
        .unwrap();
        let f = findings("ssh://h:22", "h:22", &r);
        let rules: Vec<&str> = f.iter().map(|x| x.rule_id.as_str()).collect();
        assert_eq!(
            rules,
            [
                "ssh.kex.mlkem768x25519-sha256",
                "ssh.kex.ecdh-sha2-nistp256",
                "ssh.hostkey.ssh-rsa",
                "ssh.cipher.arcfour"
            ]
        );
        assert!(
            f.iter()
                .all(|x| x.location.path == "ssh://h:22" && x.symbol.as_deref() == Some("h:22"))
        );
    }

    #[test]
    fn fetch_reads_a_loopback_server_and_rejects_a_non_ssh_one() {
        use std::net::TcpListener;
        let bytes = server(&["curve25519-sha256"], &["ssh-ed25519"], &["aes128-ctr"]);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 64];
            let _ = s.read(&mut b);
            s.write_all(&bytes).unwrap();
        });
        let t = Target {
            host: "127.0.0.1".into(),
            port,
        };
        assert_eq!(
            fetch(&t, Duration::from_secs(2)).unwrap().kex,
            ["curve25519-sha256"]
        );

        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        });
        let t = Target {
            host: "127.0.0.1".into(),
            port,
        };
        assert!(fetch(&t, Duration::from_millis(500)).is_err());
    }
}
