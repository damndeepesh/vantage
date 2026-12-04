//! Certificate, key and certificate-request files checked into a repository.
//!
//! Reads PEM and DER certificates, certificate requests, public keys, private keys (OpenSSL
//! and OpenSSH formats), DH parameters, and OpenSSH public-key lines (`ssh-rsa AAAA...`).
//! Only metadata leaves this module: algorithm, key size or curve, signature algorithm. Key
//! bytes are parsed in memory to learn a size and are never stored or printed. An encrypted
//! private key has no readable algorithm, so it is reported as unknown rather than guessed.
//!
//! PKCS#12 and JKS keystores are not read here: they are binary, almost always password
//! protected, and their contents cannot be inventoried without the password.

use std::io::Cursor;

use x509_parser::der_parser::der::parse_der;
use x509_parser::der_parser::oid::Oid;
use x509_parser::prelude::{FromDer, X509CertificationRequest};
use x509_parser::x509::SubjectPublicKeyInfo;

use crate::detector::{DetectError, Detection, Detector};
use crate::finding::{Algorithm, Confidence, Finding, Location, Param, Params, Usage};
use crate::probe::cert;

pub struct CertFileDetector;

/// Extensions that hold PEM or DER key material.
const EXTENSIONS: &[&str] = &[
    ".pem", ".crt", ".cer", ".csr", ".key", ".pub", ".p8", ".pkcs8", ".der",
];
/// Well-known file names with no extension.
const NAMES: &[&str] = &["authorized_keys", "known_hosts"];
/// ssh-keygen default and numbered names (`id_rsa`, `id_ed25519_work`); `.pub` is covered above.
const KEY_PREFIXES: &[&str] = &["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];

impl Detector for CertFileDetector {
    fn id(&self) -> &'static str {
        "certfile"
    }

    fn handles(&self, path: &str) -> bool {
        let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
        EXTENSIONS.iter().any(|e| name.ends_with(e))
            || NAMES.contains(&name.as_str())
            || KEY_PREFIXES.iter().any(|p| name.starts_with(p))
    }

    fn detect(&self, path: &str, source: &str) -> Result<Detection, DetectError> {
        Ok(scan_text(path, source))
    }

    fn detect_bytes(&self, path: &str, bytes: &[u8]) -> Option<Result<Detection, DetectError>> {
        Some(Ok(scan_der(path, bytes)))
    }
}

fn new_finding(
    rule: &str,
    path: &str,
    line: u32,
    symbol: &str,
    algorithm: Algorithm,
    usage: Usage,
    params: Params,
) -> Finding {
    let mut f = Finding::new(
        rule,
        algorithm,
        usage,
        params,
        Confidence::High,
        Location::new(path, line, None),
    );
    f.symbol = Some(symbol.to_string());
    f
}

/// A PEM block: its label, decoded bytes and the 1-based line of its BEGIN marker.
struct Block {
    label: String,
    der: Vec<u8>,
    line: u32,
    index: usize,
}

fn blocks(source: &str, warnings: &mut Vec<String>, path: &str) -> Vec<Block> {
    let mut out = Vec::new();
    let mut current: Option<(String, u32, String)> = None;
    for (i, line) in source.lines().enumerate() {
        let line = line.trim_end();
        if let Some(label) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"))
        {
            current = Some((label.to_string(), (i + 1) as u32, format!("{line}\n")));
        } else if let Some((label, start, text)) = current.as_mut() {
            text.push_str(line);
            text.push('\n');
            if line.starts_with("-----END ") {
                let (label, start, text) = (label.clone(), *start, std::mem::take(text));
                current = None;
                match x509_parser::pem::Pem::read(Cursor::new(text.as_bytes())) {
                    Ok((pem, _)) => out.push(Block {
                        label,
                        der: pem.contents,
                        line: start,
                        index: out.len(),
                    }),
                    Err(_) => warnings.push(format!(
                        "{path}:{start}: {label} block could not be decoded"
                    )),
                }
            }
        }
    }
    out
}

fn scan_text(path: &str, source: &str) -> Detection {
    let mut d = Detection::default();
    let found = blocks(source, &mut d.warnings, path);
    for b in &found {
        let symbol = format!("{path}#{}[{}]", b.label.to_ascii_lowercase(), b.index);
        let line = b.line;
        match b.label.as_str() {
            "CERTIFICATE" | "TRUSTED CERTIFICATE" | "X509 CERTIFICATE" => {
                let (mut f, w) =
                    cert::findings_as("file.cert", path, &symbol, std::slice::from_ref(&b.der));
                f.iter_mut().for_each(|x| x.location.line = line);
                d.findings.extend(f);
                d.warnings
                    .extend(w.into_iter().map(|m| format!("{m} (line {line})")));
            }
            "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => {
                csr(path, line, &symbol, &b.der, &mut d)
            }
            "PUBLIC KEY" => match SubjectPublicKeyInfo::from_der(&b.der) {
                Ok((_, spki)) => match cert::public_key(&spki) {
                    Some((a, p)) => d.findings.push(new_finding(
                        "file.public_key",
                        path,
                        line,
                        &symbol,
                        a,
                        Usage::Signature,
                        p,
                    )),
                    None => d.warnings.push(format!(
                        "{path}:{line}: public key algorithm is not modelled"
                    )),
                },
                Err(_) => d
                    .warnings
                    .push(format!("{path}:{line}: public key could not be parsed")),
            },
            "RSA PRIVATE KEY"
            | "EC PRIVATE KEY"
            | "PRIVATE KEY"
            | "DSA PRIVATE KEY"
            | "OPENSSH PRIVATE KEY"
            | "ENCRYPTED PRIVATE KEY" => match private_key(&b.label, &b.der) {
                Some((a, p)) => d.findings.push(new_finding(
                    "file.private_key",
                    path,
                    line,
                    &symbol,
                    a,
                    Usage::Other,
                    p,
                )),
                None => d.notes.push(format!(
                    "{path}:{line}: {} is encrypted or in a form whose algorithm cannot be read",
                    b.label
                )),
            },
            "DH PARAMETERS" => {
                let mut p = Params::unknown();
                if let Some(bits) = dh_bits(&b.der) {
                    p.key_bits = Param::Known(bits);
                }
                d.findings.push(new_finding(
                    "file.dh_params",
                    path,
                    line,
                    &symbol,
                    Algorithm::Dh,
                    Usage::KeyExchange,
                    p,
                ));
            }
            _ => {} // Not key material we model (e.g. PKCS7, CRL): ignored on purpose.
        }
    }
    ssh_public_keys(path, source, &mut d);
    d
}

fn scan_der(path: &str, bytes: &[u8]) -> Detection {
    let mut d = Detection::default();
    let symbol = format!("{path}#der");
    let (mut f, w) = cert::findings_as("file.cert", path, &symbol, &[bytes.to_vec()]);
    f.iter_mut().for_each(|x| x.location.line = 1);
    if f.is_empty() && w.iter().any(|m| m.contains("could not be parsed")) {
        // Not a certificate: maybe a request, key or keystore. Try a request, else say so.
        csr(path, 1, &symbol, bytes, &mut d);
        if d.findings.is_empty() && d.warnings.is_empty() {
            d.warnings.push(format!(
                "{path}: binary file is not a DER certificate or request (keystores are not read)"
            ));
        }
        return d;
    }
    d.findings.extend(f);
    d.warnings.extend(w);
    d
}

fn csr(path: &str, line: u32, symbol: &str, der: &[u8], d: &mut Detection) {
    let Ok((_, req)) = X509CertificationRequest::from_der(der) else {
        d.warnings.push(format!(
            "{path}:{line}: certificate request could not be parsed"
        ));
        return;
    };
    if let Some((a, p)) = cert::public_key(&req.certification_request_info.subject_pki) {
        d.findings.push(new_finding(
            "file.csr.public_key",
            path,
            line,
            symbol,
            a,
            Usage::Signature,
            p,
        ));
    }
    if let Some((a, hash)) =
        cert::signature_by_oid(&req.signature_algorithm.algorithm.to_id_string())
    {
        d.findings.push(new_finding(
            "file.csr.signature",
            path,
            line,
            symbol,
            a,
            Usage::Signature,
            Params::unknown(),
        ));
        if let Some(h) = hash {
            d.findings.push(new_finding(
                "file.csr.signature_hash",
                path,
                line,
                symbol,
                h,
                Usage::Hash,
                Params::unknown(),
            ));
        }
    }
}

/// Bit length of a big-endian unsigned integer, ignoring leading zero bytes.
fn bit_length(bytes: &[u8]) -> Option<u32> {
    let start = bytes.iter().position(|b| *b != 0)?;
    let rest = &bytes[start..];
    u32::try_from(rest.len() * 8 - rest[0].leading_zeros() as usize).ok()
}

fn dh_bits(der: &[u8]) -> Option<u32> {
    let (_, obj) = parse_der(der).ok()?;
    let seq = obj.as_sequence().ok()?;
    bit_length(seq.first()?.as_slice().ok()?)
}

fn rsa_private_bits(der: &[u8]) -> Option<u32> {
    // RSAPrivateKey ::= SEQUENCE { version, modulus, ... }
    let (_, obj) = parse_der(der).ok()?;
    let seq = obj.as_sequence().ok()?;
    bit_length(seq.get(1)?.as_slice().ok()?)
}

fn oid_string(oid: &Oid<'_>) -> String {
    oid.to_id_string()
}

/// Algorithm and parameters of a private key, or `None` when it is encrypted or unreadable.
fn private_key(label: &str, der: &[u8]) -> Option<(Algorithm, Params)> {
    let mut p = Params::unknown();
    match label {
        "RSA PRIVATE KEY" => {
            if let Some(bits) = rsa_private_bits(der) {
                p.key_bits = Param::Known(bits);
            }
            Some((Algorithm::Rsa, p))
        }
        "DSA PRIVATE KEY" => Some((Algorithm::Dsa, p)),
        "EC PRIVATE KEY" => {
            // ECPrivateKey ::= SEQUENCE { version, privateKey, [0] parameters, ... }
            let (_, obj) = parse_der(der).ok()?;
            let seq = obj.as_sequence().ok()?;
            for item in seq.iter().skip(2) {
                if let Ok(inner) = item
                    .as_slice()
                    .and_then(|s| parse_der(s).map_err(|_| unreachable_err()))
                    && let Ok(oid) = inner.1.as_oid()
                    && let Some(c) = cert::curve_name(&oid_string(oid))
                {
                    p.curve = Param::Known(c.into());
                }
            }
            Some((Algorithm::Ecdsa, p))
        }
        "PRIVATE KEY" => {
            // PKCS#8: SEQUENCE { version, SEQUENCE { oid, params }, OCTET STRING key }
            let (_, obj) = parse_der(der).ok()?;
            let seq = obj.as_sequence().ok()?;
            let alg = seq.get(1)?.as_sequence().ok()?;
            let oid = oid_string(alg.first()?.as_oid().ok()?);
            match oid.as_str() {
                "1.2.840.113549.1.1.1" => {
                    if let Ok(inner) = seq.get(2)?.as_slice()
                        && let Some(bits) = rsa_private_bits(inner)
                    {
                        p.key_bits = Param::Known(bits);
                    }
                    Some((Algorithm::Rsa, p))
                }
                "1.2.840.10045.2.1" => {
                    if let Some(c) = alg
                        .get(1)
                        .and_then(|o| o.as_oid().ok())
                        .and_then(|o| cert::curve_name(&oid_string(o)))
                    {
                        p.curve = Param::Known(c.into());
                    }
                    Some((Algorithm::Ecdsa, p))
                }
                "1.3.101.112" => Some((Algorithm::Ed25519, p)),
                "1.3.101.110" => Some((Algorithm::X25519, p)),
                "1.2.840.10040.4.1" => Some((Algorithm::Dsa, p)),
                _ => None,
            }
        }
        "OPENSSH PRIVATE KEY" => openssh_private(der),
        _ => None, // ENCRYPTED PRIVATE KEY: the algorithm is inside the ciphertext.
    }
}

fn unreachable_err() -> x509_parser::der_parser::error::BerError {
    x509_parser::der_parser::error::BerError::InvalidTag
}

/// Reads a length-prefixed string; returns it and the remainder.
fn ssh_string(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = u32::from_be_bytes(b.get(..4)?.try_into().ok()?) as usize;
    let end = 4usize.checked_add(len)?;
    Some((b.get(4..end)?, b.get(end..)?))
}

/// The public-key blob of an OpenSSH private key is stored unencrypted, so the algorithm is
/// readable even when the private part is passphrase protected.
fn openssh_private(der: &[u8]) -> Option<(Algorithm, Params)> {
    let rest = der.strip_prefix(b"openssh-key-v1\0")?;
    let (_cipher, rest) = ssh_string(rest)?;
    let (_kdf, rest) = ssh_string(rest)?;
    let (_kdfopts, rest) = ssh_string(rest)?;
    let rest = rest.get(4..)?; // number of keys
    let (blob, _) = ssh_string(rest)?;
    ssh_blob(blob)
}

/// Algorithm of an SSH public-key blob (`string keytype, ...key fields`).
fn ssh_blob(blob: &[u8]) -> Option<(Algorithm, Params)> {
    let (kind, rest) = ssh_string(blob)?;
    let mut p = Params::unknown();
    match std::str::from_utf8(kind).ok()? {
        "ssh-rsa" => {
            let (_e, rest) = ssh_string(rest)?;
            let (n, _) = ssh_string(rest)?;
            if let Some(bits) = bit_length(n) {
                p.key_bits = Param::Known(bits);
            }
            Some((Algorithm::Rsa, p))
        }
        "ssh-ed25519" => Some((Algorithm::Ed25519, p)),
        "ssh-dss" => Some((Algorithm::Dsa, p)),
        k if k.starts_with("ecdsa-sha2-nistp") => {
            p.curve = Param::Known(
                match k {
                    "ecdsa-sha2-nistp256" => "P-256",
                    "ecdsa-sha2-nistp384" => "P-384",
                    "ecdsa-sha2-nistp521" => "P-521",
                    _ => return Some((Algorithm::Ecdsa, Params::unknown())),
                }
                .into(),
            );
            Some((Algorithm::Ecdsa, p))
        }
        _ => None,
    }
}

/// `ssh-rsa AAAA... comment` lines, as in `authorized_keys`, `known_hosts` and `*.pub`.
fn ssh_public_keys(path: &str, source: &str, d: &mut Detection) {
    for (i, line) in source.lines().enumerate() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with("-----") {
            continue;
        }
        let Some(kind_at) = line
            .split_whitespace()
            .position(|t| t.starts_with("ssh-") || t.starts_with("ecdsa-sha2-"))
        else {
            continue;
        };
        let Some(b64) = line.split_whitespace().nth(kind_at + 1) else {
            continue;
        };
        let wrapped = format!("-----BEGIN SSH-----\n{b64}\n-----END SSH-----\n");
        let Ok((pem, _)) = x509_parser::pem::Pem::read(Cursor::new(wrapped.as_bytes())) else {
            continue;
        };
        if let Some((a, p)) = ssh_blob(&pem.contents) {
            d.findings.push(new_finding(
                "file.ssh_public_key",
                path,
                (i + 1) as u32,
                &format!("{path}#ssh[{}]", i + 1),
                a,
                Usage::Signature,
                p,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_key_and_certificate_names() {
        let d = CertFileDetector;
        for p in ["a/b.pem", "x.KEY", "id_rsa", "ssh/authorized_keys", "c.der"] {
            assert!(d.handles(p), "{p}");
        }
        assert!(!d.handles("main.go"));
    }
}
