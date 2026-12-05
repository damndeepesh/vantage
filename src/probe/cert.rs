//! Server certificates. TLS 1.3 encrypts the Certificate message, so this runs a real
//! handshake with rustls and reads the chain the server sends. Nothing is trusted:
//! the verifier accepts any chain and signature, because the point is to inventory what
//! the server presents, including expired, self-signed and weak certificates.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::public_key::PublicKey;
use x509_parser::x509::SubjectPublicKeyInfo;

use super::starttls::Starttls;
use super::{ProbeError, Target};
use crate::finding::{Algorithm, Confidence, Finding, Location, Param, Params, Usage};

/// The handshake must finish, but trust is not a question this tool asks.
#[derive(Debug)]
struct AcceptAny(Vec<SignatureScheme>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.clone()
    }
}

/// A socket whose every read is bounded by one overall deadline, so `complete_io`, which
/// may read several times per call, cannot be stretched by a server dripping bytes.
struct DeadlineStream {
    sock: TcpStream,
    deadline: Instant,
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        super::read_by(&mut self.sock, self.deadline, buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        super::write_by(&mut self.sock, self.deadline, buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.sock.flush()
    }
}

fn config() -> Result<ClientConfig, String> {
    // Classical groups are enough to complete a handshake and read the chain. The deprecation
    // is about offering post-quantum groups, which this client does not need to; a server that
    // accepts only post-quantum key exchange yields no certificate and is reported as such.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let schemes = provider
        .signature_verification_algorithms
        .supported_schemes();
    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())
        .map(|b| {
            b.dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAny(schemes)))
                .with_no_client_auth()
        })
}

/// The DER certificates the server sends, leaf first. The handshake gets one overall
/// deadline; no application data is sent and the connection is dropped afterwards.
pub fn fetch(
    target: &Target,
    timeout: Duration,
    starttls: Option<Starttls>,
) -> Result<Vec<Vec<u8>>, ProbeError> {
    let fail = |why: String| ProbeError::Unreachable(why);
    let (sock, deadline) = super::connect(target, timeout, starttls)?;
    let mut sock = DeadlineStream { sock, deadline };
    let name = ServerName::try_from(target.host.clone())
        .map_err(|e| fail(format!("invalid server name: {e}")))?;
    let mut conn = ClientConnection::new(Arc::new(config().map_err(fail)?), name)
        .map_err(|e| fail(e.to_string()))?;
    while conn.is_handshaking() {
        // Every read inside complete_io is bounded by the deadline, so this ends.
        conn.complete_io(&mut sock)
            .map_err(|e| fail(format!("handshake failed: {e}")))?;
    }
    conn.peer_certificates()
        .map(|c| c.iter().map(|d| d.as_ref().to_vec()).collect())
        .ok_or_else(|| fail("the server sent no certificate".into()))
}

pub(crate) fn curve_name(oid: &str) -> Option<&'static str> {
    match oid {
        "1.2.840.10045.3.1.7" => Some("P-256"),
        "1.3.132.0.34" => Some("P-384"),
        "1.3.132.0.35" => Some("P-521"),
        _ => None,
    }
}

fn mldsa_set(oid: &str) -> Option<&'static str> {
    match oid {
        "2.16.840.1.101.3.4.3.17" => Some("ML-DSA-44"),
        "2.16.840.1.101.3.4.3.18" => Some("ML-DSA-65"),
        "2.16.840.1.101.3.4.3.19" => Some("ML-DSA-87"),
        _ => None,
    }
}

/// Public-key algorithm of a certificate, or `None` for one we do not model.
pub(crate) fn public_key(spki: &SubjectPublicKeyInfo<'_>) -> Option<(Algorithm, Params)> {
    let oid = spki.algorithm.algorithm.to_id_string();
    let mut params = Params::unknown();
    let algorithm = match oid.as_str() {
        // RSASSA-PSS keys carry no usable size in their parameters here: unknown, not guessed.
        "1.2.840.113549.1.1.10" => Algorithm::Rsa,
        "1.2.840.113549.1.1.1" => {
            if let Ok(PublicKey::RSA(rsa)) = spki.parsed() {
                params.key_bits = Param::Known(u32::try_from(rsa.key_size()).ok()?);
            }
            Algorithm::Rsa
        }
        "1.2.840.10045.2.1" => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .and_then(|o| curve_name(&o.to_id_string()));
            if let Some(c) = curve {
                params.curve = Param::Known(c.into());
            }
            Algorithm::Ecdsa
        }
        "1.3.101.112" => Algorithm::Ed25519,
        "1.2.840.10040.4.1" | "1.3.14.3.2.12" => Algorithm::Dsa,
        other => {
            let set = mldsa_set(other)?;
            params.parameter_set = Param::Known(set.into());
            Algorithm::MlDsa
        }
    };
    Some((algorithm, params))
}

/// Signature algorithm of a certificate plus its hash when the hash is itself a finding.
fn signature(cert: &X509Certificate<'_>) -> Option<(Algorithm, Option<Algorithm>)> {
    signature_by_oid(&cert.signature_algorithm.algorithm.to_id_string())
}

/// The same, from a signature-algorithm OID (also used for certificate requests).
pub(crate) fn signature_by_oid(oid: &str) -> Option<(Algorithm, Option<Algorithm>)> {
    Some(match oid {
        "1.2.840.113549.1.1.4" => (Algorithm::Rsa, Some(Algorithm::Md5)),
        "1.2.840.113549.1.1.5" => (Algorithm::Rsa, Some(Algorithm::Sha1)),
        "1.2.840.113549.1.1.10"
        | "1.2.840.113549.1.1.14"
        | "1.2.840.113549.1.1.11"
        | "1.2.840.113549.1.1.12"
        | "1.2.840.113549.1.1.13" => (Algorithm::Rsa, None),
        "1.2.840.10045.4.1" => (Algorithm::Ecdsa, Some(Algorithm::Sha1)),
        "1.2.840.10045.4.3.1"
        | "1.2.840.10045.4.3.2"
        | "1.2.840.10045.4.3.3"
        | "1.2.840.10045.4.3.4" => (Algorithm::Ecdsa, None),
        "1.2.840.10040.4.3" | "1.3.14.3.2.27" => (Algorithm::Dsa, Some(Algorithm::Sha1)),
        // dsa-with-sha224/256/384/512: the SHA-2 hash is out of scope, the DSA key is not.
        "2.16.840.1.101.3.4.3.1"
        | "2.16.840.1.101.3.4.3.2"
        | "2.16.840.1.101.3.4.3.3"
        | "2.16.840.1.101.3.4.3.4" => (Algorithm::Dsa, None),
        "1.3.101.112" => (Algorithm::Ed25519, None),
        other => {
            mldsa_set(other)?;
            (Algorithm::MlDsa, None)
        }
    })
}

pub(crate) fn finding(
    path: &str,
    symbol: &str,
    rule: &str,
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
        Location::new(path, 1, None),
    );
    f.symbol = Some(symbol.to_string());
    f
}

/// Findings for a certificate chain (leaf first). A certificate that cannot be parsed or
/// uses an algorithm we do not model becomes a warning, never a silent gap.
pub fn findings(path: &str, symbol: &str, chain: &[Vec<u8>]) -> (Vec<Finding>, Vec<String>) {
    findings_as("tls.cert", path, symbol, chain)
}

/// As [`findings`], with the rule-id prefix chosen by the caller (`tls.cert`, `file.cert`).
pub(crate) fn findings_as(
    prefix: &str,
    path: &str,
    symbol: &str,
    chain: &[Vec<u8>],
) -> (Vec<Finding>, Vec<String>) {
    let mut out = Vec::new();
    let mut warnings = Vec::new();
    for (i, der) in chain.iter().enumerate() {
        let role = if i == 0 {
            "leaf".to_string()
        } else {
            format!("chain[{i}]")
        };
        let symbol = format!("{symbol}#{role}");
        let Ok((_, cert)) = X509Certificate::from_der(der) else {
            warnings.push(format!("{path}: {role} certificate could not be parsed"));
            continue;
        };
        match public_key(cert.public_key()) {
            Some((a, p)) => out.push(finding(
                path,
                &symbol,
                &format!("{prefix}.public_key"),
                a,
                Usage::Signature,
                p,
            )),
            None => warnings.push(format!(
                "{path}: {role} public key algorithm {} is not modelled",
                cert.public_key().algorithm.algorithm.to_id_string()
            )),
        }
        match signature(&cert) {
            Some((a, hash)) => {
                out.push(finding(
                    path,
                    &symbol,
                    &format!("{prefix}.signature"),
                    a,
                    Usage::Signature,
                    Params::unknown(),
                ));
                if let Some(h) = hash {
                    out.push(finding(
                        path,
                        &symbol,
                        &format!("{prefix}.signature_hash"),
                        h,
                        Usage::Hash,
                        Params::unknown(),
                    ));
                }
            }
            None => warnings.push(format!(
                "{path}: {role} signature algorithm {} is not modelled",
                cert.signature_algorithm.algorithm.to_id_string()
            )),
        }
    }
    (out, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pem_der(file: &str) -> Vec<u8> {
        let path = format!("{}/tests/fixtures/certs/{file}", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(path).unwrap();
        let (_, rest) = text.split_once("-----BEGIN CERTIFICATE-----").unwrap();
        let (body, _) = rest.split_once("-----END CERTIFICATE-----").unwrap();
        let clean: String = body.split_whitespace().collect();
        rustls::pki_types::pem::PemObject::from_pem_slice(
            format!("-----BEGIN CERTIFICATE-----\n{clean}\n-----END CERTIFICATE-----\n").as_bytes(),
        )
        .map(|c: CertificateDer<'_>| c.as_ref().to_vec())
        .unwrap()
    }

    fn rules(f: &[Finding]) -> Vec<(String, String, Param<u32>, Param<String>)> {
        f.iter()
            .map(|x| {
                (
                    x.rule_id.clone(),
                    x.algorithm.name(),
                    x.params.key_bits.clone(),
                    x.params.curve.clone(),
                )
            })
            .collect()
    }

    #[test]
    fn a_server_dripping_bytes_cannot_stretch_the_handshake() {
        use std::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            // A plausible record header, then one byte at a time, each inside any per-read timeout.
            for b in [0x16u8, 3, 3, 0x40, 0x00]
                .into_iter()
                .chain(std::iter::repeat_n(0, 60))
            {
                if s.write_all(&[b]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(80));
            }
        });
        let start = Instant::now();
        let r = fetch(
            &Target {
                host: "127.0.0.1".into(),
                port,
            },
            Duration::from_millis(400),
            None,
        );
        assert!(r.is_err());
        assert!(
            start.elapsed() < Duration::from_millis(1500),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn an_rsa_2048_sha256_certificate_reports_its_key_size() {
        let (f, w) = findings("tls://h:443", "h:443", &[pem_der("rsa2048.crt")]);
        assert!(w.is_empty(), "{w:?}");
        let r = rules(&f);
        assert!(r.contains(&(
            "tls.cert.public_key".into(),
            "rsa".into(),
            Param::Known(2048),
            Param::Unknown
        )));
        assert!(r.contains(&(
            "tls.cert.signature".into(),
            "rsa".into(),
            Param::Unknown,
            Param::Unknown
        )));
        assert!(!f.iter().any(|x| x.rule_id == "tls.cert.signature_hash"));
        assert_eq!(f[0].symbol.as_deref(), Some("h:443#leaf"));
    }

    #[test]
    fn a_weak_rsa_1024_sha1_certificate_also_reports_the_sha1_signature() {
        let (f, _) = findings("tls://h:443", "h:443", &[pem_der("rsa1024.crt")]);
        let r = rules(&f);
        assert!(r.contains(&(
            "tls.cert.public_key".into(),
            "rsa".into(),
            Param::Known(1024),
            Param::Unknown
        )));
        assert!(
            r.iter()
                .any(|x| x.0 == "tls.cert.signature_hash" && x.1 == "sha1")
        );
    }

    #[test]
    fn ec_certificates_report_their_curve() {
        for (file, curve) in [("p256.crt", "P-256"), ("p384.crt", "P-384")] {
            let (f, w) = findings("tls://h:443", "h:443", &[pem_der(file)]);
            assert!(w.is_empty());
            let key = f
                .iter()
                .find(|x| x.rule_id == "tls.cert.public_key")
                .unwrap();
            assert_eq!(key.algorithm.name(), "ecdsa");
            assert_eq!(key.params.curve, Param::Known(curve.into()), "{file}");
        }
    }

    #[test]
    fn a_chain_is_reported_per_certificate_and_junk_becomes_a_warning() {
        let chain = [
            pem_der("p256.crt"),
            pem_der("rsa2048.crt"),
            b"not a certificate".to_vec(),
        ];
        let (f, w) = findings("tls://h:443", "h:443", &chain);
        assert!(
            f.iter()
                .any(|x| x.symbol.as_deref() == Some("h:443#chain[1]"))
        );
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("chain[2]"));
    }
}
