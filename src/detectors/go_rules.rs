//! Go rule table: which standard-library identifiers indicate which
//! cryptographic use, and where their parameters appear.
//!
//! Identifiers come from the package listings on pkg.go.dev, read on
//! 2026-12-04 (see `docs/DETECTION-CATALOG.md`).

use crate::finding::{Algorithm, Usage};

/// Where a rule's parameter can be read from the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamSource {
    /// Nothing to resolve.
    None,
    /// Key size in bits is this argument (literal or constant).
    KeyBitsArg(usize),
    /// Curve is this argument, e.g. `elliptic.P256()`.
    CurveArg(usize),
    /// Parameter set is this argument, e.g. `mldsa.MLDSA65()`.
    MlDsaSetArg(usize),
    /// `dsa.ParameterSizes` constant such as `dsa.L2048N256` is this argument.
    DsaSizesArg(usize),
    /// The curve is fixed by the identifier.
    Curve(&'static str),
    /// The parameter set is fixed by the identifier.
    Set(&'static str),
}

/// The algorithm a rule reports.
#[derive(Debug, Clone)]
pub enum Algo {
    Plain(Algorithm),
    Hybrid(&'static str),
}

impl Algo {
    pub fn to_algorithm(&self) -> Algorithm {
        match self {
            Algo::Plain(a) => a.clone(),
            Algo::Hybrid(name) => Algorithm::Hybrid(name.to_string()),
        }
    }
}

/// One identifier-to-finding rule.
#[derive(Debug, Clone)]
pub struct Rule {
    /// Import path, e.g. `crypto/rsa`.
    pub package: &'static str,
    pub function: &'static str,
    pub algorithm: Algo,
    pub usage: Usage,
    pub params: ParamSource,
}

const fn rule(
    package: &'static str,
    function: &'static str,
    algorithm: Algo,
    usage: Usage,
    params: ParamSource,
) -> Rule {
    Rule {
        package,
        function,
        algorithm,
        usage,
        params,
    }
}

use Algo::{Hybrid, Plain};
use ParamSource as P;
use Usage as U;

const RSA: &str = "crypto/rsa";
const ECDSA: &str = "crypto/ecdsa";
const ECDH: &str = "crypto/ecdh";
const ED25519: &str = "crypto/ed25519";
const DSA: &str = "crypto/dsa";
const MLKEM: &str = "crypto/mlkem";
const MLDSA: &str = "crypto/mldsa";
const ELLIPTIC: &str = "crypto/elliptic";
const X509: &str = "crypto/x509";
const CRYPTO: &str = "crypto";
const AGE: &str = "filippo.io/age";
const NKEYS: &str = "github.com/nats-io/nkeys";
const NACL_BOX: &str = "golang.org/x/crypto/nacl/box";
/// Canonical name for go-jose in every major version and import path.
const JOSE: &str = "go-jose";
/// Canonical name for golang-jwt in every major version and import path.
const JWT: &str = "golang-jwt";
const SSH: &str = "golang.org/x/crypto/ssh";
const TLS: &str = "crypto/tls";
const X_CURVE25519: &str = "golang.org/x/crypto/curve25519";

static RULES: &[Rule] = &[
    // RSA
    rule(
        RSA,
        "GenerateKey",
        Plain(Algorithm::Rsa),
        U::KeyGeneration,
        P::KeyBitsArg(1),
    ),
    rule(
        RSA,
        "GenerateMultiPrimeKey",
        Plain(Algorithm::Rsa),
        U::KeyGeneration,
        P::None,
    ),
    rule(
        RSA,
        "EncryptPKCS1v15",
        Plain(Algorithm::Rsa),
        U::Encryption,
        P::None,
    ),
    rule(
        RSA,
        "DecryptPKCS1v15",
        Plain(Algorithm::Rsa),
        U::Encryption,
        P::None,
    ),
    rule(
        RSA,
        "DecryptPKCS1v15SessionKey",
        Plain(Algorithm::Rsa),
        U::Encryption,
        P::None,
    ),
    rule(
        RSA,
        "EncryptOAEP",
        Plain(Algorithm::Rsa),
        U::Encryption,
        P::None,
    ),
    rule(
        RSA,
        "EncryptOAEPWithOptions",
        Plain(Algorithm::Rsa),
        U::Encryption,
        P::None,
    ),
    rule(
        RSA,
        "DecryptOAEP",
        Plain(Algorithm::Rsa),
        U::Encryption,
        P::None,
    ),
    rule(
        RSA,
        "SignPKCS1v15",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(RSA, "SignPSS", Plain(Algorithm::Rsa), U::Signature, P::None),
    rule(
        RSA,
        "VerifyPKCS1v15",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        RSA,
        "VerifyPSS",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    // ECDSA
    rule(
        ECDSA,
        "GenerateKey",
        Plain(Algorithm::Ecdsa),
        U::KeyGeneration,
        P::CurveArg(0),
    ),
    rule(
        ECDSA,
        "Sign",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::None,
    ),
    rule(
        ECDSA,
        "SignASN1",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::None,
    ),
    rule(
        ECDSA,
        "Verify",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::None,
    ),
    rule(
        ECDSA,
        "VerifyASN1",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::None,
    ),
    // ECDH: the curve is the constructor name
    rule(
        ECDH,
        "P256",
        Plain(Algorithm::Ecdh),
        U::KeyExchange,
        P::Curve("P-256"),
    ),
    rule(
        ECDH,
        "P384",
        Plain(Algorithm::Ecdh),
        U::KeyExchange,
        P::Curve("P-384"),
    ),
    rule(
        ECDH,
        "P521",
        Plain(Algorithm::Ecdh),
        U::KeyExchange,
        P::Curve("P-521"),
    ),
    rule(
        ECDH,
        "X25519",
        Plain(Algorithm::X25519),
        U::KeyExchange,
        P::Curve("X25519"),
    ),
    rule(
        X_CURVE25519,
        "X25519",
        Plain(Algorithm::X25519),
        U::KeyExchange,
        P::Curve("X25519"),
    ),
    rule(
        X_CURVE25519,
        "ScalarMult",
        Plain(Algorithm::X25519),
        U::KeyExchange,
        P::Curve("X25519"),
    ),
    rule(
        X_CURVE25519,
        "ScalarBaseMult",
        Plain(Algorithm::X25519),
        U::KeyExchange,
        P::Curve("X25519"),
    ),
    // ML-DSA (FIPS 204): post-quantum signatures
    rule(
        MLDSA,
        "GenerateKey",
        Plain(Algorithm::MlDsa),
        U::KeyGeneration,
        P::MlDsaSetArg(0),
    ),
    rule(
        MLDSA,
        "NewPrivateKey",
        Plain(Algorithm::MlDsa),
        U::KeyGeneration,
        P::MlDsaSetArg(0),
    ),
    rule(
        MLDSA,
        "NewPublicKey",
        Plain(Algorithm::MlDsa),
        U::Signature,
        P::MlDsaSetArg(0),
    ),
    rule(
        MLDSA,
        "Verify",
        Plain(Algorithm::MlDsa),
        U::Signature,
        P::None,
    ),
    // Public-key parsing and the deprecated elliptic key generator
    rule(
        ECDSA,
        "ParseUncompressedPublicKey",
        Plain(Algorithm::Ecdsa),
        U::Other,
        P::CurveArg(0),
    ),
    rule(
        ELLIPTIC,
        "GenerateKey",
        Plain(Algorithm::Ecdh),
        U::KeyGeneration,
        P::CurveArg(0),
    ),
    // golang.org/x/crypto/ssh key and certificate algorithm constants
    rule(
        SSH,
        "KeyAlgoRSA",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        SSH,
        "KeyAlgoRSASHA256",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        SSH,
        "KeyAlgoRSASHA512",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        SSH,
        "SigAlgoRSA",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        SSH,
        "SigAlgoRSASHA2256",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        SSH,
        "SigAlgoRSASHA2512",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        SSH,
        "KeyAlgoDSA",
        Plain(Algorithm::Dsa),
        U::Signature,
        P::None,
    ),
    rule(
        SSH,
        "InsecureKeyAlgoDSA",
        Plain(Algorithm::Dsa),
        U::Signature,
        P::None,
    ),
    rule(
        SSH,
        "KeyAlgoECDSA256",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::Curve("P-256"),
    ),
    rule(
        SSH,
        "KeyAlgoSKECDSA256",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::Curve("P-256"),
    ),
    rule(
        SSH,
        "KeyAlgoECDSA384",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::Curve("P-384"),
    ),
    rule(
        SSH,
        "KeyAlgoECDSA521",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::Curve("P-521"),
    ),
    rule(
        SSH,
        "KeyAlgoED25519",
        Plain(Algorithm::Ed25519),
        U::Signature,
        P::None,
    ),
    rule(
        SSH,
        "KeyAlgoSKED25519",
        Plain(Algorithm::Ed25519),
        U::Signature,
        P::None,
    ),
    rule(
        SSH,
        "CertAlgoRSAv01",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        SSH,
        "CertAlgoRSASHA256v01",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        SSH,
        "CertAlgoRSASHA512v01",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        SSH,
        "CertSigAlgoRSAv01",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        SSH,
        "CertSigAlgoRSASHA2256v01",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        SSH,
        "CertSigAlgoRSASHA2512v01",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        SSH,
        "CertAlgoDSAv01",
        Plain(Algorithm::Dsa),
        U::Signature,
        P::None,
    ),
    rule(
        SSH,
        "CertAlgoECDSA256v01",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::Curve("P-256"),
    ),
    rule(
        SSH,
        "CertAlgoSKECDSA256v01",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::Curve("P-256"),
    ),
    rule(
        SSH,
        "CertAlgoECDSA384v01",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::Curve("P-384"),
    ),
    rule(
        SSH,
        "CertAlgoECDSA521v01",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::Curve("P-521"),
    ),
    rule(
        SSH,
        "CertAlgoED25519v01",
        Plain(Algorithm::Ed25519),
        U::Signature,
        P::None,
    ),
    rule(
        SSH,
        "CertAlgoSKED25519v01",
        Plain(Algorithm::Ed25519),
        U::Signature,
        P::None,
    ),
    // JOSE and JWT signing and key-management algorithms (HMAC is out of scope)
    rule(JOSE, "RS256", Plain(Algorithm::Rsa), U::Signature, P::None),
    rule(JOSE, "RS384", Plain(Algorithm::Rsa), U::Signature, P::None),
    rule(JOSE, "RS512", Plain(Algorithm::Rsa), U::Signature, P::None),
    rule(JOSE, "PS256", Plain(Algorithm::Rsa), U::Signature, P::None),
    rule(JOSE, "PS384", Plain(Algorithm::Rsa), U::Signature, P::None),
    rule(JOSE, "PS512", Plain(Algorithm::Rsa), U::Signature, P::None),
    rule(
        JOSE,
        "ES256",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::Curve("P-256"),
    ),
    rule(
        JOSE,
        "ES384",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::Curve("P-384"),
    ),
    rule(
        JOSE,
        "ES512",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::Curve("P-521"),
    ),
    rule(
        JOSE,
        "EdDSA",
        Plain(Algorithm::Ed25519),
        U::Signature,
        P::None,
    ),
    rule(
        JOSE,
        "RSA1_5",
        Plain(Algorithm::Rsa),
        U::Encryption,
        P::None,
    ),
    rule(
        JOSE,
        "RSA_OAEP",
        Plain(Algorithm::Rsa),
        U::Encryption,
        P::None,
    ),
    rule(
        JOSE,
        "RSA_OAEP_256",
        Plain(Algorithm::Rsa),
        U::Encryption,
        P::None,
    ),
    rule(
        JOSE,
        "ECDH_ES",
        Plain(Algorithm::Ecdh),
        U::KeyExchange,
        P::None,
    ),
    rule(
        JOSE,
        "ECDH_ES_A128KW",
        Plain(Algorithm::Ecdh),
        U::KeyExchange,
        P::None,
    ),
    rule(
        JOSE,
        "ECDH_ES_A192KW",
        Plain(Algorithm::Ecdh),
        U::KeyExchange,
        P::None,
    ),
    rule(
        JOSE,
        "ECDH_ES_A256KW",
        Plain(Algorithm::Ecdh),
        U::KeyExchange,
        P::None,
    ),
    rule(
        JWT,
        "SigningMethodRS256",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        JWT,
        "SigningMethodRS384",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        JWT,
        "SigningMethodRS512",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        JWT,
        "SigningMethodPS256",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        JWT,
        "SigningMethodPS384",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        JWT,
        "SigningMethodPS512",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        JWT,
        "SigningMethodES256",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::Curve("P-256"),
    ),
    rule(
        JWT,
        "SigningMethodES384",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::Curve("P-384"),
    ),
    rule(
        JWT,
        "SigningMethodES512",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::Curve("P-521"),
    ),
    rule(
        JWT,
        "SigningMethodEdDSA",
        Plain(Algorithm::Ed25519),
        U::Signature,
        P::None,
    ),
    // third-party libraries seen in real code: age, NATS nkeys, NaCl box (Curve25519)
    rule(
        AGE,
        "GenerateX25519Identity",
        Plain(Algorithm::X25519),
        U::KeyExchange,
        P::None,
    ),
    rule(
        AGE,
        "ParseX25519Identity",
        Plain(Algorithm::X25519),
        U::KeyExchange,
        P::None,
    ),
    rule(
        AGE,
        "ParseX25519Recipient",
        Plain(Algorithm::X25519),
        U::KeyExchange,
        P::None,
    ),
    rule(
        AGE,
        "GenerateHybridIdentity",
        Hybrid("mlkem768-x25519"),
        U::KeyExchange,
        P::None,
    ),
    rule(
        AGE,
        "ParseHybridIdentity",
        Hybrid("mlkem768-x25519"),
        U::KeyExchange,
        P::None,
    ),
    rule(
        AGE,
        "ParseHybridRecipient",
        Hybrid("mlkem768-x25519"),
        U::KeyExchange,
        P::None,
    ),
    rule(
        NKEYS,
        "CreateOperator",
        Plain(Algorithm::Ed25519),
        U::KeyGeneration,
        P::None,
    ),
    rule(
        NKEYS,
        "CreateAccount",
        Plain(Algorithm::Ed25519),
        U::KeyGeneration,
        P::None,
    ),
    rule(
        NKEYS,
        "CreateUser",
        Plain(Algorithm::Ed25519),
        U::KeyGeneration,
        P::None,
    ),
    rule(
        NKEYS,
        "CreatePair",
        Plain(Algorithm::Ed25519),
        U::KeyGeneration,
        P::None,
    ),
    rule(
        NACL_BOX,
        "GenerateKey",
        Plain(Algorithm::X25519),
        U::KeyExchange,
        P::None,
    ),
    rule(
        NACL_BOX,
        "Seal",
        Plain(Algorithm::X25519),
        U::KeyExchange,
        P::None,
    ),
    rule(
        NACL_BOX,
        "Open",
        Plain(Algorithm::X25519),
        U::KeyExchange,
        P::None,
    ),
    rule(
        NACL_BOX,
        "SealAnonymous",
        Plain(Algorithm::X25519),
        U::KeyExchange,
        P::None,
    ),
    rule(
        NACL_BOX,
        "OpenAnonymous",
        Plain(Algorithm::X25519),
        U::KeyExchange,
        P::None,
    ),
    // crypto.Hash constants that select a broken hash (SHA-2 and SHA-3 are out of scope)
    rule(CRYPTO, "MD5", Plain(Algorithm::Md5), U::Hash, P::None),
    rule(CRYPTO, "SHA1", Plain(Algorithm::Sha1), U::Hash, P::None),
    // ML-DSA parameter sets and signature-algorithm constants
    rule(
        MLDSA,
        "MLDSA44",
        Plain(Algorithm::MlDsa),
        U::Other,
        P::Set("ML-DSA-44"),
    ),
    rule(
        MLDSA,
        "MLDSA65",
        Plain(Algorithm::MlDsa),
        U::Other,
        P::Set("ML-DSA-65"),
    ),
    rule(
        MLDSA,
        "MLDSA87",
        Plain(Algorithm::MlDsa),
        U::Other,
        P::Set("ML-DSA-87"),
    ),
    rule(
        X509,
        "MLDSA",
        Plain(Algorithm::MlDsa),
        U::Signature,
        P::None,
    ),
    rule(
        X509,
        "MLDSA44",
        Plain(Algorithm::MlDsa),
        U::Signature,
        P::Set("ML-DSA-44"),
    ),
    rule(
        X509,
        "MLDSA65",
        Plain(Algorithm::MlDsa),
        U::Signature,
        P::Set("ML-DSA-65"),
    ),
    rule(
        X509,
        "MLDSA87",
        Plain(Algorithm::MlDsa),
        U::Signature,
        P::Set("ML-DSA-87"),
    ),
    // crypto/x509: the algorithm named by certificate and key helpers
    rule(
        X509,
        "MD2WithRSA",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        X509,
        "MD5WithRSA",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        X509,
        "SHA1WithRSA",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        X509,
        "SHA256WithRSA",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        X509,
        "SHA384WithRSA",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        X509,
        "SHA512WithRSA",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        X509,
        "SHA256WithRSAPSS",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        X509,
        "SHA384WithRSAPSS",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        X509,
        "SHA512WithRSAPSS",
        Plain(Algorithm::Rsa),
        U::Signature,
        P::None,
    ),
    rule(
        X509,
        "DSAWithSHA1",
        Plain(Algorithm::Dsa),
        U::Signature,
        P::None,
    ),
    rule(
        X509,
        "DSAWithSHA256",
        Plain(Algorithm::Dsa),
        U::Signature,
        P::None,
    ),
    rule(
        X509,
        "ECDSAWithSHA1",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::None,
    ),
    rule(
        X509,
        "ECDSAWithSHA256",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::None,
    ),
    rule(
        X509,
        "ECDSAWithSHA384",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::None,
    ),
    rule(
        X509,
        "ECDSAWithSHA512",
        Plain(Algorithm::Ecdsa),
        U::Signature,
        P::None,
    ),
    rule(
        X509,
        "PureEd25519",
        Plain(Algorithm::Ed25519),
        U::Signature,
        P::None,
    ),
    rule(X509, "RSA", Plain(Algorithm::Rsa), U::Other, P::None),
    rule(X509, "DSA", Plain(Algorithm::Dsa), U::Other, P::None),
    rule(X509, "ECDSA", Plain(Algorithm::Ecdsa), U::Other, P::None),
    rule(
        X509,
        "Ed25519",
        Plain(Algorithm::Ed25519),
        U::Other,
        P::None,
    ),
    rule(
        X509,
        "ParsePKCS1PrivateKey",
        Plain(Algorithm::Rsa),
        U::Other,
        P::None,
    ),
    rule(
        X509,
        "ParsePKCS1PublicKey",
        Plain(Algorithm::Rsa),
        U::Other,
        P::None,
    ),
    rule(
        X509,
        "MarshalPKCS1PrivateKey",
        Plain(Algorithm::Rsa),
        U::Other,
        P::None,
    ),
    rule(
        X509,
        "MarshalPKCS1PublicKey",
        Plain(Algorithm::Rsa),
        U::Other,
        P::None,
    ),
    rule(
        X509,
        "ParseECPrivateKey",
        Plain(Algorithm::Ecdsa),
        U::Other,
        P::None,
    ),
    rule(
        X509,
        "MarshalECPrivateKey",
        Plain(Algorithm::Ecdsa),
        U::Other,
        P::None,
    ),
    // Ed25519
    rule(
        ED25519,
        "GenerateKey",
        Plain(Algorithm::Ed25519),
        U::KeyGeneration,
        P::None,
    ),
    rule(
        ED25519,
        "NewKeyFromSeed",
        Plain(Algorithm::Ed25519),
        U::KeyGeneration,
        P::None,
    ),
    rule(
        ED25519,
        "Sign",
        Plain(Algorithm::Ed25519),
        U::Signature,
        P::None,
    ),
    rule(
        ED25519,
        "Verify",
        Plain(Algorithm::Ed25519),
        U::Signature,
        P::None,
    ),
    rule(
        ED25519,
        "VerifyWithOptions",
        Plain(Algorithm::Ed25519),
        U::Signature,
        P::None,
    ),
    // DSA (deprecated legacy algorithm)
    rule(
        DSA,
        "GenerateParameters",
        Plain(Algorithm::Dsa),
        U::KeyGeneration,
        P::DsaSizesArg(2),
    ),
    rule(
        DSA,
        "GenerateKey",
        Plain(Algorithm::Dsa),
        U::KeyGeneration,
        P::None,
    ),
    rule(DSA, "Sign", Plain(Algorithm::Dsa), U::Signature, P::None),
    rule(DSA, "Verify", Plain(Algorithm::Dsa), U::Signature, P::None),
    // Post-quantum KEM: the parameter set is in the name
    rule(
        MLKEM,
        "GenerateKey768",
        Plain(Algorithm::MlKem),
        U::KeyGeneration,
        P::Set("ML-KEM-768"),
    ),
    rule(
        MLKEM,
        "GenerateKey1024",
        Plain(Algorithm::MlKem),
        U::KeyGeneration,
        P::Set("ML-KEM-1024"),
    ),
    rule(
        MLKEM,
        "NewDecapsulationKey768",
        Plain(Algorithm::MlKem),
        U::KeyExchange,
        P::Set("ML-KEM-768"),
    ),
    rule(
        MLKEM,
        "NewDecapsulationKey1024",
        Plain(Algorithm::MlKem),
        U::KeyExchange,
        P::Set("ML-KEM-1024"),
    ),
    rule(
        MLKEM,
        "NewEncapsulationKey768",
        Plain(Algorithm::MlKem),
        U::KeyExchange,
        P::Set("ML-KEM-768"),
    ),
    rule(
        MLKEM,
        "NewEncapsulationKey1024",
        Plain(Algorithm::MlKem),
        U::KeyExchange,
        P::Set("ML-KEM-1024"),
    ),
    // TLS named groups (constants referenced in CurvePreferences)
    rule(
        TLS,
        "X25519MLKEM768",
        Hybrid("x25519-mlkem768"),
        U::KeyExchange,
        P::None,
    ),
    rule(
        TLS,
        "SecP256r1MLKEM768",
        Hybrid("secp256r1-mlkem768"),
        U::KeyExchange,
        P::None,
    ),
    rule(
        TLS,
        "SecP384r1MLKEM1024",
        Hybrid("secp384r1-mlkem1024"),
        U::KeyExchange,
        P::None,
    ),
    rule(
        TLS,
        "X25519",
        Plain(Algorithm::X25519),
        U::KeyExchange,
        P::Curve("X25519"),
    ),
    rule(
        TLS,
        "CurveP256",
        Plain(Algorithm::Ecdh),
        U::KeyExchange,
        P::Curve("P-256"),
    ),
    rule(
        TLS,
        "CurveP384",
        Plain(Algorithm::Ecdh),
        U::KeyExchange,
        P::Curve("P-384"),
    ),
    rule(
        TLS,
        "CurveP521",
        Plain(Algorithm::Ecdh),
        U::KeyExchange,
        P::Curve("P-521"),
    ),
    // Classically weak primitives
    rule(
        "crypto/des",
        "NewCipher",
        Plain(Algorithm::Des),
        U::Encryption,
        P::None,
    ),
    rule(
        "crypto/des",
        "NewTripleDESCipher",
        Plain(Algorithm::TripleDes),
        U::Encryption,
        P::None,
    ),
    rule(
        "crypto/rc4",
        "NewCipher",
        Plain(Algorithm::Rc4),
        U::Encryption,
        P::None,
    ),
    rule("crypto/md5", "New", Plain(Algorithm::Md5), U::Hash, P::None),
    rule("crypto/md5", "Sum", Plain(Algorithm::Md5), U::Hash, P::None),
    rule(
        "crypto/sha1",
        "New",
        Plain(Algorithm::Sha1),
        U::Hash,
        P::None,
    ),
    rule(
        "crypto/sha1",
        "Sum",
        Plain(Algorithm::Sha1),
        U::Hash,
        P::None,
    ),
];

/// Look up the rule for `package.function`.
pub fn find(package: &str, function: &str) -> Option<&'static Rule> {
    let package = canonical_package(package);
    RULES
        .iter()
        .find(|r| r.package == package && r.function == function)
}

/// Libraries that ship under several import paths (one per major version, plus a forked
/// gopkg.in path) are matched under one name.
fn canonical_package(path: &str) -> &str {
    let major = |rest: &str| {
        rest.is_empty()
            || rest
                .strip_prefix("/v")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    if let Some(rest) = path.strip_prefix("github.com/go-jose/go-jose")
        && major(rest)
    {
        return JOSE;
    }
    if let Some(rest) = path.strip_prefix("github.com/square/go-jose")
        && major(rest)
    {
        return JOSE;
    }
    if path.starts_with("gopkg.in/square/go-jose.v")
        || path.starts_with("gopkg.in/go-jose/go-jose.v")
    {
        return JOSE;
    }
    if let Some(rest) = path.strip_prefix("github.com/golang-jwt/jwt")
        && major(rest)
    {
        return JWT;
    }
    path
}

/// The public-key and weak-cipher algorithms named by a `crypto/tls` cipher-suite
/// constant such as `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`: key exchange, the
/// certificate signature, and a legacy bulk cipher (3DES, RC4). TLS 1.3 suites
/// (`TLS_AES_128_GCM_SHA256`) and signalling values name none.
pub fn cipher_suite_algorithms(name: &str) -> Vec<(Algorithm, Usage)> {
    let Some((exchange, bulk)) = name
        .strip_prefix("TLS_")
        .and_then(|n| n.split_once("_WITH_"))
    else {
        return Vec::new();
    };
    let mut out = match exchange {
        "RSA" => vec![(Algorithm::Rsa, Usage::KeyExchange)],
        "ECDHE_RSA" => vec![
            (Algorithm::Ecdh, Usage::KeyExchange),
            (Algorithm::Rsa, Usage::Signature),
        ],
        "ECDHE_ECDSA" => vec![
            (Algorithm::Ecdh, Usage::KeyExchange),
            (Algorithm::Ecdsa, Usage::Signature),
        ],
        _ => Vec::new(),
    };
    if bulk.starts_with("3DES_EDE") {
        out.push((Algorithm::TripleDes, Usage::Encryption));
    } else if bulk.starts_with("RC4_128") {
        out.push((Algorithm::Rc4, Usage::Encryption));
    }
    out
}

/// Map an ML-DSA parameter constructor in `crypto/mldsa` to its parameter set.
pub fn mldsa_parameter_set(function: &str) -> Option<&'static str> {
    match function {
        "MLDSA44" => Some("ML-DSA-44"),
        "MLDSA65" => Some("ML-DSA-65"),
        "MLDSA87" => Some("ML-DSA-87"),
        _ => None,
    }
}

/// Map a curve constructor name from `crypto/elliptic` to its curve name.
pub fn elliptic_curve_name(function: &str) -> Option<&'static str> {
    match function {
        "P224" => Some("P-224"),
        "P256" => Some("P-256"),
        "P384" => Some("P-384"),
        "P521" => Some("P-521"),
        _ => None,
    }
}

/// An exact SSH wire name or JOSE algorithm name used as a string literal. Only whole-literal
/// matches count, so prose and longer strings are never findings.
pub fn string_literal_algorithm(
    text: &str,
) -> Option<(&'static str, Algorithm, Option<&'static str>, Option<u32>)> {
    // A name, not a sentence or a pasted key: no whitespace and a sane length.
    if text.is_empty() || text.len() > 64 || text.contains(char::is_whitespace) {
        return None;
    }
    if let Some((a, p)) = crate::probe::ssh::classify_host_key(text) {
        return Some(("ssh", a, curve_of(&p), None));
    }
    if let Some((a, p)) = crate::probe::ssh::classify_kex(text) {
        let bits = match p.key_bits {
            crate::finding::Param::Known(b) => Some(b),
            crate::finding::Param::Unknown => None,
        };
        return Some(("ssh", a, curve_of(&p), bits));
    }
    if text.starts_with("3des") && text.contains('-') {
        return Some(("ssh", Algorithm::TripleDes, None, None));
    }
    if text.starts_with("arcfour") {
        return Some(("ssh", Algorithm::Rc4, None, None));
    }
    let (a, curve) = match text {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => (Algorithm::Rsa, None),
        "ES256" => (Algorithm::Ecdsa, Some("P-256")),
        "ES384" => (Algorithm::Ecdsa, Some("P-384")),
        "ES512" => (Algorithm::Ecdsa, Some("P-521")),
        "EdDSA" => (Algorithm::Ed25519, None),
        _ => return None,
    };
    Some(("jose", a, curve, None))
}

fn curve_of(p: &crate::finding::Params) -> Option<&'static str> {
    match &p.curve {
        crate::finding::Param::Known(c) => ["P-256", "P-384", "P-521", "X25519"]
            .into_iter()
            .find(|k| k == c),
        crate::finding::Param::Unknown => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn no_duplicate_rules() {
        let mut seen = HashSet::new();
        for r in RULES {
            assert!(
                seen.insert((r.package, r.function)),
                "duplicate rule {}.{}",
                r.package,
                r.function
            );
        }
    }

    #[test]
    fn cipher_suites_name_their_algorithms() {
        let names = |n: &str| -> Vec<Algorithm> {
            cipher_suite_algorithms(n)
                .into_iter()
                .map(|(a, _)| a)
                .collect()
        };
        assert_eq!(
            names("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
            [Algorithm::Ecdh, Algorithm::Rsa]
        );
        assert_eq!(
            names("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
            [Algorithm::Ecdh, Algorithm::Ecdsa]
        );
        assert_eq!(
            names("TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
            [Algorithm::Rsa, Algorithm::TripleDes]
        );
        assert_eq!(
            names("TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
            [Algorithm::Ecdh, Algorithm::Rsa, Algorithm::Rc4]
        );
        assert!(names("TLS_AES_128_GCM_SHA256").is_empty());
        assert!(names("TLS_FALLBACK_SCSV").is_empty());
    }

    #[test]
    fn lookup_finds_known_and_rejects_unknown() {
        assert!(find("crypto/rsa", "GenerateKey").is_some());
        assert!(find("crypto/rsa", "Nope").is_none());
        assert!(find("example.com/rsa", "GenerateKey").is_none());
    }

    #[test]
    fn elliptic_names_map_to_nist_curve_names() {
        assert_eq!(elliptic_curve_name("P256"), Some("P-256"));
        assert_eq!(elliptic_curve_name("Marshal"), None);
    }
}
