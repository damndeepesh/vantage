//! Python rule table: fully qualified callables that indicate a cryptographic use.
//!
//! Names come from the documentation of `cryptography`, PyCryptodome, `hashlib`,
//! `paramiko` and PyJWT. `Cryptodome.` (the side-by-side PyCryptodome install) is
//! treated as `Crypto.`.

use crate::finding::{Algorithm, Usage};

/// Where a rule's parameter can be read from the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Param {
    None,
    /// Key size in bits: positional index, then keyword.
    KeyBits(usize, &'static str),
    /// Curve: positional index (or `None`), then keyword.
    Curve(Option<usize>, &'static str),
}

/// How the algorithm itself is chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    /// The callable names the algorithm.
    Fixed(Algorithm),
    /// `hashlib.new("md5")`: a string argument names a hash.
    HashName,
    /// `jwt.encode(..., algorithm="RS256")`.
    JwtEncode,
    /// `jwt.decode(..., algorithms=["RS256"])`.
    JwtDecode,
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub function: &'static str,
    pub choice: Choice,
    pub usage: Usage,
    pub param: Param,
}

const fn fixed(function: &'static str, a: Algorithm, usage: Usage, param: Param) -> Rule {
    Rule {
        function,
        choice: Choice::Fixed(a),
        usage,
        param,
    }
}

use Algorithm as A;
use Param as P;
use Usage as U;

pub static RULES: &[Rule] = &[
    // cryptography
    fixed(
        "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key",
        A::Rsa,
        U::KeyGeneration,
        P::KeyBits(1, "key_size"),
    ),
    fixed(
        "cryptography.hazmat.primitives.asymmetric.dsa.generate_private_key",
        A::Dsa,
        U::KeyGeneration,
        P::KeyBits(0, "key_size"),
    ),
    fixed(
        "cryptography.hazmat.primitives.asymmetric.dh.generate_parameters",
        A::Dh,
        U::KeyGeneration,
        P::KeyBits(1, "key_size"),
    ),
    fixed(
        "cryptography.hazmat.primitives.asymmetric.ec.generate_private_key",
        A::Ecdsa,
        U::KeyGeneration,
        P::Curve(Some(0), "curve"),
    ),
    fixed(
        "cryptography.hazmat.primitives.asymmetric.ec.ECDH",
        A::Ecdh,
        U::KeyExchange,
        P::None,
    ),
    fixed(
        "cryptography.hazmat.primitives.asymmetric.ec.ECDSA",
        A::Ecdsa,
        U::Signature,
        P::None,
    ),
    fixed(
        "cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey.generate",
        A::Ed25519,
        U::KeyGeneration,
        P::None,
    ),
    fixed(
        "cryptography.hazmat.primitives.asymmetric.x25519.X25519PrivateKey.generate",
        A::X25519,
        U::KeyExchange,
        P::None,
    ),
    fixed(
        "cryptography.hazmat.primitives.hashes.MD5",
        A::Md5,
        U::Hash,
        P::None,
    ),
    fixed(
        "cryptography.hazmat.primitives.hashes.SHA1",
        A::Sha1,
        U::Hash,
        P::None,
    ),
    fixed(
        "cryptography.hazmat.primitives.ciphers.algorithms.TripleDES",
        A::TripleDes,
        U::Encryption,
        P::None,
    ),
    fixed(
        "cryptography.hazmat.primitives.ciphers.algorithms.ARC4",
        A::Rc4,
        U::Encryption,
        P::None,
    ),
    // hashlib
    fixed("hashlib.md5", A::Md5, U::Hash, P::None),
    fixed("hashlib.sha1", A::Sha1, U::Hash, P::None),
    Rule {
        function: "hashlib.new",
        choice: Choice::HashName,
        usage: U::Hash,
        param: P::None,
    },
    // PyCryptodome
    fixed(
        "Crypto.PublicKey.RSA.generate",
        A::Rsa,
        U::KeyGeneration,
        P::KeyBits(0, "bits"),
    ),
    fixed(
        "Crypto.PublicKey.DSA.generate",
        A::Dsa,
        U::KeyGeneration,
        P::KeyBits(0, "bits"),
    ),
    fixed(
        "Crypto.PublicKey.ECC.generate",
        A::Ecdsa,
        U::KeyGeneration,
        P::Curve(None, "curve"),
    ),
    fixed("Crypto.Cipher.DES.new", A::Des, U::Encryption, P::None),
    fixed(
        "Crypto.Cipher.DES3.new",
        A::TripleDes,
        U::Encryption,
        P::None,
    ),
    fixed("Crypto.Cipher.ARC4.new", A::Rc4, U::Encryption, P::None),
    fixed("Crypto.Hash.MD5.new", A::Md5, U::Hash, P::None),
    fixed("Crypto.Hash.SHA1.new", A::Sha1, U::Hash, P::None),
    fixed(
        "Crypto.Signature.pkcs1_15.new",
        A::Rsa,
        U::Signature,
        P::None,
    ),
    fixed("Crypto.Signature.pss.new", A::Rsa, U::Signature, P::None),
    fixed(
        "Crypto.Cipher.PKCS1_OAEP.new",
        A::Rsa,
        U::Encryption,
        P::None,
    ),
    // paramiko
    fixed(
        "paramiko.RSAKey.generate",
        A::Rsa,
        U::KeyGeneration,
        P::KeyBits(0, "bits"),
    ),
    fixed(
        "paramiko.DSSKey.generate",
        A::Dsa,
        U::KeyGeneration,
        P::KeyBits(0, "bits"),
    ),
    // PyJWT
    Rule {
        function: "jwt.encode",
        choice: Choice::JwtEncode,
        usage: U::Signature,
        param: P::None,
    },
    Rule {
        function: "jwt.decode",
        choice: Choice::JwtDecode,
        usage: U::Signature,
        param: P::None,
    },
];

pub fn find(function: &str) -> Option<&'static Rule> {
    RULES.iter().find(|r| r.function == function)
}

/// `cryptography`'s curve classes and PyCryptodome's curve strings as NIST names.
pub fn curve_name(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    let lower = lower.trim_start_matches("nist ");
    Some(match lower {
        "secp192r1" | "p-192" | "p192" | "prime192v1" => "P-192",
        "secp224r1" | "p-224" | "p224" => "P-224",
        "secp256r1" | "p-256" | "p256" | "prime256v1" => "P-256",
        "secp384r1" | "p-384" | "p384" => "P-384",
        "secp521r1" | "p-521" | "p521" => "P-521",
        "secp256k1" => "secp256k1",
        _ => return None,
    })
}

/// A JOSE algorithm name as an algorithm; HMAC and `none` are out of scope.
pub fn jose_algorithm(name: &str) -> Option<(Algorithm, Option<&'static str>)> {
    Some(match name {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => (A::Rsa, None),
        "ES256" => (A::Ecdsa, Some("P-256")),
        "ES384" => (A::Ecdsa, Some("P-384")),
        "ES512" => (A::Ecdsa, Some("P-521")),
        "EdDSA" => (A::Ed25519, None),
        _ => return None,
    })
}
