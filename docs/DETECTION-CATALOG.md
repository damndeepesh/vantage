# Detection catalogue: identifiers per language (research, 2026-12-04)

What each detector matches and **where the parameter lives**, so it resolves a value or emits `unknown`. Evidence: **[P]** = I searched the full documentation page text myself; **[L]** = a research lane opened the page (summarised, quotes not byte-checked); **[U]** = not verified. Pages are undated, so dates are access dates. Companion to `PQC-KNOWLEDGE.md` §6.

Parameter position key: `name` = encoded in the identifier; `argN` = Nth argument; `type-param` = generic argument; `attr` = attribute read after construction.

## Go
| Identifier | Parameter | Notes |
|---|---|---|
| `rsa.GenerateKey(random, bits)` | arg2 `bits` | errors below 1024 [L] |
| `rsa.EncryptPKCS1v15` / `DecryptPKCS1v15` | none | marked Deprecated [L] |
| `rsa.EncryptOAEP(hash, random, pub, msg, label)` | arg1 hash | [L] |
| `rsa.SignPSS(random, priv, hash, digest, opts)`, `rsa.SignPKCS1v15(random, priv, hash, hashed)` | arg3 hash | [L] |
| `ecdsa.GenerateKey(c elliptic.Curve, r)` | arg1 curve | [P] |
| `ecdh.P256()/P384()/P521()/X25519()` | name | no args [L] |
| `ed25519.GenerateKey(random)`, `NewKeyFromSeed`, `Sign`, `Verify` | name | [P] |
| `dsa.GenerateParameters(params, rand, sizes)`, `dsa.GenerateKey`, `dsa.Sign` | arg3 `ParameterSizes` | package: "DSA is a legacy algorithm" (Deprecated) [P] |
| `aes.NewCipher(key)` | key length (16/24/32 bytes) selects AES-128/192/256 | [P] |
| `cipher.NewCBCEncrypter(b, iv)`, `NewCTR`, `NewGCM(cipher)` | mode in name | no ECB constructor [L] |
| `cipher.NewCFBEncrypter/Decrypter`, `NewOFB` | mode in name | Deprecated [L, summary] |
| `des.NewCipher`, `des.NewTripleDESCipher` | name | [P] |
| `rc4.NewCipher` | name | [P] |
| `md5.New()/Sum`, `sha1.New()/Sum` | name | sizes 16 / 20 [P] |
| `tls.Config.CurvePreferences`, `tls.X25519MLKEM768` (=4588) | constant | default since Go 1.24; `GODEBUG=tlsmlkem=0` disables [L] |
| `mlkem.GenerateKey768/1024`, `NewDecapsulationKey768`, `EncapsulationKey768.Encapsulate` | name | ciphertext 1088 for 768 [L] |
Gaps: `crypto/sha256/sha512/sha3`, `crypto/hmac`, `crypto/x509` SignatureAlgorithm constants, `x/crypto` (chacha20poly1305, curve25519, ssh), `crypto/hkdf` [U].

## Python (`cryptography`, `hashlib`, `ssl`)
| Identifier | Parameter | Notes |
|---|---|---|
| `rsa.generate_private_key(public_exponent, key_size)` | arg2 / kw `key_size` | min 512; ≤1024 called breakable [L] |
| `dh.generate_parameters(generator=2, key_size=2048)` | kw/arg `key_size` | [P] |
| `dsa.generate_private_key(key_size)`, `dsa.generate_parameters(key_size)` | arg1 | [P] |
| `ec.generate_private_key(curve)` | arg1 curve class | SECP256R1/384R1/521R1/256K1, Brainpool [L] |
| `ec.ECDSA(algorithm)`, `ec.ECDH()` | none | [L] |
| `ed25519`, `x25519` | name | [U: pages not read] |
| `padding.PKCS1v15`, `OAEP`, `PSS` | name | PSS/OAEP recommended for new code [L] |
| `algorithms.AES(key)` | key length 128/192/256 bits | `ChaCha20(key, nonce)` [L] |
| `modes.CBC`, `CTR`, `GCM`, `ECB` | name | ECB listed as insecure; OFB/CFB/CFB8 deprecated (moved to Decrepit); Camellia, TripleDES, ARC4 deprecated [L] |
| `hashlib.md5/sha1/new('sha1')` | name | `usedforsecurity=False` marks non-security use: lower severity [L] |
| `ssl.SSLContext.set_ecdh_curve(name)`, `minimum_version` | arg1 | TLS 1.2 default minimum since 3.10 [L] |
Gaps: pycryptodome (`RSA.generate(bits)`, `AES.new` mode constants), liboqs-python (`oqs.KeyEncapsulation('ML-KEM-768')`) [U].

## Rust
| Identifier | Parameter | Notes |
|---|---|---|
| `rsa::PrivateKey::new(rng, bit_size)` | arg2 | min 1024; README uses `PrivateKey::generate()` with no size; older name `RsaPrivateKey::new` is a deprecated alias [L] |
| `rsa::Pkcs1v15Sign`, `Oaep`, `Pss` | name | padding types, no size [L] |
| `ecdsa::SigningKey`/`VerifyingKey` (generic over curve) | type-param | `p256`, `p384` crate names carry the curve; `ecdh` and `ecdsa` are cargo features [L] |
| `x25519_dalek::{EphemeralSecret, PublicKey}` | name | last pushed 2023-09-01 [L] |
| `ring::signature::RSA_PKCS1_SHA256`, `ECDSA_P256_SHA256_ASN1_SIGNING` | name | [L] |
| `ring::agreement::X25519`, `aws_lc_rs::agreement::{ECDH_P256, X25519}` | name | [L] |
| `ring::aead::AES_256_GCM` | name | [L] |
| `aes_gcm::Aes256Gcm`, `cbc::Encryptor<aes::Aes128>` | name / type-param | [L] |
| `sha1` crate | name | README: "legacy interoperability purposes only"; `ring::digest::SHA1_FOR_LEGACY_USE_ONLY` [L] |
| `openssl::rsa::Rsa::generate(bits)` | arg1 | [L] |
| `ml_kem::{MlKem512,MlKem768,MlKem1024}`, `MlKem768::generate_keypair()` | name | [L] |
| `ml_dsa::{MlDsa44,MlDsa65,MlDsa87}`, `SigningKey::<MlDsa65>::generate()` | type-param | [L] |
| `slh_dsa::SigningKey::<Shake128f>::new` | type-param | [L] |
| `aws_lc_rs::kem::{ML_KEM_512,ML_KEM_768,ML_KEM_1024}`, `DecapsulationKey::generate(alg)` | arg1 | an `unstable` cargo feature exists [L] |
| `rustls` `X25519MLKEM768` kx group (rustls-aws-lc-rs/src/kx.rs) | name | plain MLKEM768 only if enabled; `rustls-post-quantum` is in-tree [L] |
Gaps: `md-5` crate path, `ed25519-dalek` types, `aes` crate README, `prefer-post-quantum` feature name not found, `ECDH_P384`, md5 [U].

## Java
JCA names from the JDK 24 standard-names page [L]: KeyPairGenerator `RSA`, `EC`, `DiffieHellman`, `RSASSA-PSS`, `EdDSA`, `XDH`, `X25519`, `ML-DSA(-44/-65/-87)`, `ML-KEM(-512/-768/-1024)`; Signature `ML-DSA`, `SHA256withRSA`, `SHA256withECDSA` (bare `ECDSA` is ambiguous); Cipher `AES`, `RSA`, `ECIES`, `ChaCha20-Poly1305` with transformations like `AES/GCM/NoPadding`; KeyAgreement `DiffieHellman`, `ECDH`, `XDH`, `X25519`, `X448`; KEM `DHKEM`, `ML-KEM-*`; curve via `ECGenParameterSpec("secp256r1")`; `MessageDigest "SHA-1"`/`"MD5"`; `SHA1withRSA`, `HmacSHA1`. Key size: `KeyPairGenerator.initialize(keysize)`. Gaps: JEP 496/497 version mapping (403), BouncyCastle, cipher-suite table [U].

## JavaScript / Node
| Identifier | Parameter | Notes |
|---|---|---|
| `crypto.generateKeyPair('rsa', {modulusLength, publicExponent})` | option `modulusLength` (bits) | [P] |
| `generateKeyPair('ec', {namedCurve})`, types `'ed25519'`, `'x25519'`, `'rsa-pss'` | option | [L] |
| `generateKeyPair('ml-dsa-44/65/87' / 'ml-kem-512/768/1024' / 'slh-dsa-*')` | name | 12 SLH-DSA names; footnoted to OpenSSL 3.5; no "added in" on the page [L] |
| `createDiffieHellman(primeLength[, generator])`, `getDiffieHellman(groupName)` | arg1 | groups `modp1, modp2, modp5, modp14-18` [P] |
| `createECDH(curveName)` | arg1 | [P] |
| `publicEncrypt`/`privateDecrypt` padding constants `RSA_PKCS1_PADDING` (default), `RSA_PKCS1_OAEP_PADDING`, `RSA_PKCS1_PSS_PADDING` | option | [P] |
| `createHash(algorithm)`, `createHmac`, `createCipheriv('aes-128-cbc'…, 'chacha20-poly1305')` | string literal | algorithm strings depend on OpenSSL; md5/rc4/des-ede3 availability not on the page [P: absent] |
| WebCrypto `subtle.generateKey`: `RSASSA-PKCS1-v1_5`, `RSA-PSS`, `RSA-OAEP` (`modulusLength`, `hash`), `ECDSA`/`ECDH` (`namedCurve` `'P-256'`, `'P-384'`, `'P-521'`), `Ed25519`, `X25519`, `AES-CBC/CTR/GCM/KW`, `HMAC`; hashes `SHA-1/256/384/512` | option | [P] |
| WebCrypto PQ: ML-DSA-44/65/87, ML-KEM-512/768/1024 (added v24.7.0, still "Active development"), hybrid KEMs added v26.10.0, KMAC v24.8.0 | name | [L] |
Note: `crypto.createCipher` is absent from the current page (removed) [P]. Libraries: noble-post-quantum (379 stars, MIT), noble-curves, noble-hashes [L].

## C / OpenSSL
| Identifier | Notes |
|---|---|
| `EVP_PKEY_CTX_new_from_name(NULL,"RSA",NULL)` + param `"bits"` | OpenSSL 3 style [L] |
| `EVP_RSA_gen(bits)`, `EVP_EC_gen(curve)`, `EVP_PKEY_Q_keygen(...)` | recommended 3.0 replacements [P] |
| `RSA_generate_key_ex`, `RSA_generate_multi_prime_key`, `RSA_public_encrypt`, `RSA_private_decrypt` | deprecated since 3.0 [P] |
| `EC_KEY_new`, `EC_KEY_new_by_curve_name`, `EC_KEY_generate_key` | deprecated since 3.0 (low-level object creation) [P] |
| `DH_generate_parameters_ex`, `DH_generate_key`, `DSA_generate_parameters_ex`, `DSA_generate_key` | deprecated since 3.0 [P] |
| `EVP_PKEY_CTX_set_ec_paramgen_curve_nid` | still current; not on the deprecated list [P: unlisted] |
| `"ML-KEM-512/768/1024"`, `"ML-DSA-44/65/87"`, `EVP_PKEY_ML_DSA_44/65/87`; SLH-DSA 12 variants | OpenSSL 3.5, via `EVP_PKEY_CTX_new_from_name` and `openssl genpkey -algorithm ml-kem-768` [L] |
Gaps: `EVP_PKEY_CTX_set_rsa_keygen_bits` (page empty), `EVP_rc4`, `EVP_des_ede3_cbc`, `EVP_md5`, `EVP_sha1` deprecation status (not in the migration guide text), `EVP_PKEY_CTX_new_id`, SLH-DSA exact strings [U].

## Files and config
Trivy's crypto analyzer file set (experimental, `--scanners crypto`): `.pem .der .crt .cer .key .p12 .pfx .jks .keystore` and the name `cacerts`; reports size and algorithm, never key values [verified against Trivy docs, 2026-12-04].

## Summary of what blocks what
- **Registry (algorithm-level data):** unblocked. IR 8547 rows and the symmetric/Grover statement are closed from the primary PDF.
- **Go detector (first-language candidate):** the core identifiers are covered; `sha256/sha512/sha3/hmac/x509`, `x/crypto` remain gaps.
- **Other languages:** each detector needs its [U] gaps closed first; most are minor (md5, pycryptodome, BouncyCastle).
- Rust has naming churn (`PrivateKey` vs `RsaPrivateKey`, `x25519-dalek` unmaintained since 2023); pin to documented current names and test against real repos.
