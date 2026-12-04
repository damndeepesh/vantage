# PQC and quantum knowledge base (research, 2026-12-04)

What Vantage needs to know to classify cryptography and map findings to deadlines. Evidence tags: **[P]** = read by me from the primary document; **[L]** = reported by a research lane from an opened page (not independently re-checked); **[U]** = unverified, do not ship without checking. Earlier bundle: `~/claudeResearch/pqc-saas-product-2026-12-03` (claims `L<lane>-C<n>`).

## 1. The threat in one page
- Quantum computers threaten **public-key** crypto (key exchange, signatures, public-key encryption) far more than symmetric crypto. A cryptanalytically relevant quantum computer (CRQC) does not exist yet. Estimates of arrival vary from "by 2030" to 30+ years [L: NIST NCCoE FAQ, 2026-12-02, https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/FAQ/].
- Resource estimates keep falling: RSA-2048 in under a week with under 1M noisy qubits (Gidney, arXiv 2505.15917, 2025-05-21) [L]; a 2026 ECDLP-256 estimate under 500k physical qubits (arXiv 2603.28846; curve not identified) [L]. Estimates, not demonstrations.
- **Harvest now, decrypt later (HNDL)**: recorded traffic can be decrypted later, so **key establishment** is urgent first. **Signatures** only matter once a CRQC exists, but long-lived trust (firmware, root CAs, code signing) needs early migration [L: NIST news 2026-10-27 says organizations might prioritize FIPS 203 key establishment; the signatures-vs-KEM rationale is derived].
- A reported lattice-cryptanalysis claim (2026-11-30) is **not** a break: CIRG says it "falls far short" of compromising NIST standards but expects improvement (bundle L20b-C6/C7). Vantage must stay algorithm-agnostic and hybrid-friendly.

## 2. Classification rules (what the scanner decides)
Source: NIST IR 8547 (final, October 2026) Tables 2-5 **[P]**, read from https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf.

| Family | Quantum status | NIST IR 8547 transition [P] |
|---|---|---|
| RSA (signatures, ≥112-bit) | vulnerable (Shor) | Deprecated after 2030, disallowed after 2035 |
| ECDSA (≥112-bit) | vulnerable | Deprecated after 2030, disallowed after 2035 |
| EdDSA (≥128-bit) | vulnerable | Deprecated after 2030, disallowed after 2035 |
| Finite-field DH / MQV (≥112-bit) | vulnerable | Deprecated after 2030, disallowed after 2035 |
| Elliptic-curve DH / MQV (≥112-bit) | vulnerable | Deprecated after 2030, disallowed after 2035 |
| RSA key establishment (SP 800-56B, ≥112-bit) | vulnerable | Deprecated after 2030, disallowed after 2035 [P: Table 4, read from the rendered page] |
| DSA | vulnerable (discrete log; Shor applies) [derived] | **not listed** in IR 8547 Tables 2/4 (FIPS 186 'current revision' covers ECDSA, RSA, EdDSA) [P]; no transition date from this document |
| AES-128 | NIST category-1 reference (key search) | symmetric; not in the quantum-vulnerable tables [P: category table] |
| AES-192/256, SHA-2/SHA-3 | categories 3-5 references | not listed as vulnerable [P] |
| ML-KEM, ML-DSA, SLH-DSA, LMS/HSS, XMSS | quantum-resistant | approved targets (Tables 3, 5) [P] |

- Reviewer note checked: in the **final** IR 8547 every quantum-vulnerable row (RSA, ECDSA ≥112; EdDSA ≥128; DH/ECDH ≥112) reads deprecated after 2030, disallowed after 2035 [P]. An earlier draft may have split by strength; do not rely on the draft.
- IR 8547 supersedes the earlier SP 800-57 projection that 112-bit public-key schemes would be disallowed on 2031-01-01: NIST now deprecates all quantum-vulnerable signatures after 2030 and disallows after 2035 [P].
- The 2030-2035 window does **not** change earlier federal deadlines (below) [P].
- **Primary statements (IR 8547) [P]:** §3: the current FIPS 186 algorithms (ECDSA, RSA, EdDSA) and ECC key establishment (SP 800-56A) "are vulnerable to Shor's Algorithm on a cryptanalytically relevant quantum computer". §4.1.3: NIST symmetric standards are "significantly less vulnerable" to known quantum attacks than public-key standards, and "all NIST-approved symmetric primitives that provide at least 128 bits of classical security are believed to meet the requirements of at least Category 1". Symmetric standards at the 112-bit level (e.g. legacy 3DES-class) are disallowed in 2030; SHA-1 is deprecated and will be disallowed in FIPS-validated modules after 2030. Table 1: category 1 = AES-128 key search, 2 = SHA-256 collision, 3 = AES-192, 4 = SHA3-384 collision, 5 = AES-256.
- Grover's algorithm: widely stated to halve effective symmetric key strength and weaken hash preimage. The IR 8547 statements above are the primary basis, so symmetric/hash primitives with ≥128-bit classical strength are **not** flagged as quantum-vulnerable; an explicit Grover bit-halving formula is not in the document. NIST's own category definitions use AES-128 key search (category 1), SHA-256 collision (category 2), AES-192 (3), SHA-384 collision (4), AES-256 (5) [L: https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/evaluation-criteria/security-(evaluation-criteria)]. Rule for v0: do **not** flag AES-128 or SHA-256 as quantum-vulnerable (they are NIST category references, not in Tables 2/4). Report symmetric/hash strength as a separate `note`, and flag classically broken primitives (MD5, SHA-1, DES/3DES, RC4) as `classically-weak`, a different reason from quantum exposure.
- **Rule: exposure is derived, never guessed.** CycloneDX has no "quantum-vulnerable" field (bundle spec lane); we derive from algorithm family + usage and record `nistQuantumSecurityLevel` (0 = no NIST PQC category met).
- Cipher-suite-level exposure: a TLS handshake with only classical key exchange is HNDL-exposed even if AES-256-GCM protects the data.

## 3. Post-quantum algorithms (database seed)
Final standards: FIPS 203 ML-KEM and FIPS 204 ML-DSA (published 2024-08-13) [L], FIPS 205 SLH-DSA [L]. Renames: Kyber→ML-KEM, Dilithium→ML-DSA, SPHINCS+→SLH-DSA, Falcon→FN-DSA (draft FIPS 206, not final as of the last page checked) [L]. HQC (FIPS 207) not published as of Oct 2026, final planned 2027 [L, snippet only: treat as U].

Sizes in bytes, from the standards [P: FIPS 203 Table 3, FIPS 204 Table 2, FIPS 205 Table 2]:

| Param set | NIST category | Public key | Private key | Ciphertext / signature |
|---|---|---|---|---|
| ML-KEM-512 | 1 | 800 | 1632 | ct 768 |
| ML-KEM-768 (NIST default) | 3 | 1184 | 2400 | ct 1088 |
| ML-KEM-1024 | 5 | 1568 | 3168 | ct 1568 |
| ML-DSA-44 | 2 (1 if RBG <192 bits) | 1312 | 2560 | sig 2420 |
| ML-DSA-65 | 3 | 1952 | 4032 | sig 3309 |
| ML-DSA-87 | 5 | 2592 | 4896 | sig 4627 |
| SLH-DSA-*-128s / 128f | 1 | 32 | 64 | sig 7856 / 17088 |
| SLH-DSA-*-192s / 192f | 3 | 48 | 96 | sig 16224 / 35664 |
| SLH-DSA-*-256s / 256f | 5 | 64 | 128 | sig 29792 / 49856 |
ML-KEM shared secret is 32 bytes. SLH-DSA private-key sizes are from liboqs [L], public/signature from FIPS 205 [P]. LMS/HSS and XMSS (SP 800-208) are stateful hash-based signatures, also quantum-resistant [P: IR 8547 Table 3].

OIDs (NIST CSOR, derived from arc definitions; re-verified 2026-12-04; pre-hash ML-DSA and HashSLH-DSA OIDs not yet captured [U]): ML-KEM-512/768/1024 = 2.16.840.1.101.3.4.4.1/.2/.3; ML-DSA-44/65/87 = 2.16.840.1.101.3.4.3.17/.18/.19; SLH-DSA 2.16.840.1.101.3.4.3.20 to .31. Recheck against CSOR before shipping.

IETF: RFC 10024 TLS hybrid key exchange (Proposed Standard, Aug 2026) [L]; RFC 9881 (ML-DSA in X.509) and RFC 9935 (ML-KEM in X.509) known from snippets only [U]; composite signatures still drafts [U].

## 4. Protocol facts for the endpoint probe
- **TLS NamedGroups (IANA)** [L]: X25519MLKEM768 = 0x11EC (4588, recommended), SecP256r1MLKEM768 = 0x11EB (4587), SecP384r1MLKEM1024 = 0x11ED (4589), all RFC 10024. Pure ML-KEM groups MLKEM512/768/1024 = 512/513/514 (0x0200-0x0202), still draft-ietf-tls-mlkem-10, not an RFC. Decimal values re-verified against the IANA CSV (2026-12-04); hex is the arithmetic conversion (4588 = 0x11EC), not page text.
- **TLS SignatureSchemes** [L]: mldsa44 0x0904, mldsa65 0x0905, mldsa87 0x0906, draft-ietf-tls-mldsa-06 (may change).
- **Limit:** in TLS 1.3 the Certificate message is encrypted under handshake keys, so a raw ClientHello can detect the negotiated group but cannot read the certificate chain. Certificates need a real TLS stack (rustls with aws-lc-rs for hybrid, or a separate TLS 1.2 connection).
- Probe method (RFC 8446 §4.1.1-4.1.4) [L]: offer a PQ group in supported_groups with a key_share. ServerHello on that group = supported; HelloRetryRequest naming a PQ group = supported without a share for it; a server choosing a group without a share MUST send HelloRetryRequest. Hybrid shares are large (client 1216 B, server 1120 B for X25519MLKEM768, draft-05) [L].
- **SSH** [L]: OpenSSH 9.0 (2022-04-08) default `sntrup761x25519-sha512`; OpenSSH 10.0 (2025-04-09) default `mlkem768x25519-sha256`. Server KEX name-lists are sent in plaintext at the start of key exchange (RFC 4253), so a probe can read them. Whether 10.0 dropped sntrup from defaults: not stated [U].
- **IKEv2** [L]: RFC 9370 (Proposed Standard, May 2023) adds multiple key exchanges (IKE_INTERMEDIATE, ADDKE transforms). Deployment status not checked [U].
- Go ≥1.24 `crypto/tls` default CurvePreferences include X25519MLKEM768 (4588), disable via GODEBUG=tlsmlkem=0 [L].
- Chrome has no immediate plan for PQ X.509 in the public root store; Merkle Tree Certificates phases Q1/Q3 2027 (bundle L15-C1).

## 5. Regulatory milestones for the policy pack
| Regime | Milestone | Evidence |
|---|---|---|
| US EO 14412 / OMB M-26-15 | High-value/high-impact systems: PQC key establishment by 2030-12-31, signatures by 2031-12-31; M-26-15 phases 2026-27 discovery, 2028, 2028-30, 2031, 2035; excludes national security systems | [P] bundle: PDFs read; IR 8547 restates it |
| US EO 14306 + M-26-15 | Support TLS 1.3 no later than 2030-01-02 | [P] NIST IR 8547 text |
| NSM-10 | 2035 target for completing federal migration | [P] IR 8547 |
| FAR contractor rule | EO 14412 requires a proposed rule within 180 days (about 2026-12-19, derived) for covered contractors to comply with NIST PQC FIPS by 2030-12-31 | [P] EO text; date derived |
| NIST IR 8547 | quantum-vulnerable public-key crypto deprecated after 2030, disallowed after 2035 | [P] |
| UK NCSC | 2028 discovery and planning; 2031 highest-priority migration; 2035 complete | [L] https://www.ncsc.gov.uk/guidance/pqc-migration-timelines (page metadata shows publication 2025-03-20 vs modified 2026-08-03; use publication date) |
| EU coordinated roadmap | start transition by end-2026; high-risk/critical infrastructure by end-2030; 2035 for medium-risk only from a secondary source | [L] EC news 2025-06-23; 2035 [U] |
| CISA | initial PQC product-categories list published 2026-01-23 (examples: cloud services, web software, endpoint security); full list unread | [L] [U] |
| NSA CNSA 2.0 | per-category dates (signing, web/cloud, networking, OS) and 2035 NSS target | **[U]**: nsa.gov and media.defense.gov returned 403 to automated fetches; secondary snippets only; do not ship dates until read from the NSA document |
| India (DST, RBI, SEBI, CERT-In) | dates conflict across secondary sources | [U] |
Policy packs are versioned data with a source URL, evidence tag and `verified_on` date per rule; unverified rules stay out of the default pack.

## 6. Detection surface per language
**Superseded by `docs/DETECTION-CATALOG.md`** (fuller, with parameter positions and evidence tags). The summary below is kept for orientation.
Identifiers below come from official docs a lane opened [L] unless noted. Each row says where the parameter appears so the detector can resolve it or emit `unknown`.

**Go**: `crypto/rsa` (key size arg to GenerateKey), `crypto/ecdsa`, `crypto/ecdh` (curve is the constructor: P256(), P384(), P521(), X25519(); no args), `crypto/ed25519`, `crypto/tls` (CurvePreferences; X25519MLKEM768 = 4588), `crypto/mlkem` (size in the name: GenerateKey768/1024; ciphertext 1088 for 768), `golang.org/x/crypto`. Not yet researched: rsa/aes/dsa/md5/sha1 packages, x/crypto details [gap].
**Python**: `cryptography` (`ec.generate_private_key(curve)` curve is 1st positional arg; `ec.ECDSA(algorithm)`; `ec.ECDH()`; curve classes SECP256R1/384R1/521R1/256K1, Brainpool; key size is a read-only attribute), `hashlib` (md5, sha1 etc.; `usedforsecurity=False` marks non-security use, which should lower severity/confidence), pycryptodome, `ssl`, liboqs-python [gap: rsa/dh/ed25519/AES modules not read].
**Rust**: `ml-kem` crate 0.3.4 types MlKem512/768/1024; `rsa`, `p256`/`p384`, `ring`, `aws-lc-rs`, `rustls` [gap: only ml-kem read].
**Java**: JCA names from the JDK 24 standard-names page: KeyPairGenerator RSA, EC, DiffieHellman, RSASSA-PSS, EdDSA, XDH, X25519, ML-DSA(-44/-65/-87), ML-KEM(-512/-768/-1024); Signature ML-DSA, SHA256withRSA, SHA256withECDSA (bare "ECDSA" is ambiguous); Cipher AES, RSA, ECIES, ChaCha20-Poly1305 with transformation strings like `AES/GCM/NoPadding`; KeyAgreement DiffieHellman, ECDH, XDH, X25519, X448; KEM names DHKEM, ML-KEM-*; EC curve via `ECGenParameterSpec("secp256r1")`; MessageDigest "SHA-1" (hyphen), "MD5"; `SHA1withRSA`, `HmacSHA1` as signature/MAC forms. JEP 496/497 version mapping unverified (403) [U]. BouncyCastle not checked.
**JavaScript/Node**: `crypto.generateKeyPair` types 'rsa', 'rsa-pss', 'ec' (`namedCurve: 'P-256'`), 'ed25519', 'x25519', 'ml-dsa-44/65/87', 'ml-kem-512/768/1024', 12 'slh-dsa-*'; AEAD GCM/CCM/OCB/SIV/GCM-SIV/chacha20-poly1305; `createCipheriv('aes-192-cbc')`. Libraries: noble-post-quantum (379 stars, MIT), noble-curves (978, MIT), noble-hashes (953, MIT). RSA option names (modulusLength) and WebCrypto names not verified [U].
**C/OpenSSL**: ML-KEM keytypes "ML-KEM-512/768/1024" (OpenSSL 3.5, `EVP_PKEY_CTX_new_from_name`, `openssl genpkey -algorithm ml-kem-768`); RSA via `EVP_PKEY_CTX_new_from_name(NULL,"RSA",NULL)` with size param "bits"; ML-DSA and SLH-DSA doc pages exist in 3.5. Legacy `RSA_generate_key_ex`, `EC_KEY`, `EVP_CIPHER` names not confirmed on opened pages [U].
**Files/config** (Trivy's approach, for parity): extensions `.pem .der .crt .cer .key .p12 .pfx .jks .keystore` and name `cacerts`; reports size and algorithm, never key values; experimental, `--scanners crypto` [L, verified against the Trivy crypto docs page; PR 11125 covers CycloneDX output only]. Trivy does not read crypto assets back from CycloneDX yet [L].

## 7. Existing tools: what they do and where they fail
(bundle claims; details in `~/Documents/founder-reports/pqc-build-howto-2026-12-04.md`)
- sonar-cryptography: Java JCA/BouncyCastle, Python pyca, Go stdlib; misses BouncyCastle 1.86+ ML-KEM/ML-DSA (#573), Go calls not bound to a variable, reports parameters code doesn't use (#572).
- cbomkit: does not build repos before scanning; cbomkit-theia (images/dirs only): image vs dir results disagree (#195), nested tar not scanned (#194).
- IBM Quantum Safe Explorer: static analysis, Java/Python/C/C++/C#/Go/Dart; no accuracy figure. Palo Alto: agentless sensors in firewalls reading TLS/SSH traffic; needs asset context for a readiness status. SandboxAQ: "code, runtime, and the network", no method detail.
- Nobody publishes crypto-specific precision/recall [L: accuracy lane].

## 8. Test data and benchmarks
- CycloneDX bom-examples (CBOM samples, CC0-1.0), cbomkit `example/` CBOMs (Apache-2.0), Wycheproof (Apache-2.0, test vectors not detection ground truth), OWASP BenchmarkJava (GPL-2.0; 246 crypto rows in expectedresults-1.2.csv by awk count; use as a **test input only**, never copy), CamBench (Apache-2.0, Java/JCA only), Juice Shop (MIT), DVWA (GPL-3.0), java-sec-code (no licence: do not use) [L].
- Gaps: CryptoAPI-Bench repo/licence not found; NIST ACVP vectors not located; fixture crypto content not inspected.

## 8b. Verification log
Independent verifier (2026-12-04) re-opened and confirmed: IANA groups and ML-DSA sig schemes, RFC 10024 status/date, OpenSSH 9.0/10.0 defaults, Go 1.24 default, NCSC and EU milestones, CSOR OIDs (derived from arcs), Trivy crypto docs, JDK 24 ML-KEM/ML-DSA names. Nothing contradicted.

## 9. Open questions that gate shipping (research backlog)
Items 1, 3 and 5 must close before Phase 1 seeds the registry; 2 before the Phase 4 policy pack.
1. ~~RSA key transport and DSA rows of IR 8547~~ **closed 2026-12-04** [P]: RSA key establishment deprecated after 2030 / disallowed after 2035; DSA not listed.
2. CNSA 2.0 per-category dates from the NSA document (blocked: automated fetch refused).
3. ~~Grover/hash statement from a primary NIST page~~ **closed 2026-12-04** [P]: IR 8547 §4.1.3.
4. Capture pre-hash ML-DSA / HashSLH-DSA OIDs (CSOR).
5. ~~Rust, Go/Python, Node RSA/WebCrypto, OpenSSL legacy identifiers~~ **mostly closed 2026-12-04**: see `docs/DETECTION-CATALOG.md`; remaining [U] gaps are listed per language there and gate only that language's detector.
6. India milestone dates from primary text.
