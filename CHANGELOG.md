# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) · Versioning: [SemVer](https://semver.org/).

## [Unreleased]
### Added
- Initial project scaffold
- Go detector: RSA, ECDSA, ECDH/X25519, Ed25519, DSA, ML-KEM, TLS hybrid groups, DES/3DES/RC4, MD5, SHA-1, with key size, curve and parameter set where statically known
- `vantage scan <path>` with JSON output (schema v1), `.gitignore`-aware file walker, `Detector` interface and scan engine; exit codes 0 complete, 1 failure, 3 partial scan
- Algorithm registry (`data/algorithms.json`, 18 families, 18 post-quantum parameter sets) with validation, and policy deriving quantum exposure, NIST level and IR 8547 transition years
- Finding model: `Param<T>` (known or unknown), algorithm family, usage, confidence, location, stable fingerprint, deterministic sort
