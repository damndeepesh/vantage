# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) · Versioning: [SemVer](https://semver.org/).

## [Unreleased]
### Added
- Initial project scaffold
- Algorithm registry (`data/algorithms.json`, 18 families, 18 post-quantum parameter sets) with validation, and policy deriving quantum exposure, NIST level and IR 8547 transition years
- Finding model: `Param<T>` (known or unknown), algorithm family, usage, confidence, location, stable fingerprint, deterministic sort
