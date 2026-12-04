//! Detector interface and the scan engine that runs detectors over files.
//!
//! Detectors read source and emit findings; they never write output. The
//! engine applies policy, reports files it could not scan, and returns
//! findings in a deterministic order.

use std::fmt;
use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::baseline::DiffSummary;
use crate::finding::{Finding, sort_findings};
use crate::policy;
use crate::registry::Registry;
use crate::suppress::Directive;
use crate::walk::{self, SkipReason, WalkError, WalkOptions};

/// A detector failed on one file; the scan continues and reports it.
#[derive(Debug)]
pub struct DetectError(pub String);

impl fmt::Display for DetectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DetectError {}

/// What a detector found in one file. Warnings (for example syntax errors
/// that may hide findings) make the scan partial; they are never dropped.
#[derive(Debug, Default)]
pub struct Detection {
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
    /// Worth saying but not a failure (an encrypted key whose algorithm cannot be read).
    pub notes: Vec<String>,
    /// `vantage:ignore` comments found in the file.
    pub directives: Vec<Directive>,
}

pub trait Detector {
    /// Stable identifier, e.g. `go`.
    fn id(&self) -> &'static str;
    /// Whether this detector wants the file at `path` (relative, `/`-separated).
    fn handles(&self, path: &str) -> bool;
    /// Find cryptographic uses in `source`.
    fn detect(&self, path: &str, source: &str) -> Result<Detection, DetectError>;
    /// Find cryptographic uses in a file that is not valid UTF-8 (a DER certificate, say).
    /// `None` means this detector cannot read binary files; the engine then reports the file.
    fn detect_bytes(&self, _path: &str, _bytes: &[u8]) -> Option<Result<Detection, DetectError>> {
        None
    }
}

/// A file that could not be fully scanned. Never silent: it makes the scan
/// partial and changes the exit code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanIssue {
    pub path: String,
    pub message: String,
}

#[derive(Debug, Default)]
pub struct ScanReport {
    pub findings: Vec<Finding>,
    pub issues: Vec<ScanIssue>,
    pub files_scanned: usize,
    /// Suppression directives with the file they came from.
    pub directives: Vec<(String, Directive)>,
    /// Things worth saying that do not make the scan partial (expired or unused suppressions).
    pub notes: Vec<String>,
    /// Present when compared with a baseline.
    pub diff: Option<DiffSummary>,
}

impl ScanReport {
    /// True when every wanted file was scanned.
    pub fn is_complete(&self) -> bool {
        self.issues.is_empty()
    }
}

/// Scan `root` with `detectors`.
pub fn scan(
    root: &Path,
    options: &WalkOptions,
    detectors: &[Box<dyn Detector>],
    registry: &Registry,
) -> Result<ScanReport, WalkError> {
    let walked = walk::walk(root, options)?;
    let wanted = |path: &str| detectors.iter().any(|d| d.handles(path));
    let mut report = ScanReport::default();

    for skipped in &walked.skipped {
        // Only files a detector would have read matter; the rest are noise.
        if skipped.relative.is_empty() || wanted(&skipped.relative) {
            report.issues.push(ScanIssue {
                path: skipped.relative.clone(),
                message: match &skipped.reason {
                    SkipReason::TooLarge { bytes, limit } => {
                        format!("skipped: {bytes} bytes exceeds the {limit} byte limit")
                    }
                    SkipReason::Unreadable(why) => format!("skipped: {why}"),
                },
            });
        }
    }

    for file in &walked.files {
        let interested: Vec<&dyn Detector> = detectors
            .iter()
            .filter(|d| d.handles(&file.relative))
            .map(|d| d.as_ref())
            .collect();
        if interested.is_empty() {
            continue;
        }
        let bytes = match fs::read(&file.absolute) {
            Ok(bytes) => bytes,
            Err(err) => {
                report.issues.push(ScanIssue {
                    path: file.relative.clone(),
                    message: format!("skipped: {err}"),
                });
                continue;
            }
        };
        let text = std::str::from_utf8(&bytes).ok();
        let mut unreadable = false;
        for detector in interested {
            let result = match text {
                Some(source) => detector.detect(&file.relative, source),
                None => match detector.detect_bytes(&file.relative, &bytes) {
                    Some(result) => result,
                    None => {
                        unreadable = true;
                        continue;
                    }
                },
            };
            match result {
                Ok(detection) => {
                    report.findings.extend(detection.findings);
                    report.notes.extend(detection.notes);
                    report.directives.extend(
                        detection
                            .directives
                            .into_iter()
                            .map(|d| (file.relative.clone(), d)),
                    );
                    report
                        .issues
                        .extend(detection.warnings.into_iter().map(|message| ScanIssue {
                            path: file.relative.clone(),
                            message: format!("{}: {message}", detector.id()),
                        }));
                }
                Err(err) => report.issues.push(ScanIssue {
                    path: file.relative.clone(),
                    message: format!("{} detector failed: {err}", detector.id()),
                }),
            }
        }
        if !unreadable {
            report.files_scanned += 1;
        } else {
            report.issues.push(ScanIssue {
                path: file.relative.clone(),
                message: "skipped: not valid UTF-8".into(),
            });
        }
    }

    for finding in &mut report.findings {
        policy::apply(registry, finding);
    }
    sort_findings(&mut report.findings);
    report.issues.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Algorithm, Confidence, Location, Params, QuantumExposure, Usage};

    /// Emits one RSA finding per line containing `RSA`, for `.txt` files.
    struct Fake;

    impl Detector for Fake {
        fn id(&self) -> &'static str {
            "fake"
        }
        fn handles(&self, path: &str) -> bool {
            path.ends_with(".txt")
        }
        fn detect(&self, path: &str, source: &str) -> Result<Detection, DetectError> {
            if source.contains("BOOM") {
                return Err(DetectError("exploded".into()));
            }
            let warnings = if source.contains("WARN") {
                vec!["suspicious".to_string()]
            } else {
                Vec::new()
            };
            let findings = source
                .lines()
                .enumerate()
                .filter(|(_, l)| l.contains("RSA"))
                .map(|(i, _)| {
                    Finding::new(
                        "fake.rsa",
                        Algorithm::Rsa,
                        Usage::Signature,
                        Params::unknown(),
                        Confidence::High,
                        Location::new(path, i as u32 + 1, None),
                    )
                })
                .collect();
            Ok(Detection {
                findings,
                warnings,
                ..Default::default()
            })
        }
    }

    fn run(dir: &Path, opts: &WalkOptions) -> ScanReport {
        let detectors: Vec<Box<dyn Detector>> = vec![Box::new(Fake)];
        scan(dir, opts, &detectors, Registry::embedded()).unwrap()
    }

    fn write(dir: &Path, rel: &str, content: impl AsRef<[u8]>) {
        fs::write(dir.join(rel), content).unwrap();
    }

    #[test]
    fn findings_get_policy_exposure_and_deterministic_order() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "b.txt", "RSA\nx\nRSA");
        write(dir.path(), "a.txt", "RSA");
        let report = run(dir.path(), &WalkOptions::default());
        let order: Vec<_> = report
            .findings
            .iter()
            .map(|f| (f.location.path.as_str(), f.location.line))
            .collect();
        assert_eq!(order, [("a.txt", 1), ("b.txt", 1), ("b.txt", 3)]);
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.exposure == QuantumExposure::Vulnerable)
        );
        assert!(report.is_complete());
        assert_eq!(report.files_scanned, 2);
    }

    #[test]
    fn files_no_detector_wants_are_ignored_silently() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "notes.md", [0xff, 0xfe]);
        let report = run(dir.path(), &WalkOptions::default());
        assert!(report.is_complete());
        assert_eq!(report.files_scanned, 0);
    }

    #[test]
    fn invalid_utf8_in_a_wanted_file_makes_the_scan_partial() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "bad.txt", [0xff, 0xfe, 0xfd]);
        write(dir.path(), "ok.txt", "RSA");
        let report = run(dir.path(), &WalkOptions::default());
        assert!(!report.is_complete());
        assert_eq!(report.issues[0].path, "bad.txt");
        assert!(report.issues[0].message.contains("UTF-8"));
        assert_eq!(report.findings.len(), 1);
    }

    #[test]
    fn oversize_wanted_files_are_reported_but_unwanted_ones_are_not() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "big.txt", "0123456789");
        write(dir.path(), "big.bin", "0123456789");
        let report = run(dir.path(), &WalkOptions { max_file_bytes: 4 });
        assert_eq!(report.issues.len(), 1);
        assert_eq!(report.issues[0].path, "big.txt");
    }

    #[test]
    fn detector_warnings_make_the_scan_partial() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "w.txt", "RSA WARN");
        let report = run(dir.path(), &WalkOptions::default());
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.issues.len(), 1);
        assert_eq!(report.issues[0].message, "fake: suspicious");
        assert!(!report.is_complete());
    }

    #[test]
    fn a_failing_detector_is_reported_and_the_scan_continues() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "boom.txt", "BOOM");
        write(dir.path(), "ok.txt", "RSA");
        let report = run(dir.path(), &WalkOptions::default());
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.issues.len(), 1);
        assert!(report.issues[0].message.contains("fake detector failed"));
    }
}
