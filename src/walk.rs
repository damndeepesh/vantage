//! File discovery: honours `.gitignore`, skips `.git`, never follows symlinks,
//! and returns files in a deterministic order.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use ignore::WalkBuilder;

use crate::finding::Location;

/// Default per-file size limit (1 MiB). Larger files are reported, not read.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct WalkOptions {
    pub max_file_bytes: u64,
}

impl Default for WalkOptions {
    fn default() -> Self {
        WalkOptions {
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }
}

/// A file to scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkedFile {
    pub absolute: PathBuf,
    /// Path relative to the scan root, with forward slashes.
    pub relative: String,
}

/// Why a file was not scanned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipReason {
    TooLarge { bytes: u64, limit: u64 },
    Unreadable(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub relative: String,
    pub reason: SkipReason,
}

#[derive(Debug, Default)]
pub struct Walked {
    pub files: Vec<WalkedFile>,
    pub skipped: Vec<Skipped>,
}

#[derive(Debug)]
pub struct WalkError {
    pub path: PathBuf,
    pub source: io::Error,
}

impl fmt::Display for WalkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cannot read `{}`: {}", self.path.display(), self.source)
    }
}

impl std::error::Error for WalkError {}

/// Walk `root` (a directory or a single file).
pub fn walk(root: &Path, options: &WalkOptions) -> Result<Walked, WalkError> {
    let meta = fs::metadata(root).map_err(|source| WalkError {
        path: root.to_path_buf(),
        source,
    })?;
    let base = if meta.is_file() {
        root.parent().unwrap_or_else(|| Path::new(""))
    } else {
        root
    };

    let walker = WalkBuilder::new(root)
        .hidden(false)
        .require_git(false)
        // A scan must not depend on the scanner machine's global git ignore (a CI box has none).
        .git_global(false)
        .sort_by_file_path(|a, b| a.cmp(b))
        .filter_entry(|entry| entry.file_name() != ".git")
        .build();

    let mut walked = Walked::default();
    for entry in walker {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                walked.skipped.push(Skipped {
                    relative: String::new(),
                    reason: SkipReason::Unreadable(err.to_string()),
                });
                continue;
            }
        };
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let relative = relative_path(base, entry.path());
        match entry.metadata() {
            Ok(m) if m.len() > options.max_file_bytes => walked.skipped.push(Skipped {
                relative,
                reason: SkipReason::TooLarge {
                    bytes: m.len(),
                    limit: options.max_file_bytes,
                },
            }),
            Ok(_) => walked.files.push(WalkedFile {
                absolute: entry.path().to_path_buf(),
                relative,
            }),
            Err(err) => walked.skipped.push(Skipped {
                relative,
                reason: SkipReason::Unreadable(err.to_string()),
            }),
        }
    }
    Ok(walked)
}

fn relative_path(base: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(base).unwrap_or(path);
    Location::new(&rel.to_string_lossy(), 0, None).path
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write(dir: &Path, rel: &str, content: &str) {
        let path = dir.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn rels(walked: &Walked) -> Vec<&str> {
        walked.files.iter().map(|f| f.relative.as_str()).collect()
    }

    #[test]
    fn walks_in_sorted_order_with_relative_paths() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "b/z.go", "x");
        write(dir.path(), "a.go", "x");
        write(dir.path(), "b/a.go", "x");
        let walked = walk(dir.path(), &WalkOptions::default()).unwrap();
        assert_eq!(rels(&walked), ["a.go", "b/a.go", "b/z.go"]);
    }

    #[test]
    fn honours_gitignore_without_a_git_repo() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), ".gitignore", "vendor/\n");
        write(dir.path(), "vendor/x.go", "x");
        write(dir.path(), "main.go", "x");
        let walked = walk(dir.path(), &WalkOptions::default()).unwrap();
        assert!(rels(&walked).contains(&"main.go"));
        assert!(!rels(&walked).iter().any(|r| r.starts_with("vendor/")));
    }

    #[test]
    fn skips_dot_git_but_keeps_other_dotfiles() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), ".git/config", "x");
        write(dir.path(), ".github/ci.yml", "x");
        let walked = walk(dir.path(), &WalkOptions::default()).unwrap();
        assert_eq!(rels(&walked), [".github/ci.yml"]);
    }

    #[test]
    fn reports_files_over_the_size_limit() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "big.go", "0123456789");
        let opts = WalkOptions { max_file_bytes: 4 };
        let walked = walk(dir.path(), &opts).unwrap();
        assert!(walked.files.is_empty());
        assert_eq!(
            walked.skipped,
            [Skipped {
                relative: "big.go".into(),
                reason: SkipReason::TooLarge {
                    bytes: 10,
                    limit: 4
                }
            }]
        );
    }

    #[test]
    fn a_single_file_root_yields_its_file_name() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "only.go", "x");
        let walked = walk(&dir.path().join("only.go"), &WalkOptions::default()).unwrap();
        assert_eq!(rels(&walked), ["only.go"]);
    }

    #[test]
    fn a_missing_root_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let err = walk(&dir.path().join("nope"), &WalkOptions::default()).unwrap_err();
        assert!(err.to_string().contains("nope"));
    }

    #[cfg(unix)]
    #[test]
    fn does_not_follow_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "real/a.go", "x");
        std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("link")).unwrap();
        let walked = walk(dir.path(), &WalkOptions::default()).unwrap();
        assert_eq!(rels(&walked), ["real/a.go"]);
    }
}
