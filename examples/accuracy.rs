//! Measure detector accuracy.
//!
//!   cargo run --example accuracy -- bench/synthetic/go        labelled directory (inline `want:`)
//!   cargo run --example accuracy -- --corpus [dev|test] [--gate] [--write-baseline] [--write-results]
//!   cargo run --example accuracy -- --worksheet <repo>        write a skeleton bench/labels/<repo>.json
//!   cargo run --example accuracy -- --sample <seed> <n> <repo>...  reproducible sample of crypto-importing files
//!   cargo run --example accuracy -- --blind [repo...]         score independent labels in bench/blind/
//!
//! Exit 0 clean, 1 on false positives/negatives/wrong parameters, 2 on usage or
//! data errors, 3 when a scan was incomplete or findings are unlabelled.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use vantage::bench::blind;
use vantage::bench::corpus::{self, Labels, Manifest, Repo, Split};
use vantage::bench::gate::{self, Baseline, SplitBaseline};
use vantage::bench::run::BenchError;
use vantage::bench::score::Scores;
use vantage::bench::{report, run};

const BENCH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/bench");

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["--corpus", rest @ ..] => parse_corpus(rest).and_then(|o| corpus_run(&o)),
        ["--worksheet", name] => worksheet(name),
        ["--sample", seed, per_repo, names @ ..] => sample(seed, per_repo, names),
        ["--blind", names @ ..] => blind_run(names),
        [dir] if !dir.starts_with('-') => synthetic(Path::new(dir)),
        _ => Err(BenchError(
            "usage: accuracy <dir> | --corpus [dev|test|all] | --worksheet <repo>".into(),
        )),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("accuracy: {e}");
            ExitCode::from(2)
        }
    }
}

fn parse_corpus(args: &[&str]) -> Result<Options, BenchError> {
    let mut o = Options {
        split: "all",
        gate: false,
        write_baseline: false,
        write_results: false,
    };
    for a in args {
        match *a {
            "dev" => o.split = "dev",
            "test" => o.split = "test",
            "all" => o.split = "all",
            "--gate" => o.gate = true,
            "--write-baseline" => o.write_baseline = true,
            "--write-results" => o.write_results = true,
            other => return Err(BenchError(format!("unknown option `{other}`"))),
        }
    }
    if (o.gate || o.write_baseline || o.write_results) && o.split != "all" {
        return Err(BenchError(
            "--gate, --write-baseline and --write-results need the full corpus (no split)".into(),
        ));
    }
    Ok(o)
}

fn clean(s: &Scores) -> bool {
    s.overall.fp == 0 && s.overall.fn_ == 0 && s.params.wrong == 0
}

fn synthetic(dir: &Path) -> Result<u8, BenchError> {
    let eval = run::evaluate(dir)?;
    print!(
        "{}",
        report::markdown(&dir.display().to_string(), &eval.scores)
    );
    Ok(if !eval.complete {
        eprintln!("accuracy: scan was incomplete; scores understate recall");
        3
    } else {
        u8::from(!clean(&eval.scores))
    })
}

fn repo<'m>(manifest: &'m Manifest, name: &str) -> Result<&'m Repo, BenchError> {
    manifest
        .repos
        .iter()
        .find(|r| r.name == name)
        .ok_or_else(|| BenchError(format!("`{name}` is not in bench/corpus.json")))
}

fn checkout(name: &str) -> Result<PathBuf, BenchError> {
    let dir = Path::new(BENCH).join(".cache").join(name);
    if dir.is_dir() {
        Ok(dir)
    } else {
        Err(BenchError(format!(
            "{name} is not fetched; run scripts/bench-fetch.sh {name}"
        )))
    }
}

fn worksheet(name: &str) -> Result<u8, BenchError> {
    let manifest = Manifest::load(&Path::new(BENCH).join("corpus.json"))?;
    let r = repo(&manifest, name)?;
    let sheet = corpus::worksheet(&checkout(name)?, r)?;
    let path = Path::new(BENCH).join("labels").join(format!("{name}.json"));
    if path.exists() {
        return Err(BenchError(format!(
            "{} exists; refusing to overwrite labels",
            path.display()
        )));
    }
    let mut text = serde_json::to_string_pretty(&sheet).expect("labels serialize");
    text.push('\n');
    std::fs::write(&path, text).map_err(|e| BenchError(format!("{}: {e}", path.display())))?;
    println!(
        "{}: {} findings to review -> {}",
        name,
        sheet.findings.len(),
        path.display()
    );
    Ok(0)
}

struct Options {
    split: &'static str,
    gate: bool,
    write_baseline: bool,
    write_results: bool,
}

fn corpus_run(opts: &Options) -> Result<u8, BenchError> {
    let manifest = Manifest::load(&Path::new(BENCH).join("corpus.json"))?;
    let mut per_repo: Vec<(String, String, Labels, Scores, usize)> = Vec::new();
    let mut code = 0u8;
    let mut skipped_repos: Vec<String> = Vec::new();
    for r in manifest.repos.iter().filter(|r| match opts.split {
        "dev" => r.split == Split::Dev,
        "test" => r.split == Split::Test,
        // The seeded-label corpus never includes the holdout repositories.
        _ => r.split != Split::Holdout,
    }) {
        let labels_path = Path::new(BENCH)
            .join("labels")
            .join(format!("{}.json", r.name));
        if !labels_path.exists() {
            eprintln!("accuracy: {}: no labels yet, skipped", r.name);
            skipped_repos.push(r.name.clone());
            continue;
        }
        let labels = Labels::load(&labels_path)?;
        if labels.commit != r.commit {
            return Err(BenchError(format!(
                "{}: labels are for {}, manifest pins {}",
                r.name, labels.commit, r.commit
            )));
        }
        let eval = corpus::evaluate(&checkout(&r.name)?, &labels)?;
        for (file, line, rule) in &eval.unlabelled {
            eprintln!(
                "accuracy: {}: unlabelled finding {file}:{line} {rule}",
                r.name
            );
        }
        if !eval.unlabelled.is_empty() || !eval.complete {
            code = code.max(3);
        } else if !clean(&eval.scores) {
            code = code.max(1);
        }
        let split = if r.split == Split::Dev { "dev" } else { "test" };
        per_repo.push((
            split.to_string(),
            r.name.clone(),
            labels,
            eval.scores,
            eval.parse_error_files,
        ));
    }

    let results: Vec<report::RepoResult<'_>> = per_repo
        .iter()
        .map(
            |(split, name, labels, scores, parse_errors)| report::RepoResult {
                split,
                name,
                labelled_by: &labels.labelled_by,
                spot_check: &labels.spot_check,
                parse_error_files: *parse_errors,
                scores,
            },
        )
        .collect();
    let md = report::results(&results);
    print!("{md}");

    let mut totals: std::collections::BTreeMap<&str, Scores> = std::collections::BTreeMap::new();
    for (split, _, _, scores, _) in &per_repo {
        totals.entry(split.as_str()).or_default().merge(scores);
    }

    // The baseline and the gate protect the whole corpus: refuse to write or pass on a partial one.
    let strict = opts.gate || opts.write_baseline || opts.write_results;
    if strict && (!skipped_repos.is_empty() || code == 3) {
        return Err(BenchError(format!(
            "refusing to write or gate on a partial corpus (unlabelled repos: {:?}; \
             unlabelled findings, skipped files or incomplete scans: {})",
            skipped_repos,
            code == 3
        )));
    }

    let baseline_path = Path::new(BENCH).join("baseline.json");
    if opts.write_baseline {
        let mut b = Baseline {
            schema_version: 1,
            ..Baseline::default()
        };
        for (split, scores) in &totals {
            b.splits
                .insert((*split).to_string(), SplitBaseline::of(scores));
        }
        b.save(&baseline_path)?;
        eprintln!("accuracy: wrote {}", baseline_path.display());
    }
    if opts.write_results {
        let path = Path::new(BENCH).join("RESULTS.md");
        std::fs::write(&path, md).map_err(|e| BenchError(format!("{}: {e}", path.display())))?;
        eprintln!("accuracy: wrote {}", path.display());
    }
    if opts.gate {
        let baseline = Baseline::load(&baseline_path)?;
        let mut failed = false;
        for split in baseline.splits.keys() {
            if !totals.contains_key(split.as_str()) {
                eprintln!("accuracy: GATE FAILED: {split}: in the baseline but not scored");
                failed = true;
            }
        }
        for (split, scores) in &totals {
            for problem in gate::check(split, scores, &baseline) {
                eprintln!("accuracy: GATE FAILED: {problem}");
                failed = true;
            }
        }
        if failed {
            code = code.max(1);
        }
    }
    Ok(code)
}

/// Print a reproducible sample of crypto-importing files: `--sample <seed> <per-repo> <repo>...`.
fn sample(seed: &str, per_repo: &str, names: &[&str]) -> Result<u8, BenchError> {
    let seed: u64 = seed
        .parse()
        .map_err(|_| BenchError("seed must be a number".into()))?;
    let n: usize = per_repo
        .parse()
        .map_err(|_| BenchError("per-repo must be a number".into()))?;
    let manifest = Manifest::load(&Path::new(BENCH).join("corpus.json"))?;
    let mut out = Vec::new();
    for name in names {
        let r = repo(&manifest, name)?;
        let frame = blind::frame(&checkout(name)?)?;
        let files = blind::sample(
            &frame,
            n,
            seed ^ name
                .bytes()
                .fold(0u64, |a, b| a.wrapping_mul(131).wrapping_add(u64::from(b))),
        );
        out.push(serde_json::json!({ "repo": r.name, "commit": r.commit, "frame_size": frame.len(), "files": files }));
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&out).expect("sample serializes")
    );
    Ok(0)
}

/// Compare blind labels (`bench/blind/<repo>.json`) with the detector.
fn blind_run(names: &[&str]) -> Result<u8, BenchError> {
    let manifest = Manifest::load(&Path::new(BENCH).join("corpus.json"))?;
    let mut total = vantage::bench::score::Counts::default();
    let mut code = 0u8;
    let mut gaps = 0u32;
    let selected: Vec<&Repo> = if names.is_empty() {
        manifest.repos.iter().collect()
    } else {
        names
            .iter()
            .map(|n| repo(&manifest, n))
            .collect::<Result<_, _>>()?
    };
    for r in selected {
        let path = Path::new(BENCH)
            .join("blind")
            .join(format!("{}.json", r.name));
        if !path.exists() {
            continue;
        }
        let labels = blind::BlindLabels::load(&path)?;
        if labels.commit != r.commit {
            return Err(BenchError(format!(
                "{}: blind labels are for {}, manifest pins {}",
                r.name, labels.commit, r.commit
            )));
        }
        let e = blind::evaluate(&checkout(&r.name)?, &labels)?;
        let c = e.counts;
        println!(
            "{}: files {} TP {} FP {} FN {}  precision {:?} recall {:?}",
            r.name,
            e.files,
            c.tp,
            c.fp,
            c.fn_,
            c.precision().map(|p| (p * 1000.0).round() / 10.0),
            c.recall().map(|p| (p * 1000.0).round() / 10.0)
        );
        for d in &e.unadjudicated {
            println!(
                "  UNRULED {:?} {}:{} {}",
                d.side, d.file, d.line, d.algorithm
            );
        }
        for a in &e.stale {
            println!("  STALE ruling {}:{} {}", a.file, a.line, a.algorithm);
        }
        gaps += e.known_gaps;
        total.tp += c.tp;
        total.fp += c.fp;
        total.fn_ += c.fn_;
        if !e.unadjudicated.is_empty() || !e.stale.is_empty() {
            code = code.max(3);
        }
    }
    let tp = f64::from(total.tp);
    println!(
        "OVERALL recall incl. known gaps {:.1}% (the in-scope figure below excludes them)",
        100.0 * tp / (tp + f64::from(total.fn_) + f64::from(gaps))
    );
    println!(
        "TOTAL TP {} FP {} FN {} KNOWN-GAP {}  precision {:?} in-scope recall {:?}",
        total.tp,
        total.fp,
        total.fn_,
        gaps,
        total.precision().map(|p| (p * 1000.0).round() / 10.0),
        total.recall().map(|p| (p * 1000.0).round() / 10.0)
    );
    Ok(code)
}
