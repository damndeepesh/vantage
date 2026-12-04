//! Deterministic fuzzing: hostile input must produce an error or a result, never a panic or a hang.
//! A fixed seed keeps failures reproducible; raise `ROUNDS` locally for a longer soak.

use std::time::{Duration, Instant};

use vantage::probe::{allow::AllowList, ssh, wire};
use vantage::registry::Registry;
use vantage::walk::WalkOptions;
use vantage::{baseline::Baseline, detector, detectors, suppress};

const ROUNDS: usize = 400;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n.max(1) as u64).unwrap()
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next().to_le_bytes()[0]).collect()
    }
    /// Random bytes of a random length below `max`.
    fn noise(&mut self, max: usize) -> Vec<u8> {
        let len = self.below(max);
        self.bytes(len)
    }
}

/// Flip, drop, duplicate and splice bytes of a valid input.
fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut out = seed.to_vec();
    for _ in 0..=rng.below(8) {
        if out.is_empty() {
            break;
        }
        let at = rng.below(out.len());
        match rng.below(5) {
            0 => out[at] ^= 1 << rng.below(8),
            1 => out[at] = rng.next().to_le_bytes()[0],
            2 => {
                out.remove(at);
            }
            3 => out.truncate(at),
            _ => {
                let chunk = out[at..(at + rng.below(32)).min(out.len())].to_vec();
                out.splice(at..at, chunk);
            }
        }
    }
    out
}

fn go_seed() -> Vec<u8> {
    br#"package a
import ("crypto/rsa"; "crypto/rand"; "crypto/elliptic"; "crypto/ecdsa"; mldsa "crypto/mldsa")
// vantage:ignore go.rsa.GenerateKey reason="test" expires=2030-01-01
func f() {
	rsa.GenerateKey(rand.Reader, 2048)
	ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mldsa.GenerateKey(mldsa.MLDSA65())
	const k = 4096
	rsa.GenerateKey(rand.Reader, k)
}
"#
    .to_vec()
}

#[test]
fn the_scanner_survives_mutated_go_source() {
    let dir = tempfile::tempdir().unwrap();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let seed = go_seed();
    let start = Instant::now();
    for i in 0..ROUNDS {
        let input = if i % 10 == 0 {
            rng.noise(600)
        } else {
            mutate(&mut rng, &seed)
        };
        std::fs::write(dir.path().join("a.go"), &input).unwrap();
        let report = detector::scan(
            dir.path(),
            &WalkOptions::default(),
            &detectors::all(),
            Registry::embedded(),
        )
        .unwrap_or_else(|e| panic!("round {i}: {e}"));
        // Whatever it found, locations must be inside the file.
        let lines = u32::try_from(input.iter().filter(|b| **b == b'\n').count() + 2).unwrap();
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.location.line >= 1 && f.location.line <= lines),
            "round {i}"
        );
    }
    assert!(
        start.elapsed() < Duration::from_secs(60),
        "scanning {ROUNDS} small files took {:?}",
        start.elapsed()
    );
}

#[test]
fn deeply_nested_source_does_not_overflow_the_stack() {
    let dir = tempfile::tempdir().unwrap();
    let depth = 20_000;
    let src = format!(
        "package a\nvar x = {}1{}\n",
        "(".repeat(depth),
        ")".repeat(depth)
    );
    std::fs::write(dir.path().join("a.go"), src).unwrap();
    let start = Instant::now();
    let _ = detector::scan(
        dir.path(),
        &WalkOptions::default(),
        &detectors::all(),
        Registry::embedded(),
    );
    assert!(
        start.elapsed() < Duration::from_secs(20),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn network_parsers_survive_hostile_bytes() {
    let mut rng = Rng(0xDEAD_BEEF_CAFE_F00D);
    let tls_seed = {
        let mut hello = vec![0x16, 3, 3, 0, 4, 2, 0, 0, 0];
        hello.extend(rng.bytes(60));
        hello
    };
    let ssh_seed = b"SSH-2.0-OpenSSH_9.9\r\n\x00\x00\x01\x2c\x08\x14".to_vec();
    for i in 0..ROUNDS * 5 {
        let b = if i % 7 == 0 {
            rng.noise(400)
        } else {
            mutate(&mut rng, &tls_seed)
        };
        let _ = wire::parse_reply(&b);
        let b = if i % 7 == 0 {
            rng.noise(400)
        } else {
            mutate(&mut rng, &ssh_seed)
        };
        let _ = ssh::parse(&b);
    }
}

#[test]
fn text_formats_reject_garbage_without_panicking() {
    let mut rng = Rng(0x0123_4567_89AB_CDEF);
    let toml_seed =
        b"[[suppress]]\nrule = \"go.rsa.*\"\nreason = \"x\"\nexpires = \"2030-01-01\"\n".to_vec();
    let allow_seed = b"# hosts\nexample.com\n*.example.org\n[::1]:443\nhost:22\n".to_vec();
    let comment_seed =
        b"// vantage:ignore go.rsa.GenerateKey reason=\"because\" expires=2030-01-01";
    let baseline_seed =
        br#"{"schema_version":1,"entries":[{"fingerprint":"abc","ordinal":0}]}"#.to_vec();
    for _ in 0..ROUNDS {
        let _ = suppress::Config::parse(&String::from_utf8_lossy(&mutate(&mut rng, &toml_seed)));
        let _ = AllowList::parse(&String::from_utf8_lossy(&mutate(&mut rng, &allow_seed)));
        let _ =
            suppress::parse_comment(&String::from_utf8_lossy(&mutate(&mut rng, comment_seed)), 1);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("b.json");
        std::fs::write(&path, mutate(&mut rng, &baseline_seed)).unwrap();
        let _ = Baseline::load(&path);
    }
}
