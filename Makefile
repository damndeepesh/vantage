.PHONY: setup dev fmt check build bench bench-corpus bench-config bench-results

setup:
	rustup component add rustfmt clippy
	cargo fetch --locked

dev:
	cargo run -- --help

fmt:
	cargo fmt

# fmt-check + lint + typecheck + tests. Must pass before push (enforced by hook + CI).
check:
	cargo fmt --check
	cargo clippy --all-targets --locked -- -D warnings
	cargo test --locked

build:
	cargo build --release --locked

# Accuracy report for the synthetic corpus (also enforced by `make check`).
bench:
	cargo run -q --locked --example accuracy -- bench/synthetic/go

# Real-repo accuracy gate: fetch pinned repos, score against bench/labels, fail on regression.
bench-corpus:
	scripts/bench-fetch.sh
	cargo run -q --locked --example accuracy -- --corpus --gate > /dev/null

# Rewrite bench/RESULTS.md and bench/baseline.json after an intentional change.
bench-results:
	scripts/bench-fetch.sh
	cargo run -q --locked --example accuracy -- --corpus --write-baseline --write-results > /dev/null

# Config-file accuracy against blind labels (fetches pinned repositories; exits non-zero on an unruled disagreement).
bench-config: build
	scripts/bench-fetch-config.sh
	python3 bench/tools/score_config.py

