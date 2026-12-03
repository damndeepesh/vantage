.PHONY: setup dev fmt check build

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
