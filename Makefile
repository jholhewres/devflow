# CI calls these same targets: a command CI runs is a command anyone can run.
.PHONY: help fmt lint test check build sync-plugin sync-version

help:
	@echo "fmt           rustfmt over the workspace"
	@echo "lint          rustfmt --check and clippy, warnings as errors"
	@echo "test          the workspace's tests"
	@echo "check         lint, test and the versions (what CI runs), then which tests had no sandbox"
	@echo "build         the release binary"
	@echo "sync-plugin   write the plugin's skills, commands, agents and hooks"
	@echo "sync-version  write VERSION into every manifest"

fmt:
	cargo fmt --all

lint:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets --locked -- -D warnings

test:
	cargo test --workspace --locked

# The sandbox check is last, so its notice of the tests that did not run
# is the last thing said.
check: lint test
	cargo xtask version-sync --check
	cargo xtask plugin-sync --check
	sh -n install.sh
	cargo xtask sandbox-check

build:
	cargo build --release --locked -p devflow-mcp

sync-plugin:
	cargo xtask plugin-sync

sync-version:
	cargo xtask version-sync
	cargo update --workspace --offline
