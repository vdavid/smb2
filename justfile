# smb2 workspace development commands
# ===================================
#
# Available commands (run `just --list` for details):
#
#   Individual checks:
#     fmt         - Format code with cargo fmt
#     fmt-check   - Check formatting (CI mode)
#     clippy      - Run clippy with -D warnings
#     test        - Run tests
#     doc         - Build documentation
#     msrv        - Check MSRV (1.90) compatibility
#     audit       - Security audit (requires cargo-audit)
#     deny        - License/dependency check (requires cargo-deny)
#     udeps       - Find unused dependencies (requires nightly + cargo-udeps)
#
#   Release helpers:
#     release-dry     - cargo publish --dry-run for the library, plus the CLI's file list
#     release-dry-cli - full CLI dry run, once the library version is on crates.io
#     release-publish-cli - publish the CLI to crates.io (irreversible)
#
#   Composite commands:
#     check       - Run fast checks: fmt-check, clippy, test, doc (default)
#     check-all   - Run all checks including audit and deny
#     check-live  - The release gate: check + every Docker-backed suite (no real server)
#     check-live-nas - check-live + real NAS and Pi tests (opt-in, scratch share only)
#     fix         - Auto-fix formatting and clippy warnings
#
#   Utility commands:
#     toolchain-fresh - Update the stable toolchain to match CI (runs as part of check)
#     clean       - Remove build artifacts
#     install-tools - Install required development tools
#
# MSRV: 1.90

set shell := ["bash", "-uc"]

# Default recipe - run fast checks
default: check

# ==============================================================================
# Individual Checks
# ==============================================================================

# Format code with cargo fmt
fmt:
    @echo "[*] Formatting..."
    @cargo fmt --all
    @echo "[+] Formatted"

# Check formatting without modifying files (for CI)
fmt-check:
    @echo "[*] Checking formatting..."
    @cargo fmt --all --check
    @echo "[+] Formatting OK"

# Run clippy with strict warnings
clippy:
    @echo "[*] Running clippy..."
    @cargo clippy --all-targets --quiet -- -D warnings
    @echo "[*] Running clippy with all features..."
    @cargo clippy --all-targets --all-features --quiet -- -D warnings
    @# No tokio reactor compiled in, so a stray `tokio::time::sleep` outside `src/rt/` fails here instead of panicking
    @# on a smol user. Lib and examples only: the test suite is written against tokio's paused clock.
    @echo "[*] Running clippy on a smol-only build..."
    @cargo clippy -p smb2 --no-default-features --features smol --lib --examples --quiet -- -D warnings
    @echo "[+] Clippy passed"

# Run tests
test:
    @echo "[*] Running tests..."
    @cargo test --quiet
    @echo "[*] Running tests with all features..."
    @cargo test --all-features --quiet
    @echo "[+] Tests passed"

# Run integration tests against real SMB servers (requires NAS + Pi on LAN, and the NAS scratch share; see crates/smb2/tests/CLAUDE.md)
test-integration:
    @echo "[*] Running integration tests..."
    @cargo test -p smb2 --test integration -- --ignored --quiet
    @echo "[+] Integration tests passed"

# Run Docker integration tests (starts/stops containers automatically)
test-docker:
    @echo "[*] Starting Docker containers..."
    @./crates/smb2/tests/docker/start.sh internal
    @echo "[*] Running Docker integration tests..."
    @cargo test -p smb2 --test docker_integration -- --ignored --quiet && \
        echo "[*] Running the smol suite on a smol-only build..." && \
        cargo test -p smb2 --no-default-features --features smol --test smol_integration -- --ignored --quiet && \
        (echo "[*] Stopping Docker containers..." && ./crates/smb2/tests/docker/stop.sh && echo "[+] Docker integration tests passed") || \
        (./crates/smb2/tests/docker/save-logs.sh internal; echo "[*] Stopping Docker containers..." && ./crates/smb2/tests/docker/stop.sh && exit 1)

# Run consumer integration tests (starts/stops containers automatically)
test-consumer:
    @echo "[*] Starting consumer containers..."
    @./crates/smb2/tests/docker/start.sh consumer
    @echo "[*] Running consumer integration tests..."
    @cargo test -p smb2 --features testing --test consumer_integration -- --ignored --quiet && \
        (echo "[*] Stopping consumer containers..." && ./crates/smb2/tests/docker/stop.sh && echo "[+] Consumer integration tests passed") || \
        (./crates/smb2/tests/docker/save-logs.sh consumer; echo "[*] Stopping consumer containers..." && ./crates/smb2/tests/docker/stop.sh && exit 1)

# Run the CLI end-to-end tests against a live Samba fixture (starts/stops it automatically)
test-cli-e2e:
    @echo "[*] Starting the smb-auth and smb-fruit fixtures..."
    @./crates/smb2/tests/docker/start.sh internal smb-auth smb-fruit
    @echo "[*] Running CLI end-to-end tests..."
    @cargo test -p smb2-cli --test e2e -- --ignored --quiet && \
        (echo "[*] Stopping containers..." && ./crates/smb2/tests/docker/stop.sh && echo "[+] CLI end-to-end tests passed") || \
        (./crates/smb2/tests/docker/save-logs.sh internal; echo "[*] Stopping containers..." && ./crates/smb2/tests/docker/stop.sh && exit 1)

# Build documentation
doc:
    @echo "[*] Building docs..."
    @cargo doc --no-deps --quiet
    @echo "[+] Docs built"

# Check MSRV compatibility (requires rustup with 1.90 toolchain). Covers what consumers compile (the library with
# every feature, and the CLI binary), not tests or dev-dependencies, which only need stable. Same steps as CI's `msrv`
# job: it resolves dependencies afresh like a consumer on 1.90 would, then puts the committed Cargo.lock back.
msrv:
    #!/usr/bin/env bash
    set -euo pipefail
    echo "[*] Checking MSRV (1.90) compatibility..."
    if ! rustup run 1.90.0 rustc --version &> /dev/null; then
        echo "[!] Rust 1.90 not found. Install with: rustup toolchain install 1.90.0"
        exit 1
    fi
    mkdir -p target
    cp Cargo.lock target/Cargo.lock.msrv-backup
    trap 'mv target/Cargo.lock.msrv-backup Cargo.lock' EXIT
    CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback cargo +1.90.0 update --quiet
    export RUSTFLAGS="-D warnings" CARGO_TARGET_DIR=target/msrv
    cargo +1.90.0 check --quiet
    cargo +1.90.0 check -p smb2 --all-features --quiet
    cargo +1.90.0 check -p smb2 --no-default-features --features smol --quiet
    echo "[+] MSRV check passed"

# Run security audit (requires cargo-audit)
audit:
    @echo "[*] Running security audit..."
    @if ! command -v cargo-audit &> /dev/null; then \
        echo "[!] cargo-audit not found. Install with: just install-tools"; \
        exit 1; \
    fi
    @cargo audit --deny warnings
    @echo "[+] Security audit passed"

# Run cargo-deny checks (requires cargo-deny)
deny:
    @echo "[*] Running cargo-deny..."
    @if ! command -v cargo-deny &> /dev/null; then \
        echo "[!] cargo-deny not found. Install with: just install-tools"; \
        exit 1; \
    fi
    @cargo deny --log-level error check
    @echo "[+] Cargo deny passed"

# Find unused dependencies (requires nightly + cargo-udeps)
udeps:
    @echo "[*] Checking for unused dependencies..."
    @if ! command -v cargo-udeps &> /dev/null; then \
        echo "[!] cargo-udeps not found. Install with: just install-tools"; \
        exit 1; \
    fi
    @if ! rustup run nightly rustc --version &> /dev/null; then \
        echo "[!] Nightly toolchain not found. Install with: rustup install nightly"; \
        exit 1; \
    fi
    cargo +nightly udeps --all-targets
    @echo "[+] No unused dependencies found"

# ==============================================================================
# Composite Commands
# ==============================================================================

# Keep the local stable toolchain current so checks run against the same
# clippy/rustc as CI (CI always installs the latest stable; a stale local
# stable once passed `just check` while CI's newer clippy failed the same
# code). Soft-fails offline: checking against a slightly-stale stable beats
# blocking all local work.
toolchain-fresh:
    @echo "[*] Updating stable toolchain (CI runs latest stable)..."
    @rustup update stable --no-self-update || echo "[!] Couldn't update stable (offline?); continuing with the installed one"
    @echo "[+] Toolchain: $(rustc --version)"

# Run fast checks: fmt-check, clippy, test, doc (on a current stable toolchain)
check: toolchain-fresh fmt-check clippy test doc
    @echo ""
    @echo "[+] All fast checks passed!"

# The release gate: fast checks + every Docker-backed suite. Needs Docker, no real server.
# The suites run one after another on purpose: each one's stop.sh takes down every fixture.
check-live: check test-docker test-consumer test-cli-e2e
    @echo ""
    @echo "[+] All checks + Docker integration tests passed!"

# Opt-in: the release gate plus the real NAS and Pi. NAS tests write only to SMB2_TEST_NAS_SHARE (a scratch share).
check-live-nas: check-live test-integration
    @echo ""
    @echo "[+] All checks + Docker + real-hardware integration tests passed!"

# Run all checks including slow ones: check + msrv + audit + deny
check-all: check msrv audit deny
    @echo ""
    @echo "[+] All checks passed!"

# Auto-fix formatting and clippy warnings
fix: fmt
    @echo "[*] Running clippy --fix..."
    @cargo clippy --all-targets --fix --allow-dirty --allow-staged --quiet -- -D warnings
    @echo "[+] Fixed"

# ==============================================================================
# Utility Commands
# ==============================================================================

# Remove build artifacts
clean:
    @echo "[*] Cleaning build artifacts..."
    cargo clean
    @echo "[+] Clean complete"

# Run a single fuzz target for a short sweep (default: 5 minutes).
# Example: `just fuzz fuzz_header_parse` or `just fuzz fuzz_frame_parse 1800`.
# Requires the nightly toolchain and `cargo-fuzz` (run `cargo install cargo-fuzz`).
fuzz target duration="300":
    @if ! rustup run nightly rustc --version &> /dev/null; then \
        echo "[!] Nightly toolchain not found. Install with: rustup toolchain install nightly"; \
        exit 1; \
    fi
    @if ! command -v cargo-fuzz &> /dev/null; then \
        echo "[!] cargo-fuzz not found. Install with: cargo install cargo-fuzz"; \
        exit 1; \
    fi
    @echo "[*] Fuzzing {{target}} for {{duration}}s..."
    # cargo-fuzz looks for `fuzz/` beside the package it targets, so run from the library crate.
    cd crates/smb2 && cargo +nightly fuzz run {{target}} -- -max_total_time={{duration}} -print_final_stats=1

# Regenerate the committed seed corpus under `crates/smb2/fuzz/corpus/`.
fuzz-seeds:
    @echo "[*] Regenerating fuzz seed corpus..."
    @cargo test -p smb2 --test fuzz_seeds -- --ignored --nocapture
    @echo "[+] Seed corpus updated"

# ==============================================================================
# Release helpers
# ==============================================================================

# The library gets a full `cargo publish --dry-run`: it builds the .crate file
# and verifies it compiles from the packaged sources.
#
# The CLI only gets `cargo package --list`, because it depends on the library
# via `version = "X.Y.Z", path = "../smb2"`. `cargo publish --dry-run -p
# smb2-cli` resolves that version against crates.io, which rejects it while the
# new library version is still local. Run `just release-dry-cli` after the
# library is published.
#
# Dry-run what a release would publish
release-dry:
    @echo "[*] Dry-running the smb2 publish..."
    @cargo publish --dry-run -p smb2
    @echo ""
    @echo "[*] Files smb2-cli would publish:"
    @cargo package -p smb2-cli --list
    @echo ""
    @echo "[+] Release dry run complete"

# Only works once the library version the CLI depends on is on crates.io.
#
# Both CLI recipes set `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow`, because
# packaging resolves `smb2 = "X.Y.Z"` against crates.io, and
# `.cargo/config.toml` refuses anything younger than three days, our own library
# from a minute ago included. ❌ Don't export it more widely: it lifts the
# window for every crate. That's also why the dry run then fails if the packaged
# lockfile holds a version the committed one doesn't.
#
# Full `cargo publish --dry-run` for the CLI
release-dry-cli:
    #!/usr/bin/env bash
    set -euo pipefail
    echo "[*] Dry-running the smb2-cli publish..."
    CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo publish --dry-run -p smb2-cli
    version=$(cargo pkgid -p smb2-cli | sed 's/.*[#@]//')
    packaged="${CARGO_TARGET_DIR:-target}/package/smb2-cli-$version/Cargo.lock"
    # Without this, a lockfile that isn't there would compare as nothing new.
    if [ ! -s "$packaged" ]; then
        echo "[!] No packaged Cargo.lock at $packaged, so its versions can't be checked"
        exit 1
    fi
    versions() { awk '/^name = /{name=$3} /^version = "/{print name, $3}' "$1" | sort -u; }
    unvetted=$(comm -13 <(versions Cargo.lock) <(versions "$packaged"))
    if [ -n "$unvetted" ]; then
        echo "[!] The packaged Cargo.lock has versions the committed one doesn't:"
        echo "$unvetted"
        exit 1
    fi
    echo "[+] CLI release dry run complete"

# Irreversible. Run `just release-dry-cli` first and read what it prints. This
# runs it again, so a lockfile check that fails stops the publish.
#
# Publish the CLI to crates.io
release-publish-cli: release-dry-cli
    @echo "[*] Publishing smb2-cli..."
    @CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo publish -p smb2-cli
    @echo "[+] smb2-cli published"

# ==============================================================================
# Utility Commands (continued)
# ==============================================================================

# Install required development tools
install-tools:
    @echo "[*] Installing development tools..."
    @echo ""
    @echo "Installing cargo-audit..."
    cargo install cargo-audit
    @echo ""
    @echo "Installing cargo-deny..."
    cargo install cargo-deny
    @echo ""
    @echo "Installing cargo-udeps (requires nightly)..."
    rustup install nightly
    cargo install cargo-udeps
    @echo ""
    @echo "[+] All tools installed"
