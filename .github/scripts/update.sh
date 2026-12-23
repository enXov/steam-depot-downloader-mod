#!/usr/bin/env bash
set -euo pipefail

# ─── steam-depot-downloader-mod — Update Dependencies ─────────────────────────
# Updates all Rust dependencies to their latest versions, including major
# version bumps (`cargo upgrade --incompatible` updates Cargo.toml constraints,
# `cargo update` refreshes Cargo.lock to match).
# Then verifies formatting, Clippy lints (`-D warnings`), the full test suite
# (unit tests + doctests), and the live Steam CDN integration tests.
#
# Exits non-zero on any failure so CI stops before publishing and notifies the
# repository owner.
#
# Usage (local):
#   ./.github/scripts/update.sh
# ─────────────────────────────────────────────────────────────────────────────

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

echo "╭──────────────────────────────────────────╮"
echo "│  Updating crate dependencies             │"
echo "╰──────────────────────────────────────────╯"
echo ""

if ! cargo upgrade --version >/dev/null 2>&1; then
  echo "error: 'cargo-upgrade' is not installed. Run: cargo install cargo-edit" >&2
  exit 1
fi

# `cargo upgrade --incompatible` bumps Cargo.toml version constraints to the
# latest available (including major versions). `cargo update` refreshes Cargo.lock.
echo "→ Upgrading Rust crates..."
cargo upgrade --incompatible
cargo update
echo "  ✓ crates upgraded"
echo ""

echo "→ Verifying Rust formatting..."
cargo fmt --check
echo "  ✓ cargo fmt passes"
echo ""

echo "→ Verifying Rust lints..."
cargo clippy --all-targets -- -D warnings
echo "  ✓ cargo clippy passes"
echo ""

echo "→ Running Rust tests..."
cargo test
echo "  ✓ cargo test passes"
echo ""

echo "→ Running live Steam CDN tests..."
cargo test --test live_download -- --ignored
echo "  ✓ live Steam CDN tests pass"
echo ""

echo "╭──────────────────────────────────────────╮"
echo "│  All dependencies updated and verified!  │"
echo "╰──────────────────────────────────────────╯"
