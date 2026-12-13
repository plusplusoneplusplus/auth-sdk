#!/usr/bin/env bash
# The CI gate for this crate: formatting, clippy, tests with and without the
# CLI, the N-API bindings' Rust tests, and the isolated OS credential store
# fixture. The bindings' Node tests run in scripts/ci-node.sh. Run it from the repo root.
set -euo pipefail

# Git Bash puts its own MSYS perl first on Windows, and vendored OpenSSL's
# Configure cannot run under it. Prefer Strawberry Perl, as pwsh would.
if [ "${RUNNER_OS:-}" = Windows ] && [ -x /c/Strawberry/perl/bin/perl.exe ]; then
    export PATH="/c/Strawberry/perl/bin:$PATH"
fi

step() { echo "::endgroup::"; echo "::group::$*"; }
echo "::group::Check formatting"
cargo fmt --all -- --check

step "Spec coverage"
scripts/spec-coverage.sh

step "Lint"
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --no-default-features --all-targets -- -D warnings
cargo clippy --locked -p auth-node --all-targets -- -D warnings
cargo clippy --locked -p auth-core --all-targets -- -D warnings

step "Tests, with and without the CLI"
cargo test --locked
cargo test --locked -p auth-core
cargo test --locked --no-default-features

step "N-API binding tests (Rust)"
# A napi crate's test binary has no Node to link against; dyn-symbols loads
# the napi_* symbols at run time instead.
cargo test --locked -p auth-node --features napi/dyn-symbols

step "Isolated OS credential store"
if [ "${RUNNER_OS:-}" = Linux ]; then
    sudo apt-get update -qq
    sudo apt-get install -y --no-install-recommends dbus gnome-keyring
    fixture="$(mktemp -d)"
    mkdir -p "$fixture/data" "$fixture/config" "$fixture/runtime"
    chmod 700 "$fixture/runtime"
    XDG_DATA_HOME="$fixture/data" XDG_CONFIG_HOME="$fixture/config" XDG_RUNTIME_DIR="$fixture/runtime" \
        dbus-run-session -- bash -c '
          printf "%s" "synthetic-fixture-password" | gnome-keyring-daemon --unlock --components=secrets
          cargo test --locked isolated_os_store_fixture -- --ignored
        '
else
    cargo test --locked isolated_os_store_fixture -- --ignored
fi
echo "::endgroup::"
