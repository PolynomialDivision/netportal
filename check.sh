#!/usr/bin/env bash
# Everything a change must pass: formatting, clippy (warnings are errors), all tests, the
# dashboard scripts' tests (tests/js/) when Node is installed, and the supply-chain checks
# cargo-deny (licenses, bans, advisories, sources: deny.toml) and cargo-audit (RustSec
# advisories: .cargo/audit.toml) when they are installed
# (cargo install --locked cargo-deny cargo-audit).
#
#   ./check.sh            the database tests run against $NETPORTAL_TEST_DATABASE_URL, or a
#                         throwaway PostgreSQL started here (Docker) and removed afterwards
#   ./check.sh --no-db    without the database tests (they skip with a message)
set -euo pipefail
cd "$(dirname "$0")"

cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings

if [ "${1:-}" = "--no-db" ]; then
    unset NETPORTAL_TEST_DATABASE_URL
elif [ -z "${NETPORTAL_TEST_DATABASE_URL:-}" ]; then
    if started="$(tools/test-db.sh)"; then
        eval "$started"
        trap 'tools/test-db.sh stop "$NETPORTAL_TEST_DB_CONTAINER"' EXIT
    else
        echo "note: no throwaway PostgreSQL (Docker missing?): the database tests are skipped" >&2
    fi
fi

# GÉANT CAT's schema for the eap-config tests (crates/netportal-pki/tests; they skip without it)
xsd=target/eap-metadata.xsd
if [ ! -s "$xsd" ]; then
    mkdir -p target
    curl -fsSL --max-time 30 -o "$xsd.part" \
        https://raw.githubusercontent.com/GEANT/CAT/master/devices/eap_config/eap-metadata.xsd \
        && mv "$xsd.part" "$xsd" \
        || { rm -f "$xsd.part"; echo "note: eap-metadata.xsd not downloaded: the eap-config schema check is skipped" >&2; }
fi

cargo test --workspace

# the dashboard scripts, cross-checked against the Rust side: its oracles are built here and
# named, so that one that does not answer fails the tests instead of skipping the cross-checks
if command -v node >/dev/null; then
    cargo build -p netportal-web --example format_oracle -p netportal-telemetry --example js_oracle
    NETPORTAL_WEB_JS_ORACLE="$PWD/target/debug/examples/format_oracle" \
        NETPORTAL_JS_ORACLE="$PWD/target/debug/examples/js_oracle" \
        node --test tests/js/
else
    echo "note: node is not installed: the dashboard scripts' tests (tests/js/) are skipped" >&2
fi

if cargo deny --version >/dev/null 2>&1; then
    cargo deny check
else
    echo "note: cargo-deny is not installed (cargo install --locked cargo-deny): licenses, bans, advisories and sources not checked" >&2
fi

if cargo audit --version >/dev/null 2>&1; then
    cargo audit --deny warnings
else
    echo "note: cargo-audit is not installed (cargo install --locked cargo-audit): RustSec advisories not checked" >&2
fi
