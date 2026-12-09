#!/usr/bin/env bash
# Measures coverage per crate: every crate must cover its own code with its
# own tests. Code of other workspace crates is excluded from each report, so
# a crate cannot rely on tests elsewhere.
#
# Usage: scripts/coverage.sh [output directory]
set -euo pipefail

out="${1:-target/coverage}"
mkdir -p "$out"
here="$(dirname "$0")"

mapfile -t crates < <(cargo metadata --no-deps --format-version 1 | jq -r '.packages[].name' | tr -d '\r')
status=0
for crate in "${crates[@]}"; do
    others="$(printf '%s\n' "${crates[@]}" | grep -vx "$crate" | paste -sd'|' || true)"
    ignore="crates[/\\\\](${others:-^$})[/\\\\]"
    echo "== $crate"
    cargo +nightly llvm-cov --package "$crate" --all-features --branch \
        --ignore-filename-regex "$ignore" \
        --json --summary-only --output-path "$out/$crate.json"
    cargo +nightly llvm-cov report --branch --text \
        --ignore-filename-regex "$ignore" \
        --output-path "$out/$crate.txt"
    if ! "$here/check-coverage.sh" "$out/$crate.json"; then
        status=1
        # Show what is missing, so that a failure in CI needs no download.
        grep -nE '^ *[0-9]+\| +0\||\^0' -B1 "$out/$crate.txt" | head -60 || true
    fi
done
exit "$status"
