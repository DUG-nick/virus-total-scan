#!/usr/bin/env bash
# Fails unless line, region and branch coverage are all 100 %.
# Usage: scripts/check-coverage.sh <cargo-llvm-cov summary JSON>
set -euo pipefail

summary="${1:?usage: $0 <coverage-summary.json>}"
status=0

for kind in lines regions branches; do
    read -r count covered < <(jq -r ".data[0].totals.${kind} | \"\(.count) \(.covered)\"" "$summary" | tr -d '\r')
    if [[ "$count" -ne "$covered" ]]; then
        echo "::error::${kind} coverage: ${covered}/${count}"
        status=1
    else
        echo "${kind} coverage: ${covered}/${count}"
    fi
done

exit "$status"
