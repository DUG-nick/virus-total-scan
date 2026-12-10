#!/usr/bin/env bash
# Writes the licence notices of all dependencies, which the installers ship,
# to target/about/THIRD-PARTY-LICENSES.txt.
set -euo pipefail
mkdir -p target/about
cargo about generate --fail packaging/about.hbs -o target/about/THIRD-PARTY-LICENSES.txt
