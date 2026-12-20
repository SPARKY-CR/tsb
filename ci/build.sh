#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
echo "node: $(node --version)"
for f in src/*.js test/*.test.js test/helpers/*.js; do
  node --check "$f"
done
node --test test/*.test.js
npm run build
