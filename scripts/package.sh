#!/usr/bin/env bash
# Builds the delivery files: a clean source zip of a git ref (tracked files only: no datasets, results or local docs)
# and the runnable jar.  Usage: scripts/package.sh [ref]   (default: v1.0)   Output: dist/
set -euo pipefail
cd "$(dirname "$0")/.."
REF=${1:-v1.0}
mkdir -p dist
git archive --format=zip --prefix=waf-lite/ "$REF" -o "dist/waf-lite-source-$REF.zip"
./mvnw -B -q clean package -DskipTests
cp target/waf-lite-*.jar dist/
echo "dist/:"; ls -1 dist
