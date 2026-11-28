#!/usr/bin/env bash
# Evaluation runner (RF-11, RNF-06): runs the four detectors of experiment E1 and writes a CSV.
#
# Default: the synthetic corpus in data/samples/eval (see scripts/gen-synthetic-corpus.py).
# CSIC 2010 (after you download it, see data/datasets/README.md):
#   scripts/run-eval.sh --benign data/datasets/csic2010/normalTrafficTest.txt \
#       --attacks data/datasets/csic2010/anomalousTrafficTest.txt --out results/e1_csic2010.csv
#   (CSIC has no attack types, so the CSV only has the "all" rows.)
# Throughput (E3): java -cp "$CP" waflite.Main --bench 1000000 --rules data/rules/default.rules
#
# The corpus is read as inert text and never sent to a server or executed.
set -euo pipefail
cd "$(dirname "$0")/.."

RULES=data/rules/default.rules
BENIGN=data/samples/eval/benign.txt
ATTACKS=data/samples/eval/attacks.txt
LABELS=data/samples/eval/attacks.labels
OUT=results/e1.csv
LEARN=
while [ $# -gt 0 ]; do
  case "$1" in
    --rules) RULES=$2; shift 2 ;;
    --benign) BENIGN=$2; LABELS=; shift 2 ;;
    --attacks) ATTACKS=$2; LABELS=; shift 2 ;;
    --labels) LABELS=$2; shift 2 ;;
    --learn) LEARN=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done

./mvnw -B -q package -DskipTests
CUP_JAR=lib/java_cup-runtime.jar
mkdir -p "$(dirname "$OUT")"
java -cp "target/classes:$CUP_JAR" waflite.Main --eval --rules "$RULES" --benign "$BENIGN" --attacks "$ATTACKS" \
  ${LABELS:+--labels "$LABELS"} ${LEARN:+--learn "$LEARN"} --out "$OUT" --no-timing
