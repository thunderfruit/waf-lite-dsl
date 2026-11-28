#!/usr/bin/env bash
# Sensitivity to training size: learns from the first N requests of normalTrafficTraining.txt and evaluates on CSIC 2010.
# Usage: scripts/train-size.sh RULES_FILE  (prints N, false positives, FPR and TPR of rules_plus_grammar, all types)
set -euo pipefail
cd "$(dirname "$0")/.."
D=data/datasets/csic2010
T=$(mktemp -d)
python3 - "$D/normalTrafficTraining.txt" "$T" <<'PY'
import re, sys
t = open(sys.argv[1], encoding='latin-1').read()
parts = re.split(r'\n(?=(?:GET|POST|PUT|HEAD|OPTIONS|DELETE) http)', t)
for n in (50, 200, 1000, 5000, 10000, len(parts)):
    open(f'{sys.argv[2]}/train{n}.txt', 'w', encoding='latin-1').write('\n'.join(parts[:n]) + '\n')
PY
for f in "$T"/train*.txt; do
  n=$(basename "$f" .txt); n=${n#train}
  java -cp "target/classes:lib/java_cup-runtime.jar" waflite.Main --eval --rules "$1" --benign $D/normalTrafficTest.txt \
    --attacks $D/anomalousTrafficTest.txt --labels $D/attacks.labels --learn "$f" --out "$T/out.csv" --no-timing > /dev/null
  grep '^rules_plus_grammar,all' "$T/out.csv" | awk -F, -v n="$n" '{printf "N=%s FP=%s FPR=%.2f%% TPR=%.1f%%\n", n, $4, $8*100, $7*100}'
done
