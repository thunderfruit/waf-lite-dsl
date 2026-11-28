#!/bin/bash
# Fails if the committed lexers/parsers differ from what spec/ generates, or if CUP reports a conflict.
# Run it after any change in spec/ (together with ./mvnw verify).
cd "$(dirname "$0")/.." || exit 1
snap=$(mktemp -d)
cp -r src/main/java "$snap/java"
./generar.sh > "$snap/log" 2>&1 || { cat "$snap/log"; echo "generar.sh failed (CUP conflict?)"; exit 1; }
if diff -r "$snap/java" src/main/java > /dev/null; then
  echo "generated code matches spec/"
else
  rm -rf src/main/java && cp -r "$snap/java" src/main/java  # restore: report only, change nothing
  echo "generated code is out of date: run ./generar.sh and commit"
  exit 1
fi
