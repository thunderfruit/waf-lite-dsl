#!/usr/bin/env bash
# Starts the local web interface (RF-10b) and opens it in the browser. Ctrl+C stops the server.
# Usage: scripts/serve.sh [port]        (default 8787; NO_BROWSER=1 skips opening the browser)
# The server only listens on 127.0.0.1 (ADR-07). It must run from the project folder: it reads data/, results/ and ui/.
set -euo pipefail
cd "$(dirname "$0")/.."
PORT=${1:-8787}
URL="http://127.0.0.1:$PORT/"

if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
  echo "error: port $PORT is already in use; try: scripts/serve.sh $((PORT + 1))" >&2
  exit 1
fi

./mvnw -B -q compile
java -cp "target/classes:lib/java_cup-runtime.jar" waflite.Main --serve --port "$PORT" &
SERVER=$!
trap 'kill "$SERVER" 2>/dev/null' EXIT INT TERM

for _ in $(seq 1 50); do
  curl -s -o /dev/null "$URL" && break
  kill -0 "$SERVER" 2>/dev/null || { echo "error: the server did not start" >&2; exit 1; }
  sleep 0.2
done

echo "WAF-Lite web interface: $URL (Ctrl+C to stop)"
if [ -z "${NO_BROWSER:-}" ]; then
  if command -v brave-browser >/dev/null; then brave-browser "$URL" >/dev/null 2>&1 &
  elif command -v xdg-open >/dev/null; then xdg-open "$URL" >/dev/null 2>&1 &
  fi
fi
wait "$SERVER"
