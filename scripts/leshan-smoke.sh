#!/usr/bin/env bash
# Smoke-test slim2m against Eclipse Leshan — the first tier that is a *real* LwM2M server.
#
# Not a CI job: it needs a JVM and a ~20 MB download. See ARCHITECTURE.md §2.3 and
# CONFORMANCE.md §10 for where this sits among the validation tiers.
#
#   ./scripts/leshan-smoke.sh              # download if needed, run server + client
#   ./scripts/leshan-smoke.sh --server-only   # leave the server up to poke at by hand
set -euo pipefail

cd "$(dirname "$0")/.."
JAR="${LESHAN_JAR:-target/leshan-demo-server.jar}"
URL="https://download.eclipse.org/leshan/2.x/lastSuccessfulBuild/artifact/leshan-demo-server.jar"
ENDPOINT="${ENDPOINT:-urn:slim2m:smoke}"

command -v java >/dev/null || { echo "need a JVM on PATH"; exit 1; }

if [ ! -f "$JAR" ]; then
  echo "downloading Leshan demo server to $JAR"
  mkdir -p "$(dirname "$JAR")"
  curl -fL --progress-bar "$URL" -o "$JAR"
fi

echo "starting Leshan (web UI on http://localhost:8080, CoAP on :5683)"
java -jar "$JAR" >target/leshan.log 2>&1 &
LESHAN=$!
trap 'kill $LESHAN 2>/dev/null || true' EXIT

# Wait for the CoAP port rather than sleeping a guessed interval.
for _ in $(seq 1 60); do
  if nc -z -u localhost 5683 2>/dev/null || grep -q "started" target/leshan.log 2>/dev/null; then break; fi
  sleep 1
done

if [ "${1:-}" = "--server-only" ]; then
  echo "Leshan is up. Run the client yourself:"
  echo "    cargo run -p slim2m-cli -- --server coap://localhost:5683 --endpoint $ENDPOINT"
  echo "Then open http://localhost:8080 and look for $ENDPOINT. Ctrl-C here to stop Leshan."
  wait $LESHAN
fi

cargo build -p slim2m-cli
echo
echo "registering as $ENDPOINT — open http://localhost:8080 to watch"
./target/debug/slim2m --server coap://localhost:5683 --endpoint "$ENDPOINT" --once </dev/null
echo
echo "If that printed 'registered', the client and a real LwM2M server agree on the wire"
echo "format. Re-run with --server-only to browse /3 and establish an observation by hand."
