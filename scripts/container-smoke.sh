#!/bin/sh
# Container smoke test (v1.4 tooling): boot the built image and exercise the
# three operator endpoints a load balancer / dashboard depends on.
#
# Usage: scripts/container-smoke.sh [image] [host-port]
# Defaults: cachette:local and 18080. Requires docker + curl.
set -eu

image="${1:-cachette:local}"
port="${2:-18080}"
work="$(mktemp -d)"
container="cachette-smoke-$$"

cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT INT TERM

# The baked example config uses the demo secret; override it so the boot
# guard is genuinely exercised and nothing depends on the shipped value.
mkdir -p "$work/state"
printf '%s\n' \
  '[server]' \
  "listen = \"0.0.0.0:8080\"" \
  'data_path = "/var/lib/cachette/state/state"' \
  '' \
  '[storage.fs]' \
  'path = "/var/lib/cachette/data"' \
  'min_free = "1MiB"' \
  '' \
  '[auth]' \
  'mode = "bearer"' \
  'secret = "smoke-secret-0123456789abcdef"' \
  > "$work/cachette.toml"

docker run -d --name "$container" \
  -p "127.0.0.1:${port}:8080" \
  -v "$work:/config:ro" \
  -v "$work/state:/var/lib/cachette" \
  -e CACHETTE__SERVER__LISTEN="0.0.0.0:8080" \
  "$image" --config /config/cachette.toml >/dev/null

base="http://127.0.0.1:${port}"
ready=0
i=0
while [ "$i" -lt 60 ]; do
  if curl -fsS -o /dev/null "$base/health" 2>/dev/null; then
    ready=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  echo "container never became healthy" >&2
  docker logs "$container" >&2 || true
  exit 1
fi

check_status() {
  path="$1"
  want="$2"
  got="$(curl -sS -o "$work/body" -w '%{http_code}' "$base$path")"
  if [ "$got" != "$want" ]; then
    echo "$path: expected $want, got $got: $(cat "$work/body")" >&2
    exit 1
  fi
  echo "$path: $got"
}

check_status /health 200
check_status /readyz 200
check_status /metrics 200

curl -fsS "$base/metrics" > "$work/metrics"
for name in cachette_requests_total cachette_build_info cachette_bytes_in; do
  if ! grep -q "$name" "$work/metrics"; then
    echo "/metrics is missing $name" >&2
    exit 1
  fi
done
echo "container smoke passed"
