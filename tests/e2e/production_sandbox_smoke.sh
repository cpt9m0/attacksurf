#!/usr/bin/env bash
# Exercise compose.prod.yaml with loopback-local analyzers and disposable CI data only.
set -euo pipefail
[ "${CI:-}" = true ] && [ -n "${RUNNER_TEMP:-}" ] || exit 2
[ ! -e deploy/attacksurf.env ] && [ ! -L deploy/attacksurf.env ] || exit 2
root=/var/lib/attacksurf/sandbox-staging
[ ! -e "$root" ] && [ ! -L "$root" ] || exit 2
work=$(mktemp -d "$RUNNER_TEMP/production-sandbox.XXXXXXXX")
export SECRETS_DIR=$work
export SANDBOX_DOCKER_GID
SANDBOX_DOCKER_GID=$(stat -Lc '%g' /var/run/docker.sock)
compose() { docker compose -p attacksurf-sandbox-ci -f compose.prod.yaml -f "$work/override.yaml" "$@"; }
cleanup() {
  local status=$?
  if (( status != 0 )); then compose ps -a; compose logs --tail=80; fi
  compose down -v
}

sudo install -d -m 0755 -o 10001 -g 10001 "$root"
for service in postgres redis; do
  openssl rand -hex 32 > "$work/${service}_password"
  sudo chown 0:10001 "$work/${service}_password"
  sudo chmod 0640 "$work/${service}_password"
done
{
  printf 'SECRET_KEY=%s\n' "$(openssl rand -hex 32)"
  printf 'APP_ENCRYPTION_KEY=%s\n' "$(openssl rand -base64 32 | tr '+/' '-_')"
} > deploy/attacksurf.env
# The PR build cannot push to GHCR. Use exactly the same local analyzer Dockerfiles; the
# analyzer-lock check separately compares the real multi-arch output to the committed pins.
jq -n --arg gitleaks "$SANDBOX_GITLEAKS_IMAGE" --arg native "$SANDBOX_BINARY_NATIVE_IMAGE" \
  --arg osv "$SANDBOX_OSV_SCANNER_IMAGE" \
  '{gitleaks: $gitleaks, "binary-native": $native, "osv-scanner": $osv}' > "$work/lock.json"
cat > "$work/override.yaml" <<EOF
services:
  sandbox-proxy:
    volumes: ["$work/lock.json:/app/sandbox-images.lock:ro"]
  sandbox-launcher:
    volumes: ["$work/lock.json:/app/sandbox-images.lock:ro"]
EOF
trap cleanup EXIT
compose build web
compose run --rm -T migrate
compose up -d --wait --wait-timeout 120 web worker-passive worker-analysis
proxy_ip=$(docker inspect "$(compose ps -q sandbox-proxy)" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')
compose exec -T worker-analysis python - "$proxy_ip" <<'PY'
import socket
import sys
import urllib.request

with urllib.request.urlopen('http://sandbox-launcher:8791/healthz', timeout=2) as response:
    assert response.status == 200
assert sys.argv[1], 'missing proxy IP'
for host in ('sandbox-proxy', sys.argv[1]):
    try:
        connection = socket.create_connection((host, 8790), timeout=2)
    except OSError:
        continue
    connection.close()
    raise AssertionError('analysis worker can connect directly to the sandbox proxy')
PY
compose run --rm -T --no-deps web python - < tests/e2e/production_sandbox_smoke.py
