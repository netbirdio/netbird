#!/usr/bin/env bash
# Verifies whether NetBird's gRPC clients honor HTTP_PROXY/HTTPS_PROXY.
# The client container sits on an internal network whose only exit is squid.
set -euo pipefail
cd "$(dirname "$0")"

ARCH=$(docker version --format '{{.Server.Arch}}')
mkdir -p bin certs logs
chmod 777 certs logs
: > logs/access.log

echo "== building linux/${ARCH} binaries"
export GOOS=linux GOARCH="${ARCH}" CGO_ENABLED=0
go build -o bin/grpc-server ./server
go build -o bin/probe ./probe
go build -o bin/netbird ../client
unset GOOS GOARCH CGO_ENABLED

cleanup() { docker compose --profile client down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker compose up -d server squid
sleep 2

echo
echo "== sanity: client cannot resolve or reach server directly"
docker compose run --rm client sh -c 'nslookup server 2>&1 | tail -2; nc -w 3 -z server 50051 && echo "DIRECT REACHABLE (lab broken)" || echo "direct: unreachable (expected)"'

echo
echo "== probe as root (NET_ADMIN)"
docker compose run --rm client /lab/probe

echo
echo "== probe as uid 1000 (non-root path in client/grpc/dialer_generic.go)"
docker compose run --rm --user 1000:1000 client /lab/probe

echo
echo "== real binary: netbird up --foreground-mode --management-url https://server:50052"
docker compose run --rm client sh -c '
  timeout 25 /lab/netbird up -F --config /tmp/nb.json \
    --management-url https://server:50052 \
    --setup-key 00000000-0000-0000-0000-000000000000 \
    --log-file console --log-level debug 2>&1 \
  | grep -iE "server:50052|lookup server|no such host|Unimplemented|unknown service|deadline|proxy" \
  | head -15' || true

echo
echo "== squid access log (every CONNECT that went through the proxy)"
cat logs/access.log || true

echo
echo "== gRPC server log (RPCs that actually arrived)"
docker compose logs --no-log-prefix server | grep RPC || echo "(none)"
