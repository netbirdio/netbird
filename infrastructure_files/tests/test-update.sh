#!/bin/bash

set -eo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/../update.sh"

test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT
cases=0

fail() {
  echo "$1" >&2
  exit 1
}

pass() {
  cases=$((cases + 1))
}

# --- version_lt ---------------------------------------------------------

version_lt 0.84.1 0.85.0 || fail "version_lt: 0.84.1 should be < 0.85.0"
version_lt 0.9.0 0.10.0 || fail "version_lt: 0.9.0 should be < 0.10.0 (numeric, not lexical)"
! version_lt 0.85.0 0.84.1 || fail "version_lt: 0.85.0 should not be < 0.84.1"
! version_lt 0.84.1 0.84.1 || fail "version_lt: a version is not < itself"
pass

# --- retag --------------------------------------------------------------

[[ "$(retag netbirdio/netbird-server:latest 0.85.0)" == "netbirdio/netbird-server:0.85.0" ]] \
  || fail "retag: plain image"
[[ "$(retag registry.example:5000/team/netbird-server:0.1.0 0.85.0)" == "registry.example:5000/team/netbird-server:0.85.0" ]] \
  || fail "retag: registry with port must keep its port"
[[ "$(retag netbirdio/dashboard v2.101.0)" == "netbirdio/dashboard:v2.101.0" ]] \
  || fail "retag: untagged image gets the tag appended"
pass

# --- applicable_migrations ----------------------------------------------

MIGRATIONS=(0.85.0 0.90.0 0.95.0)
[[ "$(applicable_migrations 0.85.0 0.95.0)" == $'0.90.0\n0.95.0' ]] \
  || fail "migrations: installed < entry <= target must apply"
[[ "$(applicable_migrations "" 0.90.0)" == $'0.85.0\n0.90.0' ]] \
  || fail "migrations: unknown installed version applies every entry up to target"
[[ -z "$(applicable_migrations 0.95.0 0.96.0)" ]] \
  || fail "migrations: nothing applies when all entries predate the installed version"
[[ -z "$(applicable_migrations 0.80.0 0.84.0)" ]] \
  || fail "migrations: nothing applies when the target predates every entry"
MIGRATIONS=()
pass

# --- migration notes and steps ------------------------------------------

MIGRATIONS=(0.90.0)
migration_note_0_90_0() { echo "relay default port changed"; }
migration_step_0_90_0() { echo "step-ran" > "$test_dir/step-marker"; }
notes=$(print_migration_notes "$(applicable_migrations 0.84.1 0.90.0)")
grep -q "v0.90.0" <<< "$notes" || fail "notes: version header missing"
grep -q "relay default port changed" <<< "$notes" || fail "notes: note body missing"
[[ -z "$(print_migration_notes "$(applicable_migrations 0.90.0 0.91.0)")" ]] \
  || fail "notes: out-of-range note printed"
run_migration_steps "$(applicable_migrations 0.84.1 0.90.0)"
[[ -f "$test_dir/step-marker" ]] || fail "steps: in-range step did not run"
rm -f "$test_dir/step-marker"
run_migration_steps "$(applicable_migrations 0.90.0 0.91.0)"
[[ ! -f "$test_dir/step-marker" ]] || fail "steps: out-of-range step ran"
MIGRATIONS=()
pass

# --- render_adopted_compose ---------------------------------------------

adopted=$(render_adopted_compose <<'EOF'
services:
  traefik:
    image: traefik:v3.6.0
  dashboard:
    image: netbirdio/dashboard:latest
  netbird-server:
    image: netbirdio/netbird-server:latest
  proxy:
    image: netbirdio/reverse-proxy:latest
  crowdsec:
    image: crowdsecurity/crowdsec:v1.8.1
  postgres:
    image: postgres:17
  already:
    image: ${NETBIRD_SERVER_IMAGE:-netbirdio/netbird-server:latest}
EOF
)
grep -Fxq '    image: ${NETBIRD_SERVER_IMAGE:-netbirdio/netbird-server:latest}' <<< "$adopted" \
  || fail "adopt: server line not converted"
grep -Fxq '    image: ${TRAEFIK_IMAGE:-traefik:v3.6.0}' <<< "$adopted" \
  || fail "adopt: the deployment's own traefik pin must become the default"
grep -Fxq '    image: ${DASHBOARD_IMAGE:-netbirdio/dashboard:latest}' <<< "$adopted" \
  || fail "adopt: dashboard line not converted"
grep -Fxq '    image: ${NETBIRD_PROXY_IMAGE:-netbirdio/reverse-proxy:latest}' <<< "$adopted" \
  || fail "adopt: proxy line not converted"
grep -Fxq '    image: ${CROWDSEC_IMAGE:-crowdsecurity/crowdsec:v1.8.1}' <<< "$adopted" \
  || fail "adopt: crowdsec line not converted"
grep -Fxq '    image: postgres:17' <<< "$adopted" \
  || fail "adopt: unrelated images must stay untouched"
if grep -q 'IMAGE:-\${' <<< "$adopted"; then
  fail "adopt: an already-interpolated line was converted twice"
fi
pass

# --- write_env_pins ------------------------------------------------------

pin_dir="$test_dir/pins"
mkdir -p "$pin_dir"
(
  cd "$pin_dir"
  # Pre-existing .env: a secret and an operator-added traefik pin, both of
  # which the pin writer must leave alone.
  install -m 600 /dev/null .env
  printf 'CROWDSEC_DASHBOARD_BOUNCER_KEY=abc123\nTRAEFIK_IMAGE=traefik:v3.7.14\n' >> .env
  write_env_pins netbirdio/netbird-server:0.85.0 netbirdio/reverse-proxy:0.85.0 netbirdio/dashboard:v2.101.0 v0.85.0
  # Rewriting must upsert, not append duplicates.
  write_env_pins netbirdio/netbird-server:0.86.0 "" netbirdio/dashboard:v2.101.0 v0.86.0
)
grep -Fxq 'CROWDSEC_DASHBOARD_BOUNCER_KEY=abc123' "$pin_dir/.env" || fail "pins: bouncer key lost"
grep -Fxq 'TRAEFIK_IMAGE=traefik:v3.7.14' "$pin_dir/.env" || fail "pins: operator traefik pin lost"
grep -Fxq 'NETBIRD_SERVER_IMAGE=netbirdio/netbird-server:0.86.0' "$pin_dir/.env" || fail "pins: server pin not updated"
grep -Fxq 'NETBIRD_INSTALLED_VERSION=v0.86.0' "$pin_dir/.env" || fail "pins: installed version not updated"
[[ "$(grep -c '^NETBIRD_SERVER_IMAGE=' "$pin_dir/.env")" == 1 ]] || fail "pins: duplicate server pin"
grep -q '^NETBIRD_PROXY_IMAGE=' "$pin_dir/.env" && fail "pins: empty proxy pin must not be written"
mode=$(stat -c '%a' "$pin_dir/.env" 2>/dev/null || stat -f '%OLp' "$pin_dir/.env")
[[ "$mode" == "600" ]] || fail "pins: .env mode is $mode, expected 600"
pass

# --- current_component_image and upsert_env ------------------------------

dep_dir="$test_dir/deps"
mkdir -p "$dep_dir"
(
  cd "$dep_dir"
  cat > docker-compose.yml <<'EOF'
services:
  traefik:
    image: traefik:v3.6.0
  crowdsec:
    image: ${CROWDSEC_IMAGE:-crowdsecurity/crowdsec:v1.7.0}
EOF
  [[ "$(current_component_image TRAEFIK_IMAGE traefik)" == "traefik:v3.6.0" ]] \
    || fail "component image: literal compose line not detected"
  [[ "$(current_component_image CROWDSEC_IMAGE crowdsecurity/crowdsec)" == "crowdsecurity/crowdsec:v1.7.0" ]] \
    || fail "component image: interpolated compose default not detected"
  install -m 600 /dev/null .env
  echo 'TRAEFIK_IMAGE=traefik:v3.7.0' >> .env
  [[ "$(current_component_image TRAEFIK_IMAGE traefik)" == "traefik:v3.7.0" ]] \
    || fail "component image: .env pin must win over the compose default"
  upsert_env TRAEFIK_IMAGE traefik:v3.7.18
  upsert_env TRAEFIK_IMAGE traefik:v3.7.19
  [[ "$(grep -c '^TRAEFIK_IMAGE=' .env)" == 1 ]] || fail "upsert: duplicate key"
  grep -Fxq 'TRAEFIK_IMAGE=traefik:v3.7.19' .env || fail "upsert: last value must win"
)
pass

# --- check_traefik_image --------------------------------------------------

(TRAEFIK_IMAGE=traefik:v3.7.18 && check_traefik_image) 2>/dev/null \
  || fail "traefik floor: the default pin must pass"
if (TRAEFIK_IMAGE=traefik:v3.0.0 && check_traefik_image) 2>/dev/null; then
  fail "traefik floor: a TRAEFIK_IMAGE below the CVE floor must be rejected"
fi
if (TRAEFIK_IMAGE=traefik:latest && check_traefik_image) 2>/dev/null; then
  fail "traefik floor: an unverifiable tag must be rejected"
fi
if (TRAEFIK_IMAGE="traefik:v3.7.18@sha256:$(printf '%064d' 0)" && check_traefik_image) 2>/dev/null; then
  fail "traefik floor: a digest reference must be rejected"
fi
pass

# --- env_get -------------------------------------------------------------

(
  cd "$pin_dir"
  [[ "$(env_get NETBIRD_SERVER_IMAGE fallback)" == "netbirdio/netbird-server:0.86.0" ]] \
    || fail "env_get: existing key must come from .env"
  [[ "$(env_get MISSING_KEY fallback)" == "fallback" ]] \
    || fail "env_get: missing key must fall back to the default"
)
pass

echo "Passed $cases updater test groups."
