#!/bin/bash
#
# NetBird self-hosted updater.
#
# Published as a release artifact next to getting-started.sh and run the same
# way, piped from the release, so update logic and migration notes always come
# from the release being installed - never from a stale local copy.
#
# Run it from the installation directory (next to docker-compose.yml):
#   curl -fsSL https://github.com/netbirdio/netbird/releases/latest/download/update.sh | bash
#
# To target a specific release, fetch that release's updater so its migration
# steps match the version being installed:
#   curl -fsSL https://github.com/netbirdio/netbird/releases/download/v0.90.0/update.sh | bash -s -- --version v0.90.0
#
# The deployment runs entirely in containers, so an update is: rewrite the
# image pins in .env, pull the new images, recreate the containers, and verify
# the server comes back up. On a failed health check the previous .env is
# restored and the previous images are started again.

set -euo pipefail

# >>> versions.env
# Default container images for self-hosted NetBird deployments.
# Canonical copy: infrastructure_files/versions.env. Each installer script
# embeds this block verbatim so published scripts stay single-file; edit
# versions.env and run sync-versions.sh to refresh the embedded copies.
# Every value can be overridden from the environment.
DASHBOARD_IMAGE=${DASHBOARD_IMAGE:-netbirdio/dashboard:latest}
NETBIRD_SERVER_IMAGE=${NETBIRD_SERVER_IMAGE:-netbirdio/netbird-server:latest}
NETBIRD_PROXY_IMAGE=${NETBIRD_PROXY_IMAGE:-netbirdio/reverse-proxy:latest}
TRAEFIK_IMAGE=${TRAEFIK_IMAGE:-traefik:v3.7.18}
CROWDSEC_IMAGE=${CROWDSEC_IMAGE:-crowdsecurity/crowdsec:v1.8.1}

# Enterprise images
NETBIRD_SERVER_CLOUD_IMAGE=${NETBIRD_SERVER_CLOUD_IMAGE:-ghcr.io/netbirdio/netbird-server-cloud:latest}
NETBIRD_FLOW_ENRICHER_IMAGE=${NETBIRD_FLOW_ENRICHER_IMAGE:-ghcr.io/netbirdio/flow-enricher-cloud:latest}
NETBIRD_FLOW_RECEIVER_IMAGE=${NETBIRD_FLOW_RECEIVER_IMAGE:-ghcr.io/netbirdio/flow-receiver-cloud:latest}
# <<< versions.env

NETBIRD_REPO="netbirdio/netbird"
DASHBOARD_REPO="netbirdio/dashboard"

############################################
# Migrations
############################################
# One entry per release that needs operator attention or an extra step during
# the update. For an update, every entry with installed < entry <= target
# applies, oldest first, so updates that skip releases still pick each one up.
# When the installed version is unknown (a deployment that predates pinning),
# every entry up to the target applies. An entry must therefore be safe to run
# against any older install.
#
# For an entry X.Y.Z, define either or both of:
#   migration_note_X_Y_Z()  - printed before the confirmation prompt
#   migration_step_X_Y_Z()  - run after the pins are written, before the stack
#                             is recreated
#
MIGRATIONS=(
  0.72.0
)

# v0.72 (Private Services and Bring Your Own Proxy) introduced the
# reverseProxy section in config.yaml; deployments generated before it lack
# the setting.
migration_note_0_72_0() {
  cat <<'EOF'
Deployments installed before v0.72 are missing the
reverseProxy.trustedPeers setting in config.yaml. Up to v0.79 the server
records the reverse proxy's address instead of the real client IP for each
peer connection; from v0.80 (netbird#7589) it instead accepts forwarded
client-IP headers from any source and logs a spoofing warning at startup.
Edit config.yaml and pin both reverseProxy.trustedHTTPProxies and
reverseProxy.trustedPeers to the address your reverse proxy connects to
Management from, in CIDR notation (/32 for a single IPv4 address) - for the
bundled Traefik that is its static container address. See
https://docs.netbird.io/selfhosted/maintenance/upgrade#migration-notes
EOF
}

############################################
# Helpers
############################################

die() {
  echo "$1" > /dev/stderr
  exit 1
}

# The env override is the authoritative signal and the /dev/tty probe is the
# fallback; /dev/tty is a world-rw device node even with no terminal, so only
# opening it proves a terminal exists.
tty_available() {
  [[ "${NETBIRD_NON_INTERACTIVE:-}" == "true" ]] && return 1
  { true < /dev/tty; } 2> /dev/null
}

check_docker_compose() {
  if docker compose version &> /dev/null; then
    echo "docker compose"
    return
  fi
  if command -v docker-compose &> /dev/null && docker-compose version &> /dev/null; then
    echo "docker-compose"
    return
  fi
  die "Docker Compose is not installed or not in PATH. Please follow the steps from the official guide: https://docs.docker.com/compose/install/"
}

# env_get KEY [DEFAULT] prints KEY's value from .env, or DEFAULT if unset.
env_get() {
  local value=""
  if [[ -f .env ]]; then
    value=$(sed -n "s/^$1=//p" .env | tail -n 1)
  fi
  echo "${value:-${2:-}}"
}

# Resolve the latest release tag of a GitHub repository, e.g. v0.84.1. Prints
# nothing when the API is unreachable or the tag is unexpected. GITHUB_TOKEN is
# honored to avoid unauthenticated rate limits in automation.
resolve_latest_release_tag() {
  local repo="$1" tag
  local url="https://api.github.com/repos/$repo/releases/latest"
  if [[ -n "${GITHUB_TOKEN:-}" ]]; then
    tag=$(curl -fsSL --proto '=https' --max-time 10 -H "Authorization: Bearer $GITHUB_TOKEN" "$url" 2> /dev/null | jq -r '.tag_name // empty') || return 0
  else
    tag=$(curl -fsSL --proto '=https' --max-time 10 "$url" 2> /dev/null | jq -r '.tag_name // empty') || return 0
  fi
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 0
  echo "$tag"
}

# version_lt A B: true when version A sorts strictly before B (no v prefixes).
version_lt() {
  local a="$1" b="$2"
  [[ "$a" != "$b" ]] && [[ "$(printf '%s\n%s\n' "$a" "$b" | sort -V | head -n 1)" == "$a" ]]
}

# Only parseable versions can guarantee that aliasHeadersStrategy and its
# CVE-2026-88004 fix (v3.7.13) are available in the Traefik pin this updater
# may offer. A TRAEFIK_IMAGE override below that floor is rejected outright.
check_traefik_image() {
  local image="${TRAEFIK_IMAGE##*/}" major minor patch

  # A version tag cannot establish which release a digest points to.
  if [[ "$TRAEFIK_IMAGE" == *@* ||
    ! "$image" =~ ^[^:@]+:v?([0-9]+)(\.([0-9]+)(\.([0-9]+))?)?$ ]]; then
    echo "Cannot verify TRAEFIK_IMAGE=$TRAEFIK_IMAGE." >&2
    echo "Use a numeric Traefik version tag (v3.7.13 or newer) without a digest." >&2
    return 1
  fi
  major=$((10#${BASH_REMATCH[1]}))
  minor=$((10#${BASH_REMATCH[3]:-0}))
  patch=$((10#${BASH_REMATCH[5]:-0}))
  if (( major < 3 || (major == 3 && minor < 7) || (major == 3 && minor == 7 && patch < 13) )); then
    echo "TRAEFIK_IMAGE=$TRAEFIK_IMAGE is incompatible with this configuration." >&2
    echo "Use Traefik v3.7.13 or newer for aliasHeadersStrategy and its header-sanitization fix." >&2
    return 1
  fi
  return 0
}

# Replace an image reference's tag, keeping the repository part (including
# registries with ports) intact. An untagged reference gets the tag appended.
retag() {
  local image="$1" tag="$2" name="${1##*/}"
  if [[ "$name" == *:* ]]; then
    echo "${image%:*}:$tag"
  else
    echo "$image:$tag"
  fi
}

# Prints the MIGRATIONS entries with installed < entry <= target, oldest
# first. An empty installed version means unknown, so every entry up to the
# target applies.
applicable_migrations() {
  local installed="$1" target="$2" m
  [[ ${#MIGRATIONS[@]} -eq 0 ]] && return 0
  for m in "${MIGRATIONS[@]}"; do
    if [[ -n "$installed" ]] && ! version_lt "$installed" "$m"; then
      continue
    fi
    if version_lt "$target" "$m"; then
      continue
    fi
    echo "$m"
  done
}

print_migration_notes() {
  local versions="$1" m fn printed=""
  while read -r m; do
    [[ -n "$m" ]] || continue
    fn="migration_note_${m//./_}"
    declare -F "$fn" > /dev/null || continue
    if [[ -z "$printed" ]]; then
      echo ""
      echo "  Migration notes for this update:"
      printed=yes
    fi
    echo "   - v$m:"
    "$fn" | sed 's/^/       /'
  done <<< "$versions"
}

run_migration_steps() {
  local versions="$1" m fn
  while read -r m; do
    [[ -n "$m" ]] || continue
    fn="migration_step_${m//./_}"
    declare -F "$fn" > /dev/null || continue
    echo "Running migration step for v$m..."
    "$fn"
  done <<< "$versions"
}

# Rewrites literal image lines that the installer used to generate into the
# overridable ${VAR:-default} form, keeping the deployment's current image as
# the embedded default so nothing changes until a pin says so.
render_adopted_compose() {
  sed -E \
    -e 's|^(    image: )(netbirdio/netbird-server(:[^ ]+)?)$|\1${NETBIRD_SERVER_IMAGE:-\2}|' \
    -e 's|^(    image: )(netbirdio/dashboard(:[^ ]+)?)$|\1${DASHBOARD_IMAGE:-\2}|' \
    -e 's|^(    image: )(netbirdio/reverse-proxy(:[^ ]+)?)$|\1${NETBIRD_PROXY_IMAGE:-\2}|' \
    -e 's|^(    image: )(traefik(:[^ ]+)?)$|\1${TRAEFIK_IMAGE:-\2}|' \
    -e 's|^(    image: )(crowdsecurity/crowdsec(:[^ ]+)?)$|\1${CROWDSEC_IMAGE:-\2}|'
}

# True when the generated compose file resolves the given pattern (either the
# interpolation variable or a literal image reference).
compose_references() {
  local pattern="$1"
  grep -qE "^    image: .*($pattern)" docker-compose.yml
}

# The image a component currently runs: the .env pin when set, else the
# default embedded in the compose file (interpolated or literal form).
current_component_image() {
  local var="$1" repo="$2" value
  value=$(env_get "$var")
  if [[ -n "$value" ]]; then
    echo "$value"
    return 0
  fi
  value=$(sed -n 's/^    image: ${'"$var"':-\(.*\)}$/\1/p' docker-compose.yml | head -n 1)
  if [[ -n "$value" ]]; then
    echo "$value"
    return 0
  fi
  sed -n "s|^    image: \($repo:.*\)$|\1|p" docker-compose.yml | head -n 1
}

# Rewrite one key in .env, preserving every other line.
upsert_env() {
  local key="$1" value="$2"
  install -m 600 /dev/null .env.update-tmp
  if [[ -f .env ]]; then
    grep -v "^$key=" .env >> .env.update-tmp || true
  fi
  echo "$key=$value" >> .env.update-tmp
  mv .env.update-tmp .env
}

# Third-party components are never bumped silently with a NetBird update: the
# operator is asked per component, and declining keeps the current version.
accept_dependency_update() {
  local name="$1" current="$2" target="$3" answer=""
  if tty_available; then
    echo -n "Update $name from $current to $target? [y/N]: "
    read -r answer < /dev/tty
    [[ "$answer" =~ ^[Yy]$ ]]
  else
    [[ "${NETBIRD_UPDATE_DEPENDENCIES:-}" == "true" ]]
  fi
}

adopt_compose() {
  if compose_references '\$\{NETBIRD_SERVER_IMAGE'; then
    return 0
  fi
  if ! compose_references 'netbirdio/netbird-server(:|$)'; then
    die "docker-compose.yml has no recognizable netbird-server image line. For a pre-v0.65 five-container deployment, run migrate.sh first. For an enterprise deployment, set the NETBIRD_*_TAG versions in .env instead. Otherwise update the image pins manually."
  fi
  echo "Converting docker-compose.yml image lines to the overridable format (backup: docker-compose.yml.bak)."
  render_adopted_compose < docker-compose.yml > docker-compose.yml.update-tmp
  if ! $DOCKER_COMPOSE_COMMAND -f docker-compose.yml.update-tmp config -q; then
    rm -f docker-compose.yml.update-tmp
    die "The converted docker-compose.yml failed validation; nothing was changed."
  fi
  cp docker-compose.yml docker-compose.yml.bak
  mv docker-compose.yml.update-tmp docker-compose.yml
}

# Record the images this deployment runs in .env, where docker compose
# resolves the ${VAR:-default} image lines from. Rewrites only its own keys;
# unrelated lines such as the CrowdSec dashboard bouncer key, or Traefik and
# CrowdSec pins the operator added, are preserved.
write_env_pins() {
  local server_image="$1" proxy_image="$2" dashboard_image="$3" version="$4"
  if [[ ! -f .env ]]; then
    install -m 600 /dev/null .env
    echo "# Written by the NetBird installer and updater. Pins the images this" >> .env
    echo "# deployment runs; edit to override, or set a pin back to :latest to" >> .env
    echo "# follow the newest release." >> .env
  fi
  install -m 600 /dev/null .env.update-tmp
  grep -vE '^(NETBIRD_SERVER_IMAGE|NETBIRD_PROXY_IMAGE|DASHBOARD_IMAGE|NETBIRD_INSTALLED_VERSION)=' .env >> .env.update-tmp || true
  {
    echo "NETBIRD_SERVER_IMAGE=$server_image"
    if [[ -n "$proxy_image" ]]; then
      echo "NETBIRD_PROXY_IMAGE=$proxy_image"
    fi
    echo "DASHBOARD_IMAGE=$dashboard_image"
    echo "NETBIRD_INSTALLED_VERSION=$version"
  } >> .env.update-tmp
  mv .env.update-tmp .env
}

print_image_change() {
  local name="$1" old="$2" new="$3"
  if [[ "$old" == "$new" ]]; then
    printf '    %-15s %s (unchanged)\n' "$name" "$old"
  else
    printf '    %-15s %s -> %s\n' "$name" "$old" "$new"
  fi
}

# The server is healthy when its container runs for ~10s without restarting.
# Container state is the one signal every deployment shape shares, regardless
# of reverse proxy type or published ports.
wait_server_healthy() {
  local deadline=$((SECONDS + 90)) state restarts last_restarts="" stable=0
  echo -n "Waiting for the NetBird server to come back up"
  while ((SECONDS < deadline)); do
    read -r state restarts <<< "$(docker inspect -f '{{.State.Status}} {{.RestartCount}}' netbird-server 2> /dev/null || echo 'missing -')"
    if [[ "$state" == "running" && "$restarts" == "$last_restarts" ]]; then
      stable=$((stable + 1))
      if ((stable >= 5)); then
        echo " done"
        return 0
      fi
    else
      stable=0
      last_restarts="$restarts"
    fi
    echo -n " ."
    sleep 2
  done
  echo " failed"
  return 1
}

usage() {
  cat <<'EOF'
NetBird self-hosted updater. Run from the installation directory:

  curl -fsSL https://github.com/netbirdio/netbird/releases/latest/download/update.sh | bash

Options:
  --version vX.Y.Z    update to a specific release; fetch that release's
                      updater (releases/download/vX.Y.Z/update.sh) so its
                      migration steps match

Environment:
  NETBIRD_NON_INTERACTIVE=true      proceed without a confirmation prompt
  NETBIRD_UPDATE_DEPENDENCIES=true  unattended runs also take offered Traefik
                                    and CrowdSec updates (kept otherwise)
  GITHUB_TOKEN                      optional, raises GitHub API rate limits
EOF
}

############################################
# Main
############################################

main() {
  local target_arg="" arg=""
  while [[ $# -gt 0 ]]; do
    arg="$1"
    case "$arg" in
      --version)
        [[ $# -ge 2 ]] || die "--version needs a value, e.g. --version v0.90.0"
        target_arg="$2"
        shift 2
        ;;
      -h | --help)
        usage
        exit 0
        ;;
      *)
        usage > /dev/stderr
        die "Unknown argument: $arg"
        ;;
    esac
  done

  [[ -f docker-compose.yml ]] || die "docker-compose.yml not found. Run this from your NetBird installation directory."
  command -v curl &> /dev/null || die "curl is not installed or not in PATH."
  command -v jq &> /dev/null || die "jq is not installed or not in PATH."
  check_traefik_image || exit 1
  DOCKER_COMPOSE_COMMAND=$(check_docker_compose)

  local installed target
  installed=$(env_get NETBIRD_INSTALLED_VERSION)
  if [[ -n "$target_arg" ]]; then
    target="v${target_arg#v}"
  else
    target=$(resolve_latest_release_tag "$NETBIRD_REPO")
    [[ -n "$target" ]] || die "Could not resolve the latest NetBird release from the GitHub API. Pass --version vX.Y.Z."
  fi

  if [[ -n "$installed" && "$installed" == "$target" ]]; then
    echo "Already on $installed; nothing to do."
    exit 0
  fi

  local has_proxy=false
  if compose_references 'netbirdio/reverse-proxy(:|$)|\$\{NETBIRD_PROXY_IMAGE'; then
    has_proxy=true
  fi

  # Current images: the deployment's pins when present, this release's
  # defaults otherwise. The new reference keeps the repository part, so
  # registry mirrors stay on their mirror.
  local cur_server cur_proxy cur_dash dash_tag new_server new_proxy new_dash
  cur_server=$(env_get NETBIRD_SERVER_IMAGE "$NETBIRD_SERVER_IMAGE")
  cur_proxy=$(env_get NETBIRD_PROXY_IMAGE "$NETBIRD_PROXY_IMAGE")
  cur_dash=$(env_get DASHBOARD_IMAGE "$DASHBOARD_IMAGE")
  dash_tag=$(resolve_latest_release_tag "$DASHBOARD_REPO")
  # Server and proxy docker tags carry no v prefix; the dashboard's do.
  new_server=$(retag "$cur_server" "${target#v}")
  new_proxy=$(retag "$cur_proxy" "${target#v}")
  if [[ -n "$dash_tag" ]]; then
    new_dash=$(retag "$cur_dash" "$dash_tag")
  else
    new_dash="$cur_dash"
    echo "Could not resolve the latest dashboard release; the dashboard image stays on $cur_dash." > /dev/stderr
  fi

  # Third-party components are offered this release's tested pins (from the
  # versions.env block) when the deployment runs something else.
  local cur_traefik="" cur_crowdsec="" offer_traefik=false offer_crowdsec=false
  if compose_references 'traefik:|\$\{TRAEFIK_IMAGE'; then
    cur_traefik=$(current_component_image TRAEFIK_IMAGE traefik)
    if [[ -n "$cur_traefik" && "$cur_traefik" != "$TRAEFIK_IMAGE" ]]; then
      offer_traefik=true
    fi
  fi
  if compose_references 'crowdsecurity/crowdsec|\$\{CROWDSEC_IMAGE'; then
    cur_crowdsec=$(current_component_image CROWDSEC_IMAGE crowdsecurity/crowdsec)
    if [[ -n "$cur_crowdsec" && "$cur_crowdsec" != "$CROWDSEC_IMAGE" ]]; then
      offer_crowdsec=true
    fi
  fi

  echo ""
  echo "NetBird self-hosted updater"
  echo ""
  echo "  Installed: ${installed:-unknown (pre-pinning install)}"
  echo "  Target:    $target"
  echo ""
  echo "  Image changes:"
  print_image_change "netbird-server" "$cur_server" "$new_server"
  print_image_change "dashboard" "$cur_dash" "$new_dash"
  if [[ "$has_proxy" == "true" ]]; then
    print_image_change "reverse-proxy" "$cur_proxy" "$new_proxy"
  fi
  if ! compose_references '\$\{NETBIRD_SERVER_IMAGE'; then
    echo ""
    echo "  docker-compose.yml predates image pinning and will be converted to the"
    echo "  overridable \${VAR:-default} format first (backup: docker-compose.yml.bak)."
  fi

  if [[ "$offer_traefik" == "true" || "$offer_crowdsec" == "true" ]]; then
    echo ""
    echo "  Dependency updates available (tested with this NetBird release),"
    echo "  asked about separately after you confirm:"
    if [[ "$offer_traefik" == "true" ]]; then
      printf '    %-15s %s -> %s\n' "traefik" "$cur_traefik" "$TRAEFIK_IMAGE"
    fi
    if [[ "$offer_crowdsec" == "true" ]]; then
      printf '    %-15s %s -> %s\n' "crowdsec" "$cur_crowdsec" "$CROWDSEC_IMAGE"
    fi
  fi

  local migrations
  migrations=$(applicable_migrations "${installed#v}" "${target#v}")
  print_migration_notes "$migrations"

  echo ""
  if tty_available; then
    echo -n "Proceed with the update? [y/N]: "
    local answer=""
    read -r answer < /dev/tty
    if [[ ! "$answer" =~ ^[Yy]$ ]]; then
      echo "Aborted; nothing was changed."
      exit 1
    fi
  elif [[ "${NETBIRD_NON_INTERACTIVE:-}" == "true" ]]; then
    echo "Non-interactive mode: proceeding."
  else
    die "No terminal available for confirmation. Set NETBIRD_NON_INTERACTIVE=true to update unattended."
  fi

  local pin_traefik=false pin_crowdsec=false
  if [[ "$offer_traefik" == "true" ]] && accept_dependency_update traefik "$cur_traefik" "$TRAEFIK_IMAGE"; then
    pin_traefik=true
  fi
  if [[ "$offer_crowdsec" == "true" ]] && accept_dependency_update crowdsec "$cur_crowdsec" "$CROWDSEC_IMAGE"; then
    pin_crowdsec=true
  fi

  adopt_compose

  local env_backup=""
  if [[ -f .env ]]; then
    env_backup=".env.update-bak"
    install -m 600 /dev/null "$env_backup"
    cat .env >> "$env_backup"
  fi

  local proxy_pin=""
  if [[ "$has_proxy" == "true" ]]; then
    proxy_pin="$new_proxy"
  fi
  write_env_pins "$new_server" "$proxy_pin" "$new_dash" "$target"
  if [[ "$pin_traefik" == "true" ]]; then
    upsert_env TRAEFIK_IMAGE "$TRAEFIK_IMAGE"
  fi
  if [[ "$pin_crowdsec" == "true" ]]; then
    upsert_env CROWDSEC_IMAGE "$CROWDSEC_IMAGE"
  fi
  run_migration_steps "$migrations"

  # Pinned tags are pulled by up when missing; an explicit pull is only needed
  # to refresh a pin that still floats on latest.
  if printf '%s\n%s\n' "$new_server" "$new_dash" | grep -q ':latest$'; then
    $DOCKER_COMPOSE_COMMAND pull
  fi
  $DOCKER_COMPOSE_COMMAND up -d

  if wait_server_healthy; then
    rm -f "$env_backup"
    echo ""
    echo "Done. This deployment now runs NetBird $target."
    return 0
  fi

  echo "The server did not come up after the update. Recent logs:" > /dev/stderr
  $DOCKER_COMPOSE_COMMAND logs --tail=20 netbird-server > /dev/stderr || true
  if [[ -n "$env_backup" ]]; then
    mv "$env_backup" .env
  else
    rm -f .env
  fi
  $DOCKER_COMPOSE_COMMAND up -d
  die "Update failed; the previous image pins were restored and the previous images started again."
}

if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then
  main "$@"
fi
