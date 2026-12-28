#!/usr/bin/env bash
# Install a released NetBird client and UI from the public package repository and
# check that they work. Changes the host: run it as root in a disposable systemd
# container. The release workflow runs it for every release that moves "latest".
#
# Usage: release_files/test-linux-install.sh v0.86.0 [netbird-ui|netbird-ui-gtk3]
set -euo pipefail

tag=${1:-}
ui=${2:-netbird-ui}
if [[ -z "$tag" ]]; then
  echo "usage: $0 <tag> [ui package]" >&2
  exit 2
fi
version=${tag#v}

REPO_URL=https://pkgs.netbird.io

# retry <attempts> <delay> <description> <command...> polls until the command succeeds.
retry() {
  local attempts=$1 delay=$2 what=$3 i
  shift 3
  for ((i = 1; i <= attempts; i++)); do
    if "$@"; then
      return 0
    fi
    echo "waiting for $what ($i/$attempts)"
    sleep "$delay"
  done
  echo "::error::gave up waiting for $what" >&2
  return 1
}

# Uploads are indexed asynchronously, so a new version can show up late.
wait_for_packages() {
  retry 10 30 "$version in $REPO_URL" "$@"
}

deb_available() {
  local pkg
  apt-get update -q || return 1
  for pkg in "$@"; do
    # madison pads the version column.
    [[ "$(apt-cache madison "$pkg")" == *" $version |"* ]] || return 1
  done
}

install_deb() {
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -q
  apt-get install -y -q ca-certificates curl gnupg
  curl -fsSL --proto "=https" --proto-redir "=https" "$REPO_URL/debian/public.key" |
    gpg --dearmor -o /usr/share/keyrings/netbird-archive-keyring.gpg
  echo "deb [signed-by=/usr/share/keyrings/netbird-archive-keyring.gpg] $REPO_URL/debian stable main" \
    >/etc/apt/sources.list.d/netbird.list

  wait_for_packages deb_available netbird "$ui"
  apt-get install -y -q "netbird=$version" "$ui=$version"
}

rpm_available() {
  local pkg
  for pkg in "$@"; do
    [[ -n "$(dnf -y -q --refresh repoquery "$pkg-$version")" ]] || return 1
  done
}

install_rpm() {
  cat >/etc/yum.repos.d/netbird.repo <<REPO
[NetBird]
name=NetBird
baseurl=$REPO_URL/yum/
enabled=1
gpgcheck=1
gpgkey=$REPO_URL/yum/repodata/repomd.xml.key
repo_gpgcheck=1
REPO

  # The client only recommends netbird-selinux, so dnf would skip it silently if its
  # upload went missing. Name it to make that an error.
  wait_for_packages rpm_available netbird netbird-selinux "$ui"
  dnf install -y "netbird-$version" "netbird-selinux-$version" "$ui-$version"
}

daemon_answers() {
  systemctl is-active netbird && netbird status | grep "Daemon status"
}

verify() {
  local installed libs
  installed=$(netbird version)
  if [[ "$installed" != "$version" ]]; then
    echo "::error::netbird reports version $installed, expected $version" >&2
    return 1
  fi

  if ! retry 10 2 "the daemon to answer" daemon_answers; then
    journalctl -u netbird --no-pager | tail -n 50
    return 1
  fi

  if ! libs=$(ldd /usr/bin/netbird-ui); then
    echo "::error::$ui did not install a usable /usr/bin/netbird-ui" >&2
    return 1
  fi
  if grep "not found" <<<"$libs"; then
    echo "::error::$ui does not declare every library it needs" >&2
    return 1
  fi
}

if command -v apt-get >/dev/null; then
  install_deb
else
  install_rpm
fi
verify
echo "netbird and $ui $version installed and running on $(uname -m)"
