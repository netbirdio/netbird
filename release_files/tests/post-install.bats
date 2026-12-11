#!/usr/bin/env bats
#
# Tests for release_files/post_install.sh -- the deb/rpm post-install hook. An upgrade
# must put the service back in the state the admin had before it: a disabled unit
# stays disabled, a stopped one stays stopped, a masked one is left alone.
#
# The script is run from a copy whose absolute paths point into a temp directory, with
# stub systemctl and netbird binaries that keep their state in files there.
#
# Run with:  bats release_files/tests/

setup() {
  tmp="$(mktemp -d)"
  mkdir -p "$tmp/bin" "$tmp/lib/systemd/system" "$tmp/etc/sysconfig"

  # Mirrors the unit life cycle of the real tools: uninstall removes the unit,
  # install creates it enabled, only start/stop change the running state.
  cat > "$tmp/bin/systemctl" <<'EOF'
#!/bin/sh
echo "systemctl $*" >> "$STATE/calls"
case "$1" in
  --version) echo "systemd 245" ;;
  is-enabled) cat "$STATE/enabled" 2> /dev/null ;;
  is-active) cat "$STATE/active" 2> /dev/null ;;
  stop) echo inactive > "$STATE/active" ;;
  disable) echo disabled > "$STATE/enabled" ;;
esac
exit 0
EOF
  cat > "$tmp/bin/netbird" <<'EOF'
#!/bin/sh
echo "netbird $*" >> "$STATE/calls"
case "$2" in
  # uninstall-fails leaves the old unit in place and exits non-zero, like an uninstall
  # that errors out.
  uninstall)
    [ -e "$STATE/uninstall-fails" ] && exit 1
    rm -f "$STATE/enabled"
    ;;
  install)
    # install-fails-late enables the unit and then fails, like a failing final daemon-reload.
    [ -e "$STATE/install-fails-late" ] && echo enabled > "$STATE/enabled"
    [ -e "$STATE/install-fails" ] && exit 1
    [ -e "$STATE/install-fails-late" ] && exit 1
    echo enabled > "$STATE/enabled"
    ;;
  # A unit that does not exist cannot be started.
  start)
    [ -e "$STATE/enabled" ] || exit 1
    echo active > "$STATE/active"
    ;;
esac
exit 0
EOF
  # SELinux is reported enabled only when the test creates $STATE/selinux.
  cat > "$tmp/bin/selinuxenabled" <<'EOF'
#!/bin/sh
[ -e "$STATE/selinux" ]
EOF
  cat > "$tmp/bin/restorecon" <<'EOF'
#!/bin/sh
echo "restorecon $*" >> "$STATE/calls"
EOF
  chmod +x "$tmp/bin/systemctl" "$tmp/bin/netbird" "$tmp/bin/selinuxenabled" "$tmp/bin/restorecon"

  sed -e "s|/usr/bin/netbird|$tmp/bin/netbird|g" \
      -e "s|/lib/systemd/system|$tmp/lib/systemd/system|g" \
      -e "s|/etc/sysconfig|$tmp/etc/sysconfig|g" \
      -e "s|/etc/iproute2|$tmp/etc/iproute2|g" \
      "${BATS_TEST_DIRNAME}/../post_install.sh" > "$tmp/post_install.sh"

  export STATE="$tmp"
  export PATH="$tmp/bin:$PATH"
}

teardown() {
  [ -n "${tmp:-}" ] && rm -rf "$tmp"
}

# before_upgrade <is-enabled output> <is-active output>; an empty value makes the
# stub print nothing, like systemctl does when it cannot reach the service manager.
before_upgrade() {
  printf '%s' "$1" > "$tmp/enabled"
  printf '%s' "$2" > "$tmp/active"
}

upgrade() {
  run sh "$tmp/post_install.sh" 2
}

# not fails the test when the command succeeds. A bare "! cmd" is ignored by errexit.
not() { if "$@"; then return 1; fi; }

start_issued() { grep -q '^netbird service start' "$tmp/calls"; }
running() { [ "$(cat "$tmp/active")" = "active" ]; }

# The service must end up running, not just have had a start issued: a start before
# the stop would leave it stopped.
started() { start_issued && running; }
installed() { grep -q '^netbird service install' "$tmp/calls"; }

@test "upgrade keeps a disabled stopped service disabled and stopped" {
  before_upgrade disabled inactive
  upgrade
  [ "$status" -eq 0 ]
  [ "$(cat "$tmp/enabled")" = "disabled" ]
  [ "$(cat "$tmp/active")" = "inactive" ]
  not start_issued
}

@test "upgrade keeps a disabled running service disabled and running" {
  before_upgrade disabled active
  upgrade
  [ "$status" -eq 0 ]
  [ "$(cat "$tmp/enabled")" = "disabled" ]
  started
}

@test "upgrade leaves an enabled stopped service stopped" {
  before_upgrade enabled inactive
  upgrade
  [ "$status" -eq 0 ]
  [ "$(cat "$tmp/enabled")" = "enabled" ]
  not start_issued
}

@test "upgrade restarts an enabled running service" {
  before_upgrade enabled active
  upgrade
  [ "$status" -eq 0 ]
  [ "$(cat "$tmp/enabled")" = "enabled" ]
  started
}

@test "upgrade restarts a service that is still activating" {
  before_upgrade enabled activating
  upgrade
  [ "$status" -eq 0 ]
  started
}

@test "upgrade restarts a failed service" {
  before_upgrade enabled failed
  upgrade
  [ "$status" -eq 0 ]
  started
}

@test "upgrade does not read an unqueryable state as stopped" {
  before_upgrade enabled ""
  upgrade
  [ "$status" -eq 0 ]
  started
}

@test "upgrade leaves a masked service untouched" {
  before_upgrade masked inactive
  upgrade
  [ "$status" -eq 0 ]
  [ "$(cat "$tmp/enabled")" = "masked" ]
  not installed
  not start_issued
}

@test "upgrade fails when the service cannot be reinstalled, even if it was stopped" {
  before_upgrade enabled inactive
  touch "$tmp/install-fails"
  upgrade
  [ "$status" -ne 0 ]
  not start_issued
}

# The old unit survives a failed uninstall, so the service can be brought back up.
@test "upgrade restarts a running service when uninstall and reinstall fail, and reports it" {
  before_upgrade enabled active
  touch "$tmp/uninstall-fails" "$tmp/install-fails"
  upgrade
  [ "$status" -ne 0 ]
  started
}

# With the unit gone there is nothing to start: the failure is reported, not hidden.
@test "upgrade reports a reinstall failure that leaves no unit to start" {
  before_upgrade enabled active
  touch "$tmp/install-fails"
  upgrade
  [ "$status" -ne 0 ]
  not running
}

@test "upgrade restores the disabled state when the reinstall fails after enabling the unit" {
  before_upgrade disabled inactive
  touch "$tmp/install-fails-late"
  upgrade
  [ "$status" -ne 0 ]
  [ "$(cat "$tmp/enabled")" = "disabled" ]
  not start_issued
}

@test "upgrade relabels the netbird directories after the reinstall when SELinux is enabled" {
  before_upgrade enabled inactive
  touch "$tmp/selinux"
  upgrade
  [ "$status" -eq 0 ]
  grep -q '^restorecon ' "$tmp/calls"
}

@test "fresh install installs and starts the service" {
  run sh "$tmp/post_install.sh" 1
  [ "$status" -eq 0 ]
  installed
  started
}
