#!/usr/bin/env bats
#
# Tests for the macOS installer scripts that have to coexist with a Homebrew
# install: release_files/darwin_pkg/preinstall and release_files/darwin-ui-installer.sh.
# Both take NETBIRD_ROOT, a prefix for every path they touch, so they run
# against a scratch tree here instead of the real filesystem.
#
# Run with:  bats release_files/tests/

setup() {
  tmp=$(mktemp -d)
  export NETBIRD_ROOT="$tmp/root"
  CALLS="$tmp/calls"
  : >"$CALLS"
  export CALLS
  PRE="${BATS_TEST_DIRNAME}/../darwin_pkg/preinstall"
  POST="${BATS_TEST_DIRNAME}/../darwin_pkg/postinstall"
  UI_INSTALLER="${BATS_TEST_DIRNAME}/../darwin-ui-installer.sh"

  # Stubs for the macOS tools, first on PATH. The daemon stubs below log
  # every call, which is what the tests assert on.
  mkdir -p "$tmp/stubs" "$NETBIRD_ROOT"
  for tool in osascript pkill pgrep; do
    printf '#!/bin/sh\nexit 1\n' >"$tmp/stubs/$tool"
    chmod +x "$tmp/stubs/$tool"
  done
  # launchctl records its calls. `print` reports the service loaded for as many
  # polls as $tmp/loaded says, then unloaded, like launchd after a bootout.
  cat >"$tmp/stubs/launchctl" <<EOF
#!/bin/sh
echo "launchctl \$*" >>"\$CALLS"
if [ "\$1" = print ]; then
  n=\$(cat "$tmp/loaded" 2>/dev/null || echo 0)
  [ "\$n" -gt 0 ] || exit 1
  echo \$((n - 1)) >"$tmp/loaded"
fi
exit 0
EOF
  chmod +x "$tmp/stubs/launchctl"
  # open succeeds, as it does with a user logged in; the UI installer ends with it.
  printf '#!/bin/sh\nexit 0\n' >"$tmp/stubs/open"
  chmod +x "$tmp/stubs/open"
  printf '#!/bin/sh\necho ""\n' >"$tmp/stubs/stat"
  chmod +x "$tmp/stubs/stat"
  export PATH="$tmp/stubs:$PATH"
}

teardown() {
  rm -rf "$tmp"
}

# refute_grep fails when pattern $1 is in file $2. `! grep` cannot do this:
# bash exempts a negated command from errexit, so it never fails a test.
refute_grep() {
  if grep -q "$1" "$2"; then
    echo "unexpected '$1' in $2" >&2
    return 1
  fi
}

# fake_daemon writes an executable at $1 that records its arguments, tagged
# with $2, and answers `version` with 0.85.0.
fake_daemon() {
  mkdir -p "$(dirname "$1")"
  cat >"$1" <<EOF
#!/bin/sh
echo "$2 \$*" >>"$CALLS"
[ "\$1" = version ] && echo 0.85.0
exit 0
EOF
  chmod +x "$1"
}

# brew_formula installs a formula layout under prefix $1: the Cellar binary,
# the opt symlink, and (when $2 is "linked") the bin symlink.
brew_formula() {
  local prefix="$NETBIRD_ROOT$1"
  fake_daemon "$prefix/Cellar/netbird/0.83.2/bin/netbird" "brew-daemon"
  mkdir -p "$prefix/opt" "$prefix/bin"
  ln -s "$prefix/Cellar/netbird/0.83.2" "$prefix/opt/netbird"
  if [ "${2:-}" = linked ]; then
    ln -s "$prefix/Cellar/netbird/0.83.2/bin/netbird" "$prefix/bin/netbird"
  fi
}

brew_cask_app() {
  mkdir -p "$NETBIRD_ROOT/Applications/Netbird UI.app/Contents"
  touch "$NETBIRD_ROOT/Applications/Netbird UI.app/installer.sh"
  mkdir -p "$NETBIRD_ROOT${1:-/opt/homebrew}/Caskroom/netbird-ui/0.81.4"
  # The cask's installer.sh installs the daemon service from the formula.
  mkdir -p "$NETBIRD_ROOT/Library/LaunchDaemons"
  touch "$NETBIRD_ROOT/Library/LaunchDaemons/netbird.plist"
}

# brew_service_removed checks that the Homebrew service went through launchctl
# and that the Homebrew binary, writable by the Homebrew user, never ran.
brew_service_removed() {
  grep -q "launchctl bootout system/netbird" "$CALLS"
  [ ! -e "$NETBIRD_ROOT/Library/LaunchDaemons/netbird.plist" ]
  refute_grep "brew-daemon" "$CALLS"
}

@test "preinstall: without Homebrew it only stops the packaged daemon" {
  fake_daemon "$NETBIRD_ROOT/usr/local/bin/netbird" pkg-daemon

  run bash "$PRE"

  [ "$status" -eq 0 ]
  [ "$(cat "$CALLS")" = "pkg-daemon service stop" ]
}

@test "preinstall: Homebrew formula and cask are replaced, not written into" {
  brew_formula /opt/homebrew linked
  brew_cask_app

  run bash "$PRE"

  [ "$status" -eq 0 ]
  brew_service_removed
  [ ! -e "$NETBIRD_ROOT/Applications/Netbird UI.app" ]
  [ ! -e "$NETBIRD_ROOT/opt/homebrew/bin/netbird" ]
  # The cask record goes, so a later brew uninstall cannot run the cask's hook
  # that deletes the packaged daemon's launchd plist. The formula stays.
  [ ! -e "$NETBIRD_ROOT/opt/homebrew/Caskroom/netbird-ui" ]
  [ -d "$NETBIRD_ROOT/opt/homebrew/Cellar/netbird" ]
}

@test "preinstall: cleans up a Mac already broken by an earlier pkg run" {
  # State left by the old preinstall: root-owned Netbird UI.app holding the
  # pkg payload, cask still registered, Homebrew daemon still installed.
  brew_formula /opt/homebrew linked
  brew_cask_app
  mkdir -p "$NETBIRD_ROOT/Applications/Netbird UI.app/Contents/MacOS"
  rm -f "$NETBIRD_ROOT/Applications/Netbird UI.app/installer.sh"

  run bash "$PRE"

  [ "$status" -eq 0 ]
  brew_service_removed
  [ ! -e "$NETBIRD_ROOT/Applications/Netbird UI.app" ]
  [ ! -e "$NETBIRD_ROOT/opt/homebrew/Caskroom/netbird-ui" ]
}

@test "preinstall: waits for launchd to drop the Homebrew service" {
  brew_formula /opt/homebrew linked
  brew_cask_app
  # bootout returns while the label is still loaded for two more polls.
  echo 2 >"$tmp/loaded"

  run bash "$PRE"

  [ "$status" -eq 0 ]
  [ "$(grep -c "launchctl print system/netbird" "$CALLS")" -eq 3 ]
}

@test "preinstall: the formula hint only appears when the formula is installed" {
  brew_cask_app

  run bash "$PRE"

  [ "$status" -eq 0 ]
  refute_grep "brew uninstall netbird" "$NETBIRD_ROOT/var/log/netbird/client_pre_install.log"

  brew_formula /opt/homebrew linked
  brew_cask_app

  run bash "$PRE"

  [ "$status" -eq 0 ]
  grep -q "brew uninstall netbird" "$NETBIRD_ROOT/var/log/netbird/client_pre_install.log"
}

@test "preinstall: an unlinked formula is still found and stopped" {
  brew_formula /opt/homebrew unlinked

  run bash "$PRE"

  [ "$status" -eq 0 ]
  grep -q "launchctl bootout system/netbird" "$CALLS"
  refute_grep "brew-daemon" "$CALLS"
}

@test "preinstall: Intel prefix is handled" {
  brew_formula /usr/local linked
  brew_cask_app /usr/local

  run bash "$PRE"

  [ "$status" -eq 0 ]
  brew_service_removed
  [ ! -e "$NETBIRD_ROOT/Applications/Netbird UI.app" ]
  [ ! -L "$NETBIRD_ROOT/usr/local/bin/netbird" ]
}

@test "preinstall: a packaged symlink in /usr/local/bin is left alone" {
  fake_daemon "$NETBIRD_ROOT/Applications/NetBird.app/Contents/MacOS/netbird" pkg-daemon
  mkdir -p "$NETBIRD_ROOT/usr/local/bin"
  ln -s "$NETBIRD_ROOT/Applications/NetBird.app/Contents/MacOS/netbird" "$NETBIRD_ROOT/usr/local/bin/netbird"
  brew_cask_app

  run bash "$PRE"

  [ "$status" -eq 0 ]
  [ -L "$NETBIRD_ROOT/usr/local/bin/netbird" ]
}

@test "ui installer: finds the formula when it is installed but not linked" {
  brew_formula /opt/homebrew unlinked
  brew_cask_app

  run bash "$UI_INSTALLER" 0.85.0

  [ "$status" -eq 0 ]
  grep -q "brew-daemon service install" "$CALLS"
  grep -q "brew-daemon service start" "$CALLS"
}

@test "ui installer: still fails when no daemon exists anywhere" {
  run bash "$UI_INSTALLER" 0.85.0

  [ "$status" -eq 1 ]
  [[ "$output" == *"brew link netbird"* ]]
}

@test "postinstall: a payload relocated into Netbird UI.app is moved to NetBird.app" {
  # Installer picks the relocation target before preinstall removes the
  # Homebrew app, so the payload can still land under the cask's name.
  fake_daemon "$NETBIRD_ROOT/Applications/Netbird UI.app/Contents/MacOS/netbird" pkg-daemon

  run bash "$POST"

  [ "$status" -eq 0 ]
  [ ! -e "$NETBIRD_ROOT/Applications/Netbird UI.app" ]
  [ -x "$NETBIRD_ROOT/Applications/NetBird.app/Contents/MacOS/netbird" ]
  [ "$(readlink "$NETBIRD_ROOT/usr/local/bin/netbird")" = "$NETBIRD_ROOT/Applications/NetBird.app/Contents/MacOS/netbird" ]
  grep -q "pkg-daemon service install" "$CALLS"
}

@test "postinstall: a relocated payload replaces an older NetBird.app" {
  # A Mac with both the pkg and the cask: Installer may still pick the cask's
  # path, leaving the older packaged app in place.
  fake_daemon "$NETBIRD_ROOT/Applications/NetBird.app/Contents/MacOS/netbird" old-daemon
  fake_daemon "$NETBIRD_ROOT/Applications/Netbird UI.app/Contents/MacOS/netbird" pkg-daemon

  run bash "$POST"

  [ "$status" -eq 0 ]
  [ ! -e "$NETBIRD_ROOT/Applications/Netbird UI.app" ]
  grep -q "pkg-daemon service install" "$CALLS"
  refute_grep "old-daemon" "$CALLS"
}

@test "postinstall: a payload in place is used and nothing is moved" {
  fake_daemon "$NETBIRD_ROOT/Applications/NetBird.app/Contents/MacOS/netbird" pkg-daemon

  run bash "$POST"

  [ "$status" -eq 0 ]
  grep -q "pkg-daemon service start" "$CALLS"
}

@test "postinstall: retries a service start that fails while the old service unloads" {
  bin="$NETBIRD_ROOT/Applications/NetBird.app/Contents/MacOS/netbird"
  mkdir -p "$(dirname "$bin")"
  # The first two starts fail, as they do while launchd still has the label.
  echo 2 >"$tmp/start-failures"
  cat >"$bin" <<EOF
#!/bin/sh
echo "pkg-daemon \$*" >>"$CALLS"
if [ "\$2" = start ]; then
  n=\$(cat "$tmp/start-failures")
  if [ "\$n" -gt 0 ]; then
    echo \$((n - 1)) >"$tmp/start-failures"
    exit 1
  fi
fi
exit 0
EOF
  chmod +x "$bin"

  run bash "$POST"

  [ "$status" -eq 0 ]
  [ "$(grep -c "pkg-daemon service start" "$CALLS")" -eq 3 ]
  refute_grep "did not start" "$NETBIRD_ROOT/var/log/netbird/client_post_install.log"
}

@test "postinstall: fails when no payload exists" {
  run bash "$POST"

  [ "$status" -eq 1 ]
  grep -q "could not be copied" "$NETBIRD_ROOT/var/log/netbird/client_post_install.log"
}
