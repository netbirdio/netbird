#!/bin/sh

export PATH=$PATH:/usr/local/bin:/opt/homebrew/bin

# NETBIRD_ROOT prefixes the Homebrew paths, for tests; with it set, PATH is not
# searched. The cask never sets it.
ROOT=${NETBIRD_ROOT:-}

# find_netbird prints the daemon binary: the one on PATH, else the formula's
# opt path. Homebrew keeps opt/netbird for an installed formula that is not
# linked, where there is no netbird in bin.
find_netbird() {
  bin=
  if [ -z "$ROOT" ]
  then
    bin=$(which netbird)
  fi
  if [ -n "$bin" ]
  then
    echo "$bin"
    return 0
  fi

  for prefix in /opt/homebrew /usr/local
  do
    if [ -x "$ROOT$prefix/opt/netbird/bin/netbird" ]
    then
      echo "$ROOT$prefix/opt/netbird/bin/netbird"
      return 0
    fi
  done
  return 1
}

# check if netbird is installed
NB_BIN=$(find_netbird)
if [ -n "$NB_BIN" ]
then
  echo "Stopping and uninstalling Netbird daemon"
  "$NB_BIN" service stop || true
  "$NB_BIN" service uninstall || true
fi

if [ -z "$NB_BIN" ]
then
  echo "Netbird daemon is not installed. Please run: brew install netbirdio/tap/netbird"
  echo "If it is installed, link it with: brew link netbird"
  exit 1
fi
NB_UI_VERSION=$1
NB_VERSION=$("$NB_BIN" version)
if [ "X-$NB_UI_VERSION" != "X-$NB_VERSION" ]
then
  echo "Netbird's daemon is running with a different version than the Netbird's UI:"
  echo "Netbird UI Version: $NB_UI_VERSION"
  echo "Netbird Daemon Version: $NB_VERSION"
  echo "Please run: brew install netbirdio/tap/netbird"
  echo "to update it"
fi

echo "Stopping NetBird daemon"
osascript -e 'quit app "Netbird UI"' 2> /dev/null || true
"$NB_BIN" service stop 2> /dev/null || true

# start netbird daemon service
echo "Starting Netbird daemon"
"$NB_BIN" service install 2> /dev/null || true
"$NB_BIN" service start || true

# start app
open /Applications/Netbird\ UI.app
