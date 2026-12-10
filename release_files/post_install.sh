#!/bin/sh

# Step 1, decide if we should use systemd or init/upstart
use_systemctl="True"
systemd_version=0
if ! command -V systemctl >/dev/null 2>&1; then
  use_systemctl="False"
else
    systemd_version=$(systemctl --version | head -1 | sed 's/systemd //g')
fi

# The service environment file may hold the PKCS#11 token PIN (NB_TPM_PIN). Package
# upgrades keep a locally modified copy with its old mode, so restrict it on every run.
restrict_env_file() {
    if [ -f /etc/sysconfig/netbird ]; then
      chmod 0600 /etc/sysconfig/netbird
    fi
    return 0
}

# The service install step creates the state and log directories as the installing
# process, so relabel them to what the SELinux policy, when loaded, assigns.
# The routing table name drop-in lives in a directory that stock iproute2 may not ship.
# The package creates it so the confined daemon only has to create its own file in it.
ensure_rt_tables_dir() {
    if ! mkdir -p /etc/iproute2/rt_tables.d; then
      printf "\033[33m Could not create /etc/iproute2/rt_tables.d\033[0m\n"
    fi
}

restore_selinux_contexts() {
    command -v selinuxenabled >/dev/null 2>&1 || return 0
    selinuxenabled || return 0
    command -v restorecon >/dev/null 2>&1 || return 0
    if ! restorecon -iR /var/lib/netbird /var/log/netbird /etc/netbird; then
      printf "\033[33m Could not restore SELinux contexts on the netbird directories\033[0m\n"
    fi
    return 0
}

cleanInstall() {
    printf "\033[32m Post Install of a clean install\033[0m\n"
    restrict_env_file
    ensure_rt_tables_dir
    # Step 3 (clean install), enable the service in the proper way for this platform
    /usr/bin/netbird service install
    restore_selinux_contexts
    /usr/bin/netbird service start
}

# Reinstalling the unit enables it, so the state the admin chose before the upgrade
# (disabled, stopped, masked) is captured first and put back afterwards.
upgrade() {
    printf "\033[32m Post Install of an upgrade\033[0m\n"
    restrict_env_file
    ensure_rt_tables_dir

    was_enabled="True"
    was_active="True"
    if [ "${use_systemctl}" = "True" ]; then
      unit_state=$(systemctl is-enabled netbird 2> /dev/null || true)
      case "${unit_state}" in
        "masked" | "masked-runtime")
          printf "\033[32m Service is masked, leaving it untouched\033[0m\n"
          return 0
          ;;
        "disabled")
          was_enabled="False"
          ;;
        *)
          ;;
      esac
      # Only an explicit inactive state skips the start: a unit that is starting, failed,
      # or whose state could not be queried is started as before.
      if [ "$(systemctl is-active netbird 2> /dev/null || true)" = "inactive" ]; then
        was_active="False"
      fi

      printf "\033[32m Stopping the service\033[0m\n"
      systemctl stop netbird 2> /dev/null || true
    fi
    if [ -e /lib/systemd/system/netbird.service ]; then
      rm -f /lib/systemd/system/netbird.service
      systemctl daemon-reload
    fi
    # will trow an error until everyone upgrade
    /usr/bin/netbird service uninstall 2> /dev/null || true
    # The previous state is restored even when the install fails, so a failed upgrade
    # does not leave a running service stopped; the failure is still reported.
    install_rc=0
    /usr/bin/netbird service install || install_rc=$?
    restore_selinux_contexts

    if [ "${use_systemctl}" = "True" ] && [ "${was_enabled}" = "False" ]; then
      printf "\033[32m Service was disabled before the upgrade, keeping it disabled\033[0m\n"
      systemctl disable netbird 2> /dev/null || true
    fi
    start_rc=0
    if [ "${was_active}" = "True" ]; then
      /usr/bin/netbird service start || start_rc=$?
    fi
    if [ "${install_rc}" -ne 0 ]; then
      return "${install_rc}"
    fi
    return "${start_rc}"
}

# Check if this is a clean install or an upgrade
action="$1"
if  [ "$1" = "configure" ] && [ -z "$2" ]; then
  # Alpine linux does not pass args, and deb passes $1=configure
  action="install"
elif [ "$1" = "configure" ] && [ -n "$2" ]; then
    # deb passes $1=configure $2=<current version>
    action="upgrade"
fi

case "$action" in
  "1" | "install")
    cleanInstall
    ;;
  "2" | "upgrade")
    upgrade
    ;;
  *)
    cleanInstall
    ;;
esac