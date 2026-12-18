#!/bin/bash
#
# Splices versions.env into the marked block of each installer script so the
# published scripts stay single-file while versions.env remains the single
# source of truth for image defaults. Run after editing versions.env.
#
# Usage:
#   ./sync-versions.sh           # rewrite the embedded blocks
#   ./sync-versions.sh --check   # fail if any embedded block is out of date

set -euo pipefail

cd "$(dirname "$0")"

SCRIPTS=(
  getting-started.sh
  getting-started-enterprise.sh
  migrate.sh
  migrate-to-enterprise.sh
  update.sh
)
MARKER_BEGIN='# >>> versions.env'
MARKER_END='# <<< versions.env'

# The block keeps the indentation of its markers, so it can sit inside a function.
splice() {
  local script="$1"
  awk -v begin="$MARKER_BEGIN" -v end="$MARKER_END" '
    {
      stripped = $0
      sub(/^[ \t]*/, "", stripped)
    }
    stripped == begin {
      indent = substr($0, 1, length($0) - length(stripped))
      print
      while ((getline line < "versions.env") > 0) {
        print (line == "" ? "" : indent line)
      }
      close("versions.env")
      skip = 1
      next
    }
    stripped == end { skip = 0 }
    !skip { print }
  ' "$script"
}

check=0
if [[ "${1:-}" == "--check" ]]; then
  check=1
fi

status=0
for script in "${SCRIPTS[@]}"; do
  if ! grep -qE "^[ \t]*${MARKER_BEGIN}$" "$script" || ! grep -qE "^[ \t]*${MARKER_END}$" "$script"; then
    echo "$script: missing versions.env markers" >&2
    status=1
    continue
  fi
  spliced=$(splice "$script")
  if [[ "$spliced" == "$(cat "$script")" ]]; then
    continue
  fi
  if (( check )); then
    echo "$script: embedded versions.env block is out of date; run infrastructure_files/sync-versions.sh" >&2
    status=1
  else
    printf '%s\n' "$spliced" > "$script"
    echo "$script: updated"
  fi
done
exit $status
