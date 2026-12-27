#!/usr/bin/env bash
# Copy the Beacon hook and Codex hooks.json into ~/.codex.
# Usage: ./install.sh [/path/to/beacon-core]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
BINARY="${1:-${BEACON_CORE:-}}"
DEST="${CODEX_HOME:-$HOME/.codex}"
mkdir -p "$DEST/hooks"
cp "$HERE/../hooks/beacon_hook.py" "$DEST/hooks/beacon_hook.py"
chmod +x "$DEST/hooks/beacon_hook.py"
if [ -n "$BINARY" ]; then
  cp "$BINARY" "$DEST/hooks/beacon-core"
  chmod +x "$DEST/hooks/beacon-core"
fi
if [ -e "$DEST/hooks.json" ]; then
  echo "Left existing $DEST/hooks.json unchanged."
  echo "Merge the hooks from $HERE/hooks.json yourself."
else
  cp "$HERE/hooks.json" "$DEST/hooks.json"
  echo "Wrote $DEST/hooks.json"
fi
echo "Installed the Beacon hook in $DEST/hooks"
