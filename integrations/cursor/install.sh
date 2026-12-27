#!/usr/bin/env bash
# Copy the Beacon hook and Cursor hooks.json into a project.
# Usage: ./install.sh /path/to/project [/path/to/beacon-core]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PROJECT="${1:-}"
BINARY="${2:-${BEACON_CORE:-}}"
if [ -z "$PROJECT" ]; then
  echo "Usage: ./install.sh /path/to/project [/path/to/beacon-core]" >&2
  exit 1
fi
mkdir -p "$PROJECT/.cursor/hooks"
cp "$HERE/../hooks/beacon_hook.py" "$PROJECT/.cursor/hooks/beacon_hook.py"
chmod +x "$PROJECT/.cursor/hooks/beacon_hook.py"
if [ -n "$BINARY" ]; then
  cp "$BINARY" "$PROJECT/.cursor/hooks/beacon-core"
  chmod +x "$PROJECT/.cursor/hooks/beacon-core"
fi
if [ -e "$PROJECT/.cursor/hooks.json" ]; then
  echo "Left existing $PROJECT/.cursor/hooks.json unchanged."
  echo "Merge the hooks from $HERE/hooks.json yourself."
else
  cp "$HERE/hooks.json" "$PROJECT/.cursor/hooks.json"
  echo "Wrote $PROJECT/.cursor/hooks.json"
fi
echo "Installed the Beacon hook in $PROJECT/.cursor/hooks"
