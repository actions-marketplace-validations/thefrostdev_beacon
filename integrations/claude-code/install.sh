#!/usr/bin/env bash
# Copy the Beacon hook and Claude Code settings into a project.
# Usage: ./install.sh /path/to/project [/path/to/beacon-core]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PROJECT="${1:-}"
BINARY="${2:-${BEACON_CORE:-}}"
if [ -z "$PROJECT" ]; then
  echo "Usage: ./install.sh /path/to/project [/path/to/beacon-core]" >&2
  exit 1
fi
mkdir -p "$PROJECT/.claude/hooks"
cp "$HERE/../hooks/beacon_hook.py" "$PROJECT/.claude/hooks/beacon_hook.py"
chmod +x "$PROJECT/.claude/hooks/beacon_hook.py"
if [ -n "$BINARY" ]; then
  cp "$BINARY" "$PROJECT/.claude/hooks/beacon-core"
  chmod +x "$PROJECT/.claude/hooks/beacon-core"
fi
if [ -e "$PROJECT/.claude/settings.json" ]; then
  echo "Left existing $PROJECT/.claude/settings.json unchanged."
  echo "Merge the hooks from $HERE/settings.json yourself."
else
  cp "$HERE/settings.json" "$PROJECT/.claude/settings.json"
  echo "Wrote $PROJECT/.claude/settings.json"
fi
echo "Installed the Beacon hook in $PROJECT/.claude/hooks"
