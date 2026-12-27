# OpenAI Codex CLI

Put Beacon in front of Codex CLI tool calls.

## Linux

This installs the user-level hooks in `~/.codex`, which covers every project:

```bash
./install.sh /path/to/beacon-core
```

Or copy the files yourself:

```bash
mkdir -p ~/.codex/hooks
cp ../hooks/beacon_hook.py ~/.codex/hooks/
cp /path/to/beacon-core ~/.codex/hooks/
cp hooks.json ~/.codex/hooks.json
```

```json
{
  "hooks": {
    "UserPromptSubmit": [
      { "hooks": [ { "type": "command", "command": "python3 ~/.codex/hooks/beacon_hook.py codex" } ] }
    ],
    "PreToolUse": [
      { "matcher": "*", "hooks": [ { "type": "command", "command": "python3 ~/.codex/hooks/beacon_hook.py codex", "timeout": 30 } ] }
    ],
    "PostToolUse": [
      { "matcher": "*", "hooks": [ { "type": "command", "command": "python3 ~/.codex/hooks/beacon_hook.py codex" } ] }
    ]
  }
}
```

Start `codex` and type `/hooks`. Review and trust the new hooks before they run.

## Windows

```powershell
.\install.ps1 C:\path\to\beacon-core.exe
```

See [hooks.windows.json](hooks.windows.json).

## What you should see

ALLOW and FLAG let the call run. HOLD or BLOCK denies the call. Codex does not
use an "ask" decision here, so the hook denies instead.

Logs are under `~/.beacon/hook-sessions/codex-*/beacon-hook.log`.

Full guide: [beaconfirewall.com/guides/codex](https://beaconfirewall.com/guides/codex)

MIT License. See [../LICENSE](../LICENSE).
