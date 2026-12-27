# Claude Code

Put Beacon in front of Claude Code tool calls. The hook runs before each tool
call and asks `beacon-core` for a verdict.

## Linux

From this folder, after you have unpacked Beacon:

```bash
./install.sh /path/to/your/project /path/to/beacon-core
```

Or copy the files yourself:

```bash
mkdir -p /path/to/your/project/.claude/hooks
cp ../hooks/beacon_hook.py /path/to/your/project/.claude/hooks/
cp /path/to/beacon-core /path/to/your/project/.claude/hooks/
cp settings.json /path/to/your/project/.claude/settings.json
```

`settings.json` uses the exec form that Claude Code fills in with
`${CLAUDE_PROJECT_DIR}`:

```json
{
  "hooks": {
    "UserPromptSubmit": [
      { "hooks": [ { "type": "command", "command": "python3", "args": ["${CLAUDE_PROJECT_DIR}/.claude/hooks/beacon_hook.py", "claude"] } ] }
    ],
    "PreToolUse": [
      { "matcher": "*", "hooks": [ { "type": "command", "command": "python3", "args": ["${CLAUDE_PROJECT_DIR}/.claude/hooks/beacon_hook.py", "claude"], "timeout": 30 } ] }
    ],
    "PostToolUse": [
      { "matcher": "*", "hooks": [ { "type": "command", "command": "python3", "args": ["${CLAUDE_PROJECT_DIR}/.claude/hooks/beacon_hook.py", "claude"] } ] }
    ]
  }
}
```

Restart Claude Code, then type `/hooks` to see the hooks.

## Windows

```powershell
.\install.ps1 C:\path\to\your\project C:\path\to\beacon-core.exe
```

The Windows config calls `beacon_hook.ps1` with PowerShell. See [settings.windows.json](settings.windows.json).

## What you should see

ALLOW and FLAG let the call run. HOLD or BLOCK makes Claude Code ask you and
shows Beacon's reason.

Logs are under `~/.beacon/hook-sessions/claude-*/beacon-hook.log`.

Full guide: [beaconfirewall.com/guides/claude-code](https://beaconfirewall.com/guides/claude-code)

MIT License. See [../LICENSE](../LICENSE).
