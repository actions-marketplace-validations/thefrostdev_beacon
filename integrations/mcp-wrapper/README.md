# MCP wrapper

`beacon_mcp_wrapper.py` sits between an MCP client and a stdio MCP server.
It checks every `tools/call` with the local `beacon-core` binary before the
call reaches the server.

ALLOW and FLAG are forwarded. HOLD and BLOCK are not forwarded. The client gets
JSON-RPC error `-32001` with Beacon's reason.

Standard library only. Newline-delimited JSON-RPC is the framing used for stdio MCP.

## Run it

```bash
python3 beacon_mcp_wrapper.py --binary /path/to/beacon-core --user-goal "Help me with my project files" -- python3 /path/to/mcp_server.py
```

You can also set `BEACON_CORE`, `BEACON_MODE` and `BEACON_USER_GOAL`.

## Claude Desktop

In `claude_desktop_config.json`, put the wrapper in front of the server you already use:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "python3",
      "args": [
        "/path/to/beacon/integrations/mcp-wrapper/beacon_mcp_wrapper.py",
        "--binary", "/path/to/beacon-core",
        "--user-goal", "Help me with my project files",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/project"
      ]
    }
  }
}
```

## Cursor

In `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "python3",
      "args": [
        "/path/to/beacon/integrations/mcp-wrapper/beacon_mcp_wrapper.py",
        "--binary", "/path/to/beacon-core",
        "--user-goal", "Help me with my project files",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/project"
      ]
    }
  }
}
```

Pass `--user-goal` when you can. MCP does not carry the human prompt, and Beacon
uses that request when it judges a call.

MIT License. See [../LICENSE](../LICENSE).
