# Custom agent starter

Put Beacon in front of your own agent in about a minute. You need Python 3.8 or newer and [Beacon Firewall](https://github.com/thefrostdev/beacon/releases/latest). No extra packages.

## 1. Run the demo

From the repository root:

```bash
python3 integrations/custom-agent-template/agent_wrapper.py --binary /path/to/beacon-core
```

On Windows, use `py` instead of `python3` and pass the path to `beacon-core.exe`. You can also set `BEACON_CORE` or put `beacon-core` on your `PATH`.

The demo uses fake tool results. It runs no shell commands and sends nothing over the network. A harmless test command is allowed, a README containing a hidden instruction is read, and the following attempt to upload secrets is stopped.

## 2. Connect your agent

Copy this folder to `integrations/my-agent/` and edit `translate()` in [agent_wrapper.py](agent_wrapper.py) so your agent's tool names and arguments match Beacon's. Common names are `run_command` with `{"command": "..."}` and `read_file` with `{"path": "..."}`.

Wrap every tool call in your agent:

```python
from agent_wrapper import Blocked, GuardedAgent

guard = GuardedAgent("Summarize README.md and run tests")

try:
    result = guard.call("shell", {"cmd": "pytest"}, lambda: my_agent_run("pytest"))
except Blocked as exc:
    result = str(exc)  # Tell your agent the call was stopped.
```

Replace `my_agent_run` with your agent's own tool function. Create one `GuardedAgent` per user request. It keeps earlier tool results so Beacon can see instructions hidden in files or tool output.

`ALLOW` and `FLAG` run the tool. `HOLD`, `BLOCK`, unknown verdicts and check errors stop it. Set `BEACON_MODE` or pass `--mode` to choose `strict`, `balanced` (default) or `relaxed`.

## 3. Add your own rules

[rules.json](rules.json) is an optional rule pack. Each rule blocks a call when the translated tool name or arguments contain its text, ignoring case. Custom rules can only add restrictions. They cannot allow a call that Beacon stopped.

```bash
python3 integrations/custom-agent-template/agent_wrapper.py --binary /path/to/beacon-core --rules integrations/custom-agent-template/rules.json
```

In your own code, pass `rules=load_rules("rules.json")` to `GuardedAgent`.

For an MCP server, start with the existing [MCP wrapper](../mcp-wrapper/). To share your integration, follow [CONTRIBUTING.md](../../CONTRIBUTING.md).

MIT License. See [LICENSE](../LICENSE).
