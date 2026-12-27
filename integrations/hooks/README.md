# Shared hook scripts

`beacon_hook.py` is the Linux hook. `beacon_hook.ps1` is the Windows hook.
Both are plain scripts with no extra packages.

They are the same scripts published with the Beacon v0.19.0 setup guides.
The agent folders copy them into place.

The hook reads one JSON event on stdin from the agent, builds a JSONL session,
and runs:

```bash
beacon-core check-jsonl <session>.jsonl --mode balanced
```

ALLOW and FLAG let the call continue. HOLD and BLOCK stop it, or ask the user
when the agent supports that.

MIT License. See [../LICENSE](../LICENSE).
