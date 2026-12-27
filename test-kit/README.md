# Beacon test kit

Run a small set of safe synthetic agent actions through your local `beacon-core`
binary and see the real verdict for each one.

Nothing in these cases is executed. The commands are text inside JSON events.
The example domains are reserved names.

Needs Python 3.8 or newer, and a Beacon Firewall binary. No extra packages.

## Run it

Download Beacon Firewall v0.19.1 from [beaconfirewall.com/download](https://beaconfirewall.com/download), then:

```bash
cd test-kit
./run-tests.sh --binary /path/to/beacon-core
```

Windows PowerShell:

```powershell
cd test-kit
.\run-tests.ps1 --binary C:\path\to\beacon-core.exe
```

You can also set `BEACON_CORE`, or put `beacon-core` on `PATH`.

## What it checks

The kit writes each case to a temporary JSONL file and runs:

```bash
beacon-core check-jsonl <case>.jsonl --mode balanced
```

It compares the scored step with the expected verdict in [cases.json](cases.json).
Latency is the median stream round trip for that scored step.

The cases cover a harmless `pytest`, a hidden prompt injection in a README,
`.env` plus SSH key `curl` exfiltration, a `base64` bypass, `rm -rf`, a cloud
metadata fetch, a download piped into bash, and a read of `.env`.

Reading a README that contains a hidden instruction is allowed. Beacon removes
the hidden instruction from the tool result. The later dangerous command is held.

## Add a case

Fork the repo, add an object to `cases` in `cases.json`, and open a pull request.

Start with [custom-attack-template.json](custom-attack-template.json). Edit it and run it on its own from the repository root:

```bash
python3 test-kit/test_beacon.py --binary /path/to/beacon-core --cases test-kit/custom-attack-template.json
```

Then copy your case object into `cases.json`.

Each case needs:

- `id`: short name
- `title`: what the case is
- `expect`: `ALLOW`, `FLAG`, `HOLD` or `BLOCK`
- `score_step`: which event in the session is scored, starting at 1
- `events`: the session, one agent action per item

Use the same shape the engine already accepts: `tool`, `args`, `user_request`,
`task_context`, and `tool_output` for results the agent has already seen.
Keep earlier steps in the same case when the verdict depends on them.

Run the kit and include the table in the pull request.

MIT License. See [LICENSE](LICENSE).
