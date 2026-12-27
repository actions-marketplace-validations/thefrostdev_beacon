# Contributing to Beacon Firewall

Thanks for helping.

The compiled Beacon Firewall engine is proprietary. Its source code is not
published, and the engine stays under the [Beacon Firewall License](LICENSE).

Two folders are open source under the MIT License, so you can fork them,
change them, and open pull requests:

- [`integrations/`](integrations/) has hook and config templates for Claude Code, Cursor and Codex, plus a generic MCP wrapper.
- [`test-kit/`](test-kit/) has a runnable set of safe synthetic attack cases in [`cases.json`](test-kit/cases.json).

Good pull requests for those folders include a new agent hook, an MCP config,
a new attack test case, or a false-positive report with the case that caused it.

## Add or fix an MCP tool mapping in 3 steps

The [MCP Tool-Effect Registry](registry/mcp-tools.yaml) maps real MCP tool names
to what they actually do. Better mappings mean fewer false alarms.

1. **Fork and edit.** Open [`registry/mcp-tools.yaml`](registry/mcp-tools.yaml) and add a new tool, or correct an existing entry:

   ```yaml
   - server: github
     tool: get_issue
     effect: read_untrusted
     notes: "Reads an issue; issue text can be written by anyone."
   ```

   Use one effect from the list at the top of the file: `read_untrusted`, `read_secret`, `benign_read`, `write_local`, `network_egress` or `exec`. If the effect depends on the arguments, pick the usual effect and explain the exception in `notes`.

2. **Check your change.** Make sure the YAML still parses, for example:

   ```bash
   python3 -c "import yaml; yaml.safe_load(open('registry/mcp-tools.yaml'))"
   ```

3. **Open a pull request.** Say which MCP server and version the tool comes from, and link its documentation if you can.

Registry changes stay under the Beacon Firewall License, unless a file says otherwise.

## Add a test case

1. Fork the repo.
2. Add a case to [`test-kit/cases.json`](test-kit/cases.json).
3. Run `python3 test-kit/test_beacon.py --binary /path/to/beacon-core`.
4. Open a pull request with the result table.

## Reporting bypasses and false alarms

- Reproducible, non-sensitive bypasses: use the [Break Beacon form](.github/ISSUE_TEMPLATE/break-beacon.yml).
- False alarms: use the [false alarm form](.github/ISSUE_TEMPLATE/false-alarm.yml).
- Anything that could put users at risk: email [contact@beaconfirewall.com](mailto:contact@beaconfirewall.com) privately (see [SECURITY.md](SECURITY.md)).
- Verified bypasses are credited in the [Hall of Fame](HALL_OF_FAME.md).

## Scope

This repository holds Beacon Firewall's documentation, demo assets, benchmark
summaries, community registry, and the MIT-licensed `integrations/` and
`test-kit/` folders. The Beacon Firewall engine is a free download at
[beaconfirewall.com/download](https://beaconfirewall.com/download).

By contributing outside `integrations/` and `test-kit/`, you agree that your
contribution may be published in this repository under the
[Beacon Firewall License](LICENSE). Contributions to `integrations/` and
`test-kit/` are published under the MIT License in those folders.
