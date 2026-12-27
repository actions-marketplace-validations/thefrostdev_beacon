---
name: "New agent integration"
about: Request or contribute a Beacon hook or config for another coding agent or MCP client.
title: "[Integration]: "
labels: ["enhancement", "help wanted"]
---

Thanks for helping bring Beacon Firewall to more agents. The open integration templates live in [`integrations/`](https://github.com/thefrostdev/beacon/tree/main/integrations) under the MIT License.

**Which agent or MCP client?**

<!-- For example: Windsurf, Cline, OpenCode or Aider, plus the version you use. -->

**Where does its hook or pre-tool setting live?**

<!-- The config file and setting name, if you know it. -->

**Are you requesting this, or contributing it yourself?**

<!-- If you want to contribute, say so and we will help you get started. A good base is an existing folder such as integrations/cursor/ or integrations/claude-code/. -->

**How to check it works**

1. Point the hook at `beacon-core` (set `BEACON_CORE` if it is not on your PATH).
2. Run the shared test kit: `cd test-kit && ./run-tests.sh --binary /path/to/beacon-core`
3. Try one safe command (for example `pytest`) and one held command from the test kit through the agent, and note the result.

Please leave out real secrets, credentials and personal data.
