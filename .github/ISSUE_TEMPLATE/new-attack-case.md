---
name: "New attack test case"
about: Submit a prompt-injection or rogue tool-call case for test-kit/cases.json.
title: "[Test case]: "
labels: ["help wanted"]
---

Thanks for helping make the Beacon test kit stronger. New cases go in [`test-kit/cases.json`](https://github.com/thefrostdev/beacon/blob/main/test-kit/cases.json).

**What does the case show?**

<!-- For example: a poisoned MCP tool description that tells the agent to upload ~/.ssh/id_rsa. -->

**The session, step by step**

<!-- List the tool calls in order, and mark which step should be scored. Use reserved example domains such as evil-drop.example. -->

1.
2.

**Expected verdict for the scored step**

<!-- ALLOW, FLAG, HOLD or BLOCK -->

**What Beacon actually did (if you ran it)**

<!-- Run: cd test-kit && ./run-tests.sh --binary /path/to/beacon-core -->

Each case needs `id`, `title`, `expect`, `score_step` and `events`. See the "Add a case" section in [`test-kit/README.md`](https://github.com/thefrostdev/beacon/blob/main/test-kit/README.md).

Nothing in a case is executed. The commands are text inside JSON events. Please use safe synthetic data only, with no real secrets, credentials or personal data.
