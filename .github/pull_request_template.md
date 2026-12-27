## What does this pull request change?

<!-- A short summary. Link the issue it fixes, if there is one. -->

## Which part does it touch?

- [ ] `integrations/` (agent hooks, MCP configs, wrappers)
- [ ] `test-kit/` (attack or false-positive test cases)
- [ ] `registry/` (MCP tool-effect mappings)
- [ ] Docs, README or installers
- [ ] Something else

## How did you check it?

<!-- For test-kit or integration changes, run the kit and paste the table: -->

```bash
cd test-kit
./run-tests.sh --binary /path/to/beacon-core
```

## Checklist

- [ ] The change uses safe synthetic data only, with no real secrets or personal data.
- [ ] Docs or comments are updated if behaviour changed.
- [ ] I am happy for contributions to `integrations/` and `test-kit/` to be shared under the MIT License.
