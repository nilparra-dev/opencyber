# Scoreboard mechanism fixture

This directory is a **mechanism corpus** for `packages/core/src/fork-cyber/scoreboard.ts`. It is not the section 4.10 benchmark in [coverage-runtime.md](../../../../../docs/cyber/coverage-runtime.md) and its values are not a capability measurement.

- `corpus.json` has two synthetic targets, one web and one API. It records six known vulnerabilities across six classes, eight assets, ten inputs and five healthy controls. Its manifest says `kind: "mechanism"` and every target is pinned by SHA-256.
- `observations/` records supported findings with resolving evidence, a refuted finding, zero scope violations and clean controls. The API target deliberately omits one asset, one input and one known vulnerability so the baseline includes non-perfect recall. It also omits coverage obligations so the coverage metric is labeled `not_measured`.
- `baseline.json` was recorded from these inputs by `script/fork-cyber-scoreboard.ts --update-baseline` and is reproduced byte-for-byte by the test.

Run from `packages/core`:

```bash
bun run script/fork-cyber-scoreboard.ts \
  --corpus test/fixture/fork-cyber-scoreboard/corpus.json \
  --observations test/fixture/fork-cyber-scoreboard/observations \
  --baseline test/fixture/fork-cyber-scoreboard/baseline.json
```

After an intentional corpus change, reseal it with `ForkCyberScoreboard.sealCorpus`, record a reviewed baseline with `--update-baseline`, and commit both. Do not edit a digest by hand.
