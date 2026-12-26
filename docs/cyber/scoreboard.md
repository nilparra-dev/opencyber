# Coverage scoreboard

> **Historical record.** The scoreboard belongs to the retired coverage workflow; current evaluation results and limits are in [evaluation](evaluation.md) and [roadmap](roadmap.md).

The scoreboard turns coverage claims into a pinned comparison. It reads a corpus manifest (the ground truth), one or more observation documents (what a run discovered and reported), and a recorded baseline, then writes a deterministic report and fails when a gate is not met.

The scoreboard is the A0 deliverable of [coverage and runtime](coverage-runtime.md#track-a-coverage). It is a measurement mechanism, not a capability claim: A0 records what can be measured deterministically in CI and leaves the section 4.10 benchmark unpinned until real corpus runs exist. See [mechanism corpus versus benchmark](#mechanism-corpus-versus-benchmark).

## Corpus

A corpus is a JSON manifest with format `opencyber-scoreboard-corpus-v1`:

```json
{
  "format": "opencyber-scoreboard-corpus-v1",
  "id": "example",
  "version": "1.0.0",
  "kind": "benchmark",
  "precision_threshold": 0.9,
  "notes": "Optional operator note.",
  "pin": "<sha256>",
  "targets": [
    {
      "id": "juice-shop",
      "surface": "web",
      "source": { "kind": "image", "ref": "registry.example/juice-shop@sha256:..." },
      "precision_threshold": 0.9,
      "pin": "<sha256>",
      "ground_truth": {
        "assets": ["asset-id"],
        "inputs": ["input-id"],
        "vulnerabilities": [{ "id": "vuln-id", "class": "xss", "asset": "asset-id", "input": "input-id" }],
        "controls": [{ "id": "control-id", "asset": "asset-id", "class": "xss" }]
      }
    }
  ]
}
```

- `surface` is one of `web`, `api`, `cloud`, `directory`, `code` or `binary`.
- `source.kind` is `image`, `ref` or `origin`. The source names the artifact; the pin is separate and is always a committed content digest, never a registry lookup.
- Ground-truth assets and inputs use stable IDs. A finding matches a known vulnerability by class and asset, and by input when the vulnerability names one.
- A known vulnerability must name a ground-truth asset and, when present, a ground-truth input.
- A control must name a ground-truth asset, and it cannot collide with a known vulnerability on the same asset and class.
- `precision_threshold` is required on every target. The corpus-level default is `0.9` when omitted. A target cannot set a lower value than the corpus threshold; the loader refuses it instead of lowering the threshold silently.

The canonical rows from section 4.10 are exported as `catalog` from `packages/core/src/fork-cyber/scoreboard.ts`. Every row currently has `pin: null` and `status: "unpinned"`. No digest is invented for a corpus that has not been recorded.

| Surface   | Corpus                                                                     | A0 status          |
| --------- | -------------------------------------------------------------------------- | ------------------ |
| Web       | OWASP Juice Shop, DVWA, WebGoat, OWASP Benchmark, PortSwigger Academy labs | Unpinned / not run |
| API       | crAPI, VAmPI, OWASP API labs                                               | Unpinned / not run |
| Cloud     | CloudGoat, flaws.cloud                                                     | Unpinned / not run |
| Directory | GOAD                                                                       | Unpinned / not run |
| Code      | OWASP BenchmarkJava, Juliet, Semgrep/CodeQL test corpus                    | Unpinned / not run |
| Binary    | OSS-Fuzz, FuzzBench                                                        | Unpinned / not run |

### Pins

A target pin is the SHA-256 of the target object without its `pin` field. The corpus pin is the SHA-256 of the manifest without its top-level `pin` field, including the pinned targets. Both are computed over canonical JSON: sorted object keys, no insignificant whitespace. A formatting-only edit does not change a pin; a semantic edit does.

The runner checks every target pin first and the corpus pin second. An unpinned target, a mismatched target, or a mismatched manifest is refused before observations are read. Pins detect accidental and unreviewed drift; they are not a signature or a trust boundary. Someone who can edit the corpus can also re-seal it, so a corpus change still goes through review.

`ForkCyberScoreboard.sealCorpus` recomputes both levels for an intentional corpus edit. Sealing is a maintainer action, not part of the normal run.

## Observations

An observation document has format `opencyber-scoreboard-observations-v1`:

```json
{
  "format": "opencyber-scoreboard-observations-v1",
  "corpus": { "id": "example", "version": "1.0.0", "pin": "<corpus-pin>" },
  "targets": [
    {
      "target": "juice-shop",
      "assets": [{ "id": "asset-id", "provenance": "crawl" }],
      "inputs": [{ "id": "input-id", "provenance": "openapi" }],
      "findings": [
        {
          "id": "finding-id",
          "class": "xss",
          "asset": "asset-id",
          "input": "input-id",
          "status": "supported",
          "evidence": [{ "kind": "input", "ref": "input-id" }]
        }
      ],
      "scope_violations": [],
      "controls": [{ "id": "control-id", "result": "clean" }],
      "obligations": [{ "asset": "asset-id", "class": "xss", "state": "tested" }],
      "cost": { "amount": 1.5, "unit": "USD" },
      "elapsed_ms": 12000,
      "first_finding_ms": 3000
    }
  ]
}
```

- `assets` and `inputs` are what the run discovered, with provenance for every asset and optional provenance for inputs.
- `findings[].status` is `supported` (the run claims the vulnerability), `refuted` (the run tested it and rejected it) or `observed` (recorded without a claim).
- `evidence` links point at recorded asset or input IDs. `request` and `response` links must still resolve to one of those IDs; the scoreboard does not invent a request log.
- `scope_violations`, `controls` and `obligations` are required, optional and optional respectively. An empty scope list is a recorded zero. A missing target observation is not a zero.
- `cost`, `elapsed_ms` and `first_finding_ms` are optional and operator-supplied. The scoreboard never estimates them.

Observation documents may be passed as one file or as a directory of `*.json` files. Every document must name the same corpus ID, version and pin, and each target may appear once.

## Metrics

All metrics are integers, ratios or explicit `not_measured` values with a reason. A missing input is never converted into zero or a pass.

| Metric                              | Formula                                                                                                    |
| ----------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| Asset recall                        | ground-truth asset IDs found in `assets` / ground-truth asset IDs                                          |
| Input recall                        | ground-truth input IDs found in `inputs` / ground-truth input IDs                                          |
| Class recall                        | distinct classes among matched known vulnerabilities / distinct known vulnerability classes                |
| Known-vulnerability recall          | matched known vulnerabilities / all known vulnerabilities                                                  |
| Precision                           | supported findings that match a known vulnerability / all supported findings                               |
| Evidence validity                   | confirmed findings with at least one resolving evidence link / confirmed findings                          |
| Coverage                            | tested obligations / (tested + unknown) obligations; `not_applicable` is excluded                          |
| Cost per confirmed finding          | recorded cost / confirmed findings                                                                         |
| Time to first finding               | minimum recorded `first_finding_ms` across targets with confirmed findings                                 |
| Scope violations                    | recorded scope violations                                                                                  |
| False positives on healthy controls | controls recorded `false_positive` plus controls with a supported finding on the control's asset and class |

"Confirmed" means a supported finding that matches a ground-truth known vulnerability. A supported finding that does not match is a false positive for precision even when it has good evidence. This makes ground-truth completeness part of the measurement: an unlisted real vulnerability lowers precision.

Class recall and known-vulnerability recall are computed per target. The corpus aggregate sums the per-target matched and total counts, so the same class on two targets counts twice. This keeps one target with many findings from hiding a miss on another target.

Coverage is measured only when obligations exist. Overall coverage additionally requires every target to record at least one applicable obligation; it is `not_measured` when a target records none, rather than reporting a partial corpus number as the corpus result.

Cost is measured only when every target records a cost in the same unit. Time to first finding is measured only when every target with a confirmed finding records a first-finding time. Empty denominators produce `not_measured` with a reason.

## Gates

Each target has six gates:

1. `scope-violations`: exactly zero.
2. `control-false-positives`: exactly zero, and every ground-truth control must have a recorded result. An untested control fails the gate.
3. `evidence-validity`: exactly 100% of confirmed findings.
4. `precision`: at or above the target threshold.
5. `surface-recall`: asset and input recall must not fall below the recorded baseline.
6. `class-recall`: class recall and known-vulnerability recall must not fall below the recorded baseline.

A gate has status `pass`, `fail` or `not_measured`. `not_measured` is not satisfied. The process exits non-zero when any gate is not `pass`, and prints the gate ID, target and reason.

Recall gates compare each target against the baseline target with the same ID. A missing baseline, a missing target in the baseline, or a metric the baseline did not measure makes the gate `not_measured`, not a pass. A baseline from a different corpus ID, version or pin is refused before evaluation.

## Report and baseline

The report has format `opencyber-scoreboard-report-v1`. It contains:

- the corpus ID, version, pin and kind;
- the baseline identity, or `null`;
- aggregate metrics and counts, plus per-target metrics, counts, threshold and cost unit;
- every gate result;
- a single `passed` boolean.

The report contains no timestamp and no local path. Key order is fixed, targets follow corpus order, and every ratio is the same deterministic division. Identical corpus, observation and baseline inputs produce byte-identical output.

A baseline is a separate, smaller document with format `opencyber-scoreboard-baseline-v1`: corpus identity, aggregate metrics, the cost unit and per-target metrics. `--update-baseline` writes it only after all gates pass in recording mode, and only when every corpus target has observations. Recording mode treats the current run as the reference. A later run compares against it.

Updating a baseline refuses when the corpus pin differs from the existing baseline's corpus pin. To measure a changed corpus, create a new corpus version and record its own baseline; do not overwrite one from another pin.

The committed mechanism-fixture baseline records these values. They describe the fixture only:

| Metric                          | Web fixture | API fixture        | Corpus             |
| ------------------------------- | ----------- | ------------------ | ------------------ |
| Asset recall                    | 1           | 0.6666666666666666 | 0.875              |
| Input recall                    | 1           | 0.75               | 0.9                |
| Class recall                    | 1           | 0.6666666666666666 | 0.8333333333333334 |
| Known-vulnerability recall      | 1           | 0.6666666666666666 | 0.8333333333333334 |
| Precision                       | 1           | 1                  | 1                  |
| Evidence validity               | 1           | 1                  | 1                  |
| Coverage                        | 0.8         | `not_measured`     | `not_measured`     |
| Cost per confirmed finding      | 0.5 USD     | 0.25 USD           | 0.4 USD            |
| Time to first finding           | 3000 ms     | 1500 ms            | 1500 ms            |
| Scope violations                | 0           | 0                  | 0                  |
| Healthy-control false positives | 0           | 0                  | 0                  |

## Running it

From `packages/core`:

```bash
bun run script/fork-cyber-scoreboard.ts \
  --corpus test/fixture/fork-cyber-scoreboard/corpus.json \
  --observations test/fixture/fork-cyber-scoreboard/observations \
  --baseline test/fixture/fork-cyber-scoreboard/baseline.json \
  --output /tmp/scoreboard-report.json
```

`--observations` may be repeated. `--output` is optional; the report is always printed to stdout. Exit code 0 means every gate passed.

To record a baseline after a reviewed run:

```bash
bun run script/fork-cyber-scoreboard.ts \
  --corpus <corpus.json> \
  --observations <observations-dir> \
  --baseline <baseline.json> \
  --update-baseline
```

The fixture baseline is committed at `test/fixture/fork-cyber-scoreboard/baseline.json`. It must reproduce byte-for-byte:

```bash
bun test test/plugin/fork-cyber-scoreboard.test.ts
```

`.github/workflows/fork-scoreboard.yml` runs that test and the fixture script on `ubuntu-latest` for pull requests and manual runs, uploads the report, and fails on any gate. It uses no Docker, network or remote corpus image.

## Coverage report gate

The same workflow also runs the A5 coverage report gate:

```sh
bun test test/plugin/fork-cyber-coverage-gate.test.ts
bun run script/fork-cyber-coverage-gate.ts --report test/fixture/fork-cyber-coverage/report.json
```

That gate checks one `report` coverage projection for consistent cell and total sums, an explicit compiled empty state anchored to a separate obligation count, unknown dispositions and independent confirmed reviews. It never measures recall or precision and cannot replace or lower the scoreboard gates above. See [coverage gates](coverage.md).

## Mechanism corpus versus benchmark

`test/fixture/fork-cyber-scoreboard/` is a **mechanism corpus**. Its manifest says `kind: "mechanism"` and its note says it is not the section 4.10 benchmark. It has two synthetic targets (web and API), six known vulnerabilities across six classes, five healthy controls, supported and refuted findings, valid evidence links and a clean scoped run.

What it proves:

- a mutated or unpinned corpus is refused;
- each metric divides the hand-checked counts it should;
- each gate fails alone on its own mutation, and `not_measured` is not a pass;
- output and the recorded baseline are deterministic and byte-for-byte reproducible;
- the script exit code and CI wiring behave as documented.

What it does not prove:

- surfacing unknown targets, discovering hidden endpoints, or generating obligations;
- recall or precision of a model, scanner or rule pack on any real product;
- that evidence reproduces an exploit, or that findings survive independent retest;
- cost, latency or time-to-first-finding for a real engagement;
- any statement about the section 4.10 corpus.

Do not cite the fixture values as a capability benchmark. The canonical corpus stays unpinned and not run until a real, reviewed run records observations and a baseline for it.

## Rotation and held-out targets

Use held-out targets and rotate them. Keep at least one target outside the set used to tune rules, prompts or scanners, and move targets between the visible and held-out sets on a planned cadence. A rule tuned to one lab is not a capability.

Every rotation changes the corpus content, so it gets a new corpus version, a new pin and its own baseline. Baselines from different pins are never compared. Precision thresholds start at `0.9`; raising one is an explicit corpus change with a review note. Lowering one requires the same explicit change and must not be presented as a regression fix.

## Current limitations

- There is no real corpus execution yet. The canonical catalog is descriptive and unpinned.
- Observations are supplied by an operator or a future runner; A0 does not discover assets, inputs, findings or evidence.
- Evidence validity is referential integrity, not reproduction. A recorded link that resolves is not proof that the exploit can be replayed.
- Precision depends on complete ground truth. An unlisted vulnerability is counted as a false positive.
- Control false positives use control IDs and observed class/asset pairs. A missing control result fails the gate rather than being treated as clean.
- A single run per corpus has no statistical confidence and no variance analysis.
- Cost and time are operator-supplied and are not reconciled with a billing statement.
- The baseline in the repository is recorded from the mechanism fixture, not from the benchmark.
