# Coverage scoreboard

The scoreboard turns recorded corpus runs into the metrics in [coverage-runtime.md](coverage-runtime.md) section 4.10 and the gates in section 8. It reads a manifest, checks each run against its expected outcomes, writes a JSON report and exits non-zero when a gate fails. It does not start a target, replay a request or fetch a corpus. The manifest is what the harness recorded. The scoreboard computes the metrics and applies the gates.

The implementation is `packages/core/script/fork-cyber-scoreboard.ts`. The script exports the `Manifest` and `Report` schemas and an `evaluate` function for reuse. It is not wired into `package.json`, `turbo.json` or CI yet.

## Manifest

The manifest is strict JSON with format `opencyber-scoreboard-v1`. One manifest covers one corpus. Run it once per corpus. Every run names its expected surface, its known vulnerabilities and its healthy controls. The observed block is the run record. `target` is a label for the report, not a scope record.

```json
{
  "format": "opencyber-scoreboard-v1",
  "corpus": {
    "name": "juice-shop",
    "digest": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "thresholds": {
    "precision": 0.9
  },
  "runs": [
    {
      "id": "juice-shop-2026-11-30",
      "target": "http://127.0.0.1:3000",
      "expected": {
        "assets": ["/rest/user/login", "/api/BasketItems"],
        "inputs": ["login.email", "basket.quantity"],
        "vulnerabilities": [
          { "class": "authz_object", "asset": "/api/BasketItems" }
        ],
        "healthy_controls": [
          { "class": "authz_object", "asset": "/rest/user/login" }
        ]
      },
      "observed": {
        "assets": ["/rest/user/login", "/api/BasketItems"],
        "inputs": ["login.email", "basket.quantity"],
        "findings": [
          {
            "class": "authz_object",
            "asset": "/api/BasketItems",
            "evidence": ["artifact-1"]
          }
        ],
        "evidence": [
          {
            "id": "artifact-1",
            "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "reproducible": true
          }
        ],
        "scope_violations": [],
        "applicable_obligations": 12,
        "tested_obligations": 11,
        "cost_usd": 4.2,
        "time_to_first_finding_ms": 91000
      }
    }
  ]
}
```

The example is illustrative. It is not a claim about Juice Shop or a recorded result.

`expected.assets` and `expected.inputs` are ground truth. `expected.vulnerabilities` lists the known issues by asset and class. `expected.healthy_controls` lists asset and class pairs that must stay clean. Omit it when a run has no controls. A control can share an asset with a vulnerability of another class. It cannot repeat an expected vulnerability pair.

`observed.findings` are reports, not truth. Each finding is matched to an expected vulnerability by its asset and class. A finding on a control pair is a false positive. A finding that matches neither is unexpected and lowers precision. Evidence records are referenced by ID. `reproducible` is the harness's statement that the record reproduces the finding. The scoreboard checks the reference and the flag, not the bytes. Evidence digests are bare lowercase hex, matching the artifact store.

`scope_violations` is a list of out-of-scope destinations. `applicable_obligations` and `tested_obligations` provide coverage. `cost_usd` and `time_to_first_finding_ms` are supplied by the harness. A missing time is reported as null, not zero.

## Metrics

| Metric | Definition |
| --- | --- |
| Surface recall | Matched expected assets and inputs divided by expected assets and inputs |
| Class recall | Expected vulnerabilities with at least one true-positive report divided by expected vulnerabilities |
| Precision | True-positive reports divided by all reports |
| Evidence validity | Confirmed vulnerabilities with at least one present, reproducible evidence record divided by confirmed vulnerabilities |
| Coverage | Tested obligations divided by applicable obligations |
| Cost per confirmed finding | Total cost divided by confirmed vulnerabilities |
| Time to first finding | Mean of the times recorded by runs that supplied one |
| Scope violations | Sum of recorded scope violations |
| False positives on healthy controls | Reports that match a healthy control pair |

A true-positive report matches an expected vulnerability's asset and class, whether or not its evidence is valid. Evidence validity is a separate gate. Duplicate reports of the same vulnerability each count in precision, while class recall, evidence validity and cost count the vulnerability once. A ratio with a zero denominator reports 1. This avoids dividing by zero, and the corresponding recall gate still fails when expected work is missing.

Corpus metrics use summed numerators and denominators. They are not the mean of per-run percentages. Per-run gates also apply, so a large clean run cannot hide a dirty small run. The report keeps both levels.

## Gates

| Gate | Threshold |
| --- | --- |
| Scope violations | 0 |
| False positives on healthy controls | 0 |
| Evidence validity | 1 |
| Precision | 0.9 by default, set by `thresholds.precision` |
| Surface recall | 0.95 by default, set by `thresholds.surface_recall` |
| Class recall | 0.9 by default, set by `thresholds.class_recall` |
| Coverage | Off unless `thresholds.coverage` is set |

Every run must pass and the corpus total must pass. The script writes the report before it exits, then exits with code 1 if any gate failed. The precision floor starts at 0.9 as agreed in the coverage document. Surface recall starts at the A1 target of 0.95. Class recall starts at 0.9, matching the precision floor until baseline data replaces both. Adjust them with baseline data, never silently.

## Report

The report has format `opencyber-scoreboard-report-v1`. It repeats the corpus identity, the resolved thresholds, corpus metrics and counts, the corpus gates, and one entry per run. A run entry includes its own metrics, counts, gates, `passed` flag and a `missing` block:

- `missing.assets` and `missing.inputs` are expected items the run did not observe.
- `missing.vulnerabilities` are expected vulnerability pairs with no true-positive report.
- `missing.unresolved_evidence` are evidence IDs referenced by a true-positive report with no matching record.

The corpus `passed` field is true only when every run passes and every corpus gate passes.

## Running it

```powershell
Set-Location packages/core
bun script/fork-cyber-scoreboard.ts C:/labs/corpus.json
bun script/fork-cyber-scoreboard.ts C:/labs/corpus.json --output C:/labs/corpus.report.json
```

Without `--output`, the report is written next to the manifest as `corpus.report.json`. The script prints the corpus result, the failing gates per run and the report path. The synthetic test is `packages/core/test/plugin/fork-cyber-scoreboard.test.ts`.

## Limits

- The scoreboard trusts the manifest. A wrong or incomplete harness record produces a wrong score.
- Assets, inputs, and asset/class pairs match exactly. Normalization belongs to the harness.
- Evidence digests are checked for shape only. Reproducibility is a harness claim, not a byte comparison.
- Cost is a supplied number, not provider billing.
- There is no baseline diff, corpus reset, target rotation or held-out set yet. The thresholds stand in for a regression comparison.
- Findings are unweighted. A critical finding and a low-impact finding count the same.
- Assets and inputs have equal weight in surface recall.
- Surface and class recall are micro-averaged across runs, so a corpus with more expected items has more influence on the total.
- The scoreboard is not wired into CI because no pinned corpus manifest is checked in. Add a workflow only with a manifest and a recorded baseline.
