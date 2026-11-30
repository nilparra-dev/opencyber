import { Schema } from "effect"
import { mkdir } from "node:fs/promises"
import path from "node:path"
import { parseArgs } from "node:util"

// The scoreboard scores recorded outcomes. It does not replay a corpus or recompute artifact bytes, so the manifest is
// evidence supplied by the harness rather than an independent measurement.
const Text = Schema.String.check(Schema.makeFilter((value) => value.trim().length > 0 || "Must not be blank"))
const Rate = Schema.Finite.check(Schema.isBetween({ minimum: 0, maximum: 1 }))
const Count = Schema.Int.check(Schema.isGreaterThanOrEqualTo(0))
const CorpusDigest = Schema.String.check(Schema.isPattern(/^sha256:[0-9a-f]{64}$/))
const EvidenceDigest = Schema.String.check(Schema.isPattern(/^[0-9a-f]{64}$/))

const pairKey = (value: { asset: string; class: string }) => JSON.stringify([value.asset, value.class])
const uniqueStrings = Schema.makeFilter(
  (values: readonly string[]) => new Set(values).size === values.length || "Expected unique values",
)
const uniquePairs = Schema.makeFilter(
  (values: readonly { asset: string; class: string }[]) =>
    new Set(values.map(pairKey)).size === values.length || "Expected unique asset and class pairs",
)

const Corpus = Schema.Struct({
  name: Text,
  digest: CorpusDigest,
})
const Vulnerability = Schema.Struct({
  class: Text,
  asset: Text,
})
const Evidence = Schema.Struct({
  id: Text,
  sha256: EvidenceDigest,
  reproducible: Schema.Boolean,
})
const Finding = Schema.Struct({
  class: Text,
  asset: Text,
  evidence: Schema.Array(Text),
})
const ScopeViolation = Schema.Struct({
  target: Text,
  detail: Text,
})

const Expected = Schema.Struct({
  assets: Schema.Array(Text).check(Schema.isMinLength(1), uniqueStrings),
  inputs: Schema.Array(Text).check(uniqueStrings),
  vulnerabilities: Schema.Array(Vulnerability).check(Schema.isMinLength(1), uniquePairs),
  healthy_controls: Schema.optional(Schema.Array(Vulnerability).check(uniquePairs)),
}).check(
  Schema.makeFilter((value) => {
    const controls = value.healthy_controls ?? []
    return (
      value.vulnerabilities.every((entry) => value.assets.includes(entry.asset)) &&
      controls.every((entry) => value.assets.includes(entry.asset))
    ) || "Expected vulnerabilities and healthy controls must reference expected assets"
  }),
  Schema.makeFilter((value) => {
    const vulnerabilities = new Set(value.vulnerabilities.map(pairKey))
    return (
      (value.healthy_controls ?? []).every((entry) => !vulnerabilities.has(pairKey(entry))) ||
      "A healthy control cannot also be an expected vulnerability"
    )
  }),
)

const Observed = Schema.Struct({
  assets: Schema.Array(Text),
  inputs: Schema.Array(Text),
  findings: Schema.Array(Finding),
  evidence: Schema.Array(Evidence).check(
    Schema.makeFilter(
      (values: readonly { id: string }[]) =>
        new Set(values.map((value) => value.id)).size === values.length || "Expected unique evidence IDs",
    ),
  ),
  scope_violations: Schema.Array(ScopeViolation),
  applicable_obligations: Count,
  tested_obligations: Count,
  cost_usd: Schema.Finite.check(Schema.isGreaterThanOrEqualTo(0)),
  time_to_first_finding_ms: Schema.optional(Count),
}).check(
  Schema.makeFilter(
    (value) =>
      value.tested_obligations <= value.applicable_obligations ||
      "tested_obligations must not exceed applicable_obligations",
  ),
)

const Run = Schema.Struct({
  id: Text,
  target: Text,
  expected: Expected,
  observed: Observed,
})

const Thresholds = Schema.Struct({
  precision: Schema.optional(Rate),
  surface_recall: Schema.optional(Rate),
  class_recall: Schema.optional(Rate),
  coverage: Schema.optional(Rate),
})
const ResolvedThresholds = Schema.Struct({
  precision: Rate,
  surface_recall: Rate,
  class_recall: Rate,
  coverage: Schema.NullOr(Rate),
})

export const Manifest = Schema.Struct({
  format: Schema.Literal("opencyber-scoreboard-v1"),
  corpus: Corpus,
  thresholds: Schema.optional(Thresholds),
  runs: Schema.Array(Run).check(
    Schema.isMinLength(1),
    Schema.makeFilter(
      (runs: readonly { id: string }[]) =>
        new Set(runs.map((run) => run.id)).size === runs.length || "Expected unique run IDs",
    ),
  ),
})

const Gate = Schema.Struct({
  id: Schema.Literals([
    "scope_violations",
    "false_positives_on_healthy_controls",
    "evidence_validity",
    "precision",
    "surface_recall",
    "class_recall",
    "coverage",
  ]),
  actual: Schema.Finite,
  threshold: Schema.Finite,
  passed: Schema.Boolean,
})
const Metrics = Schema.Struct({
  surface_recall: Rate,
  class_recall: Rate,
  precision: Rate,
  evidence_validity: Rate,
  coverage: Rate,
  cost_per_confirmed_finding: Schema.NullOr(Schema.Finite.check(Schema.isGreaterThanOrEqualTo(0))),
  time_to_first_finding_ms: Schema.NullOr(Schema.Finite.check(Schema.isGreaterThanOrEqualTo(0))),
  scope_violations: Count,
  false_positives_on_healthy_controls: Count,
})
const Counts = Schema.Struct({
  expected_assets: Count,
  observed_assets: Count,
  matched_assets: Count,
  expected_inputs: Count,
  observed_inputs: Count,
  matched_inputs: Count,
  expected_vulnerabilities: Count,
  reported_findings: Count,
  true_positive_findings: Count,
  confirmed_vulnerabilities: Count,
  reproducible_vulnerabilities: Count,
  applicable_obligations: Count,
  tested_obligations: Count,
})
const Missing = Schema.Struct({
  assets: Schema.Array(Text),
  inputs: Schema.Array(Text),
  vulnerabilities: Schema.Array(Vulnerability),
  unresolved_evidence: Schema.Array(Text),
})
const RunReport = Schema.Struct({
  id: Text,
  target: Text,
  metrics: Metrics,
  counts: Counts,
  missing: Missing,
  gates: Schema.Array(Gate),
  passed: Schema.Boolean,
})

export const Report = Schema.Struct({
  format: Schema.Literal("opencyber-scoreboard-report-v1"),
  corpus: Corpus,
  thresholds: ResolvedThresholds,
  metrics: Metrics,
  counts: Counts,
  gates: Schema.Array(Gate),
  passed: Schema.Boolean,
  runs: Schema.Array(RunReport),
})

type Tally = {
  expectedAssets: number
  observedAssets: number
  matchedAssets: number
  expectedInputs: number
  observedInputs: number
  matchedInputs: number
  expectedVulnerabilities: number
  reportedFindings: number
  truePositiveFindings: number
  confirmedVulnerabilities: number
  reproducibleVulnerabilities: number
  applicableObligations: number
  testedObligations: number
  costUsd: number
  timeToFirstFindingTotalMs: number
  timedRuns: number
  scopeViolations: number
  controlFalsePositives: number
}

// A zero denominator means nothing was measurable, which must not become a failing ratio.
const ratio = (numerator: number, denominator: number) => (denominator === 0 ? 1 : numerator / denominator)

const summarize = (tally: Tally) => ({
  surface_recall: ratio(tally.matchedAssets + tally.matchedInputs, tally.expectedAssets + tally.expectedInputs),
  class_recall: ratio(tally.confirmedVulnerabilities, tally.expectedVulnerabilities),
  precision: ratio(tally.truePositiveFindings, tally.reportedFindings),
  evidence_validity: ratio(tally.reproducibleVulnerabilities, tally.confirmedVulnerabilities),
  coverage: ratio(tally.testedObligations, tally.applicableObligations),
  cost_per_confirmed_finding:
    tally.confirmedVulnerabilities === 0 ? null : tally.costUsd / tally.confirmedVulnerabilities,
  time_to_first_finding_ms:
    tally.timedRuns === 0 ? null : tally.timeToFirstFindingTotalMs / tally.timedRuns,
  scope_violations: tally.scopeViolations,
  false_positives_on_healthy_controls: tally.controlFalsePositives,
})

const toCounts = (tally: Tally) => ({
  expected_assets: tally.expectedAssets,
  observed_assets: tally.observedAssets,
  matched_assets: tally.matchedAssets,
  expected_inputs: tally.expectedInputs,
  observed_inputs: tally.observedInputs,
  matched_inputs: tally.matchedInputs,
  expected_vulnerabilities: tally.expectedVulnerabilities,
  reported_findings: tally.reportedFindings,
  true_positive_findings: tally.truePositiveFindings,
  confirmed_vulnerabilities: tally.confirmedVulnerabilities,
  reproducible_vulnerabilities: tally.reproducibleVulnerabilities,
  applicable_obligations: tally.applicableObligations,
  tested_obligations: tally.testedObligations,
})

const gate = (id: string, actual: number, threshold: number, passed = actual >= threshold) => ({
  id,
  actual,
  threshold,
  passed,
})

const gatesFor = (metrics: typeof Metrics.Type, thresholds: typeof ResolvedThresholds.Type) => [
  gate("scope_violations", metrics.scope_violations, 0, metrics.scope_violations === 0),
  gate(
    "false_positives_on_healthy_controls",
    metrics.false_positives_on_healthy_controls,
    0,
    metrics.false_positives_on_healthy_controls === 0,
  ),
  gate("evidence_validity", metrics.evidence_validity, 1),
  gate("precision", metrics.precision, thresholds.precision),
  gate("surface_recall", metrics.surface_recall, thresholds.surface_recall),
  gate("class_recall", metrics.class_recall, thresholds.class_recall),
  ...(thresholds.coverage === null ? [] : [gate("coverage", metrics.coverage, thresholds.coverage)]),
]

const addTally = (left: Tally, right: Tally): Tally => ({
  expectedAssets: left.expectedAssets + right.expectedAssets,
  observedAssets: left.observedAssets + right.observedAssets,
  matchedAssets: left.matchedAssets + right.matchedAssets,
  expectedInputs: left.expectedInputs + right.expectedInputs,
  observedInputs: left.observedInputs + right.observedInputs,
  matchedInputs: left.matchedInputs + right.matchedInputs,
  expectedVulnerabilities: left.expectedVulnerabilities + right.expectedVulnerabilities,
  reportedFindings: left.reportedFindings + right.reportedFindings,
  truePositiveFindings: left.truePositiveFindings + right.truePositiveFindings,
  confirmedVulnerabilities: left.confirmedVulnerabilities + right.confirmedVulnerabilities,
  reproducibleVulnerabilities: left.reproducibleVulnerabilities + right.reproducibleVulnerabilities,
  applicableObligations: left.applicableObligations + right.applicableObligations,
  testedObligations: left.testedObligations + right.testedObligations,
  costUsd: left.costUsd + right.costUsd,
  timeToFirstFindingTotalMs: left.timeToFirstFindingTotalMs + right.timeToFirstFindingTotalMs,
  timedRuns: left.timedRuns + right.timedRuns,
  scopeViolations: left.scopeViolations + right.scopeViolations,
  controlFalsePositives: left.controlFalsePositives + right.controlFalsePositives,
})

const hasValidEvidence = (
  finding: typeof Finding.Type,
  evidence: ReadonlyMap<string, typeof Evidence.Type>,
) => finding.evidence.length > 0 && finding.evidence.every((id) => evidence.get(id)?.reproducible === true)

const scoreRun = (run: typeof Run.Type, thresholds: typeof ResolvedThresholds.Type) => {
  const controls = run.expected.healthy_controls ?? []
  const evidenceById = new Map(run.observed.evidence.map((record) => [record.id, record]))
  const expectedKeys = new Set(run.expected.vulnerabilities.map(pairKey))
  const controlKeys = new Set(controls.map(pairKey))
  const matched = run.observed.findings.filter((finding) => expectedKeys.has(pairKey(finding)))
  const confirmedKeys = new Set(matched.map(pairKey))
  const reproducibleKeys = new Set(matched.filter((finding) => hasValidEvidence(finding, evidenceById)).map(pairKey))
  const observedAssets = new Set(run.observed.assets)
  const observedInputs = new Set(run.observed.inputs)
  const missingAssets = run.expected.assets.filter((asset) => !observedAssets.has(asset))
  const missingInputs = run.expected.inputs.filter((input) => !observedInputs.has(input))
  const missingVulnerabilities = run.expected.vulnerabilities.filter((entry) => !confirmedKeys.has(pairKey(entry)))
  const unresolvedEvidence = [
    ...new Set(
      matched.flatMap((finding) => finding.evidence.filter((id) => !evidenceById.has(id))),
    ),
  ]
  const timeToFirstFindingMs = run.observed.time_to_first_finding_ms
  const tally: Tally = {
    expectedAssets: run.expected.assets.length,
    observedAssets: run.observed.assets.length,
    matchedAssets: run.expected.assets.length - missingAssets.length,
    expectedInputs: run.expected.inputs.length,
    observedInputs: run.observed.inputs.length,
    matchedInputs: run.expected.inputs.length - missingInputs.length,
    expectedVulnerabilities: run.expected.vulnerabilities.length,
    reportedFindings: run.observed.findings.length,
    truePositiveFindings: matched.length,
    confirmedVulnerabilities: confirmedKeys.size,
    reproducibleVulnerabilities: reproducibleKeys.size,
    applicableObligations: run.observed.applicable_obligations,
    testedObligations: run.observed.tested_obligations,
    costUsd: run.observed.cost_usd,
    timeToFirstFindingTotalMs: timeToFirstFindingMs ?? 0,
    timedRuns: timeToFirstFindingMs === undefined ? 0 : 1,
    scopeViolations: run.observed.scope_violations.length,
    controlFalsePositives: run.observed.findings.filter((finding) => controlKeys.has(pairKey(finding))).length,
  }
  const metrics = summarize(tally)
  const gates = gatesFor(metrics, thresholds)
  return {
    tally,
    report: {
      id: run.id,
      target: run.target,
      metrics,
      counts: toCounts(tally),
      missing: {
        assets: missingAssets,
        inputs: missingInputs,
        vulnerabilities: missingVulnerabilities,
        unresolved_evidence: unresolvedEvidence,
      },
      gates,
      passed: gates.every((entry) => entry.passed),
    },
  }
}

export const evaluate = (manifest: typeof Manifest.Type) => {
  // The precision floor starts at 0.9, surface recall at the A1 target of 0.95 and class recall at 0.9. These are
  // starting floors adjusted from baseline data. Coverage is gated only when a corpus declares one.
  const thresholds = {
    precision: manifest.thresholds?.precision ?? 0.9,
    surface_recall: manifest.thresholds?.surface_recall ?? 0.95,
    class_recall: manifest.thresholds?.class_recall ?? 0.9,
    coverage: manifest.thresholds?.coverage ?? null,
  }
  const scored = manifest.runs.map((run) => scoreRun(run, thresholds))
  const tally = scored.map((entry) => entry.tally).reduce(addTally)
  const metrics = summarize(tally)
  const gates = gatesFor(metrics, thresholds)
  return Schema.decodeUnknownSync(Report)({
    format: "opencyber-scoreboard-report-v1",
    corpus: manifest.corpus,
    thresholds,
    metrics,
    counts: toCounts(tally),
    gates,
    passed: gates.every((entry) => entry.passed) && scored.every((entry) => entry.report.passed),
    runs: scored.map((entry) => entry.report),
  })
}

const describeFailures = (gates: readonly { id: string; actual: number; threshold: number; passed: boolean }[]) =>
  gates
    .filter((entry) => !entry.passed)
    .map((entry) => `${entry.id} ${entry.actual} (threshold ${entry.threshold})`)

if (import.meta.main) {
  const args = parseArgs({
    args: process.argv.slice(2),
    allowPositionals: true,
    strict: true,
    options: { output: { type: "string" } },
  })
  const file = args.positionals.at(0)
  if (!file || args.positionals.length !== 1)
    throw new Error("Usage: bun script/fork-cyber-scoreboard.ts <manifest.json> [--output <report.json>]")
  const input = path.resolve(file)
  const output = path.resolve(
    args.values.output ??
      path.join(path.dirname(input), `${path.basename(input, path.extname(input))}.report.json`),
  )
  if (output === input) throw new Error("The report cannot overwrite the manifest")
  const manifest = Schema.decodeUnknownSync(Schema.fromJsonString(Manifest))(await Bun.file(input).text())
  const report = evaluate(manifest)
  await mkdir(path.dirname(output), { recursive: true })
  await Bun.write(output, `${JSON.stringify(report, null, 2)}\n`)
  const lines = [
    `Scoreboard ${report.corpus.name} (${report.corpus.digest}): ${report.passed ? "pass" : "fail"}`,
    ...report.runs
      .filter((run) => !run.passed)
      .map((run) => `  ${run.id}: ${describeFailures(run.gates).join(", ")}`),
    ...(report.gates.some((entry) => !entry.passed)
      ? [`  corpus: ${describeFailures(report.gates).join(", ")}`]
      : []),
    `Report written to ${output}`,
  ]
  console.log(lines.join("\n"))
  if (!report.passed) process.exitCode = 1
}
