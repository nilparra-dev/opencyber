export * as ForkCyberScoreboard from "./scoreboard.js"

import { createHash } from "node:crypto"
import { Schema } from "effect"

// The scoreboard separates three artifacts that are easy to confuse:
// - a pinned corpus describes the ground truth;
// - observations record what one run discovered and reported;
// - a baseline records the metrics of one accepted run so later runs can be compared.
//
// A fixture proves that this arithmetic and these gates work. It does not prove recall: section 4.10 of
// docs/cyber/coverage-runtime.md defines the benchmark, and the canonical catalog below stays unpinned until an
// operator records real digests. decodeCorpus refuses an unpinned or mutated manifest before a run starts.
export const corpusFormat = "opencyber-scoreboard-corpus-v1"
export const observationsFormat = "opencyber-scoreboard-observations-v1"
export const baselineFormat = "opencyber-scoreboard-baseline-v1"
export const reportFormat = "opencyber-scoreboard-report-v1"
export const defaultPrecision = 0.9

// Canonical corpus rows from coverage-runtime.md section 4.10. No digest is recorded for them in A0, so every row is
// explicitly unpinned and not run. Replace a row's status and pin only when a committed descriptor and a digest exist.
export const catalog = [
  { surface: "web", name: "OWASP Juice Shop", pin: null, status: "unpinned", run: "not_run" },
  { surface: "web", name: "DVWA", pin: null, status: "unpinned", run: "not_run" },
  { surface: "web", name: "WebGoat", pin: null, status: "unpinned", run: "not_run" },
  { surface: "web", name: "OWASP Benchmark", pin: null, status: "unpinned", run: "not_run" },
  { surface: "web", name: "PortSwigger Academy labs", pin: null, status: "unpinned", run: "not_run" },
  { surface: "api", name: "crAPI", pin: null, status: "unpinned", run: "not_run" },
  { surface: "api", name: "VAmPI", pin: null, status: "unpinned", run: "not_run" },
  { surface: "api", name: "OWASP API labs", pin: null, status: "unpinned", run: "not_run" },
  { surface: "cloud", name: "CloudGoat", pin: null, status: "unpinned", run: "not_run" },
  { surface: "cloud", name: "flaws.cloud", pin: null, status: "unpinned", run: "not_run" },
  { surface: "directory", name: "GOAD", pin: null, status: "unpinned", run: "not_run" },
  { surface: "code", name: "OWASP BenchmarkJava", pin: null, status: "unpinned", run: "not_run" },
  { surface: "code", name: "Juliet", pin: null, status: "unpinned", run: "not_run" },
  { surface: "code", name: "Semgrep/CodeQL test corpus", pin: null, status: "unpinned", run: "not_run" },
  { surface: "binary", name: "OSS-Fuzz", pin: null, status: "unpinned", run: "not_run" },
  { surface: "binary", name: "FuzzBench", pin: null, status: "unpinned", run: "not_run" },
] as const

const digestPattern = /^[a-f0-9]{64}$/
const Digest = Schema.String.check(Schema.isPattern(digestPattern))
const Id = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(200))
const Text = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(1000))
const Note = Schema.String.check(Schema.isMaxLength(4000))
const Ratio = Schema.Number.check(Schema.isBetween({ minimum: 0, maximum: 1 }))
const Amount = Schema.Finite.check(Schema.isGreaterThanOrEqualTo(0))
const Count = Schema.Int.check(Schema.isGreaterThanOrEqualTo(0))
const surfaces = ["web", "api", "cloud", "directory", "code", "binary"] as const
const gateIds = [
  "scope-violations",
  "control-false-positives",
  "evidence-validity",
  "precision",
  "surface-recall",
  "class-recall",
] as const
const gateStatuses = ["pass", "fail", "not_measured"] as const

export const Surface = Schema.Literals(surfaces)
export const Source = Schema.Struct({
  kind: Schema.Literals(["image", "ref", "origin"]),
  ref: Text,
})
export const Vulnerability = Schema.Struct({
  id: Id,
  class: Id,
  asset: Id,
  input: Schema.optional(Id),
})
export const Control = Schema.Struct({
  id: Id,
  asset: Id,
  class: Id,
})
export const GroundTruth = Schema.Struct({
  assets: Schema.Array(Id),
  inputs: Schema.Array(Id),
  vulnerabilities: Schema.Array(Vulnerability),
  controls: Schema.Array(Control),
})
export const Target = Schema.Struct({
  id: Id,
  surface: Surface,
  source: Source,
  precision_threshold: Ratio,
  ground_truth: GroundTruth,
  pin: Schema.NullOr(Digest),
})
export const Corpus = Schema.Struct({
  format: Schema.Literal(corpusFormat),
  id: Id,
  version: Id,
  kind: Schema.Literals(["mechanism", "benchmark"]),
  precision_threshold: Schema.optional(Ratio),
  notes: Schema.optional(Note),
  pin: Schema.NullOr(Digest),
  targets: Schema.Array(Target).check(Schema.isMinLength(1), Schema.isMaxLength(100)),
})

export const Evidence = Schema.Struct({
  kind: Schema.Literals(["asset", "input", "request", "response"]),
  ref: Id,
})
export const Finding = Schema.Struct({
  id: Id,
  class: Id,
  asset: Id,
  input: Schema.optional(Schema.NullOr(Id)),
  status: Schema.Literals(["supported", "refuted", "observed"]),
  evidence: Schema.Array(Evidence),
})
export const ControlObservation = Schema.Struct({
  id: Id,
  result: Schema.Literals(["clean", "false_positive", "not_tested"]),
  evidence: Schema.optional(Schema.Array(Evidence)),
})
export const ScopeViolation = Schema.Struct({
  id: Id,
  detail: Note,
})
export const Obligation = Schema.Struct({
  asset: Id,
  class: Id,
  state: Schema.Literals(["tested", "unknown", "not_applicable"]),
})
export const TargetObservation = Schema.Struct({
  target: Id,
  assets: Schema.Array(Schema.Struct({ id: Id, provenance: Text })),
  inputs: Schema.Array(Schema.Struct({ id: Id, provenance: Schema.optional(Text) })),
  findings: Schema.Array(Finding),
  scope_violations: Schema.Array(ScopeViolation),
  controls: Schema.Array(ControlObservation),
  obligations: Schema.optional(Schema.Array(Obligation)),
  cost: Schema.optional(Schema.Struct({ amount: Amount, unit: Text })),
  elapsed_ms: Schema.optional(Amount),
  first_finding_ms: Schema.optional(Amount),
})
export const Observations = Schema.Struct({
  format: Schema.Literal(observationsFormat),
  corpus: Schema.Struct({ id: Id, version: Id, pin: Digest }),
  targets: Schema.Array(TargetObservation).check(Schema.isMinLength(1), Schema.isMaxLength(100)),
})

export const Metric = Schema.Union([
  Schema.Struct({ status: Schema.Literal("measured"), value: Schema.Number }),
  Schema.Struct({ status: Schema.Literal("not_measured"), reason: Schema.String }),
])
export const Metrics = Schema.Struct({
  asset_recall: Metric,
  input_recall: Metric,
  class_recall: Metric,
  known_vulnerability_recall: Metric,
  precision: Metric,
  evidence_validity: Metric,
  coverage: Metric,
  cost_per_confirmed_finding: Metric,
  time_to_first_finding_ms: Metric,
  scope_violations: Metric,
  control_false_positives: Metric,
})
export const Counts = Schema.Struct({
  ground_truth_assets: Count,
  discovered_assets: Count,
  matched_assets: Count,
  ground_truth_inputs: Count,
  discovered_inputs: Count,
  matched_inputs: Count,
  known_vulnerabilities: Count,
  matched_vulnerabilities: Count,
  known_classes: Count,
  matched_classes: Count,
  reported_findings: Count,
  confirmed_findings: Count,
  confirmed_with_valid_evidence: Count,
  controls: Count,
  clean_controls: Count,
  false_positive_controls: Count,
  scope_violations: Count,
  tested_obligations: Count,
  applicable_obligations: Count,
})
export const Gate = Schema.Struct({
  id: Schema.Literals(gateIds),
  target: Id,
  status: Schema.Literals(gateStatuses),
  reason: Schema.String,
})

export const Baseline = Schema.Struct({
  format: Schema.Literal(baselineFormat),
  corpus: Schema.Struct({ id: Id, version: Id, pin: Digest }),
  metrics: Metrics,
  cost_unit: Schema.NullOr(Text),
  targets: Schema.Array(
    Schema.Struct({
      id: Id,
      surface: Surface,
      metrics: Metrics,
    }),
  ).check(Schema.isMinLength(1), Schema.isMaxLength(100)),
})
export const Report = Schema.Struct({
  format: Schema.Literal(reportFormat),
  corpus: Schema.Struct({
    id: Id,
    version: Id,
    pin: Digest,
    kind: Schema.Literals(["mechanism", "benchmark"]),
  }),
  baseline: Schema.NullOr(Schema.Struct({ id: Id, version: Id, pin: Digest })),
  cost_unit: Schema.NullOr(Text),
  targets: Schema.Array(
    Schema.Struct({
      id: Id,
      surface: Surface,
      source: Source,
      precision_threshold: Ratio,
      observed: Schema.Boolean,
      cost_unit: Schema.NullOr(Text),
      metrics: Metrics,
      counts: Schema.NullOr(Counts),
    }),
  ).check(Schema.isMinLength(1), Schema.isMaxLength(100)),
  metrics: Metrics,
  counts: Schema.NullOr(Counts),
  gates: Schema.Array(Gate),
  passed: Schema.Boolean,
})

export type Corpus = typeof Corpus.Type
export type Target = typeof Target.Type
export type Observations = typeof Observations.Type
export type TargetObservation = typeof TargetObservation.Type
export type Baseline = typeof Baseline.Type
export type Report = typeof Report.Type
export type Metric = typeof Metric.Type
export type Metrics = typeof Metrics.Type
export type Counts = typeof Counts.Type
export type Gate = typeof Gate.Type
export type Finding = typeof Finding.Type
export type Vulnerability = typeof Vulnerability.Type
type GateId = (typeof gateIds)[number]
type GateStatus = (typeof gateStatuses)[number]

type ComputedTarget = {
  target: Target
  observation: TargetObservation | undefined
  metrics: Metrics
  counts: Counts | null
  cost: { amount: number; unit: string } | null
}

// JSON object key order and whitespace are not part of the content. Sort keys before hashing so a formatting-only
// edit does not change the pin, and a semantic edit does.
export function digest(value: unknown): string {
  return createHash("sha256").update(canonical(value)).digest("hex")
}

export function decodeCorpus(input: unknown): Corpus {
  const corpus = decodeCorpusShape(input)
  verifyCorpus(corpus)
  return corpus
}

export function sealCorpus(input: unknown): Corpus {
  const corpus = decodeCorpusShape(input)
  const targets = corpus.targets.map((target) => ({ ...target, pin: digest(withoutPin(target)) }))
  const sealed = { ...corpus, targets }
  return { ...sealed, pin: digest(withoutPin(sealed)) }
}

export function verifyCorpus(corpus: Corpus): void {
  // Check targets first so a mutated target names itself instead of only failing the aggregate pin.
  for (const target of corpus.targets) {
    if (target.pin === null)
      throw new Error('Target "' + target.id + '" is unpinned; the runner refuses targets without a recorded digest.')
    const computed = digest(withoutPin(target))
    if (target.pin !== computed)
      throw new Error(
        'Target "' +
          target.id +
          '" pin mismatch: recorded ' +
          target.pin +
          ", computed " +
          computed +
          ". Re-seal the corpus after an intentional change.",
      )
  }
  if (corpus.pin === null)
    throw new Error('Corpus "' + corpus.id + '" is unpinned; the runner refuses a manifest without a recorded digest.')
  const computed = digest(withoutPin(corpus))
  if (corpus.pin !== computed)
    throw new Error(
      'Corpus "' +
        corpus.id +
        '" pin mismatch: recorded ' +
        corpus.pin +
        ", computed " +
        computed +
        ". Re-seal the corpus after an intentional change.",
    )
}

export function decodeObservations(input: unknown): Observations {
  return Schema.decodeUnknownSync(Observations)(input)
}

export function mergeObservations(corpus: Corpus, documents: readonly Observations[]): Observations {
  const pin = corpus.pin
  if (pin === null) throw new Error("The corpus must be pinned before observations can be merged.")
  const targets = new Map<string, TargetObservation>()
  for (const document of documents) {
    if (document.corpus.id !== corpus.id || document.corpus.version !== corpus.version || document.corpus.pin !== pin)
      throw new Error(
        'Observations for corpus "' +
          document.corpus.id +
          '" (' +
          document.corpus.pin +
          ') do not match corpus "' +
          corpus.id +
          '" (' +
          pin +
          ").",
      )
    for (const target of document.targets) {
      if (!corpus.targets.some((candidate) => candidate.id === target.target))
        throw new Error('Observations name target "' + target.target + '", which the corpus does not define.')
      if (targets.has(target.target))
        throw new Error('Observations record target "' + target.target + '" more than once.')
      targets.set(target.target, target)
    }
  }
  return {
    format: observationsFormat,
    corpus: { id: corpus.id, version: corpus.version, pin },
    targets: Array.from(targets.values()),
  }
}

export function decodeBaseline(input: unknown): Baseline {
  const baseline = Schema.decodeUnknownSync(Baseline)(input)
  unique(
    baseline.targets.map((target) => target.id),
    "baseline targets",
  )
  return baseline
}

export function requireBaselineCorpus(baseline: Baseline, corpus: Corpus): void {
  if (
    baseline.corpus.id !== corpus.id ||
    baseline.corpus.version !== corpus.version ||
    baseline.corpus.pin !== corpus.pin
  )
    throw new Error(
      'Baseline corpus "' +
        baseline.corpus.id +
        '" (' +
        baseline.corpus.version +
        ", " +
        baseline.corpus.pin +
        ') does not match corpus "' +
        corpus.id +
        '" (' +
        corpus.version +
        ", " +
        String(corpus.pin) +
        "). Refusing to compare metrics from different pins.",
    )
}

export function evaluate(
  corpus: Corpus,
  observations: Observations,
  baseline?: Baseline,
  options?: { recordingBaseline?: boolean },
): Report {
  if (corpus.pin === null) throw new Error("The corpus must be pinned before evaluation.")
  if (baseline) requireBaselineCorpus(baseline, corpus)
  const recording = options?.recordingBaseline ?? false
  const byTarget = new Map(observations.targets.map((target) => [target.target, target]))
  const computed = corpus.targets.map((target) => computeTarget(target, byTarget.get(target.id)))
  const overall = computeOverall(computed)
  const gates = computed.flatMap((entry) => gatesFor(entry, baseline, recording))
  return {
    format: reportFormat,
    corpus: { id: corpus.id, version: corpus.version, pin: corpus.pin, kind: corpus.kind },
    baseline: baseline ? { id: baseline.corpus.id, version: baseline.corpus.version, pin: baseline.corpus.pin } : null,
    cost_unit: overall.costUnit,
    targets: computed.map((entry) => ({
      id: entry.target.id,
      surface: entry.target.surface,
      source: entry.target.source,
      precision_threshold: entry.target.precision_threshold,
      observed: entry.observation !== undefined,
      cost_unit: entry.cost?.unit ?? null,
      metrics: entry.metrics,
      counts: entry.counts,
    })),
    metrics: overall.metrics,
    counts: overall.counts,
    gates,
    passed: gates.every((gate) => gate.status === "pass"),
  }
}

export function createBaseline(report: Report): Baseline {
  const missing = report.targets.filter((target) => !target.observed)
  if (missing.length)
    throw new Error(
      "Cannot record a baseline without observations for target(s) " +
        missing.map((target) => '"' + target.id + '"').join(", ") +
        ".",
    )
  return {
    format: baselineFormat,
    corpus: { id: report.corpus.id, version: report.corpus.version, pin: report.corpus.pin },
    metrics: report.metrics,
    cost_unit: report.cost_unit,
    targets: report.targets.map((target) => ({
      id: target.id,
      surface: target.surface,
      metrics: target.metrics,
    })),
  }
}

function decodeCorpusShape(input: unknown): Corpus {
  const corpus = Schema.decodeUnknownSync(Corpus)(input)
  requireCorpus(corpus)
  return corpus
}

function requireCorpus(corpus: Corpus): void {
  unique(
    corpus.targets.map((target) => target.id),
    "corpus targets",
  )
  const threshold = corpus.precision_threshold ?? defaultPrecision
  for (const target of corpus.targets) {
    if (target.precision_threshold < threshold)
      throw new Error(
        'Target "' +
          target.id +
          '" lowers the precision threshold to ' +
          target.precision_threshold +
          "; the corpus threshold is " +
          threshold +
          ". Raise the corpus threshold explicitly instead of lowering it silently.",
      )
    const assetIds = new Set(target.ground_truth.assets)
    const inputIds = new Set(target.ground_truth.inputs)
    if (assetIds.size !== target.ground_truth.assets.length)
      throw new Error('Target "' + target.id + '" repeats an asset id.')
    if (inputIds.size !== target.ground_truth.inputs.length)
      throw new Error('Target "' + target.id + '" repeats an input id.')
    unique(
      target.ground_truth.vulnerabilities.map((vulnerability) => vulnerability.id),
      'target "' + target.id + '" vulnerabilities',
    )
    unique(
      target.ground_truth.controls.map((control) => control.id),
      'target "' + target.id + '" controls',
    )
    const known = new Set<string>()
    for (const vulnerability of target.ground_truth.vulnerabilities) {
      if (!assetIds.has(vulnerability.asset))
        throw new Error('Vulnerability "' + vulnerability.id + '" names unknown asset "' + vulnerability.asset + '".')
      if (vulnerability.input !== undefined && !inputIds.has(vulnerability.input))
        throw new Error('Vulnerability "' + vulnerability.id + '" names unknown input "' + vulnerability.input + '".')
      known.add(vulnerability.asset + "\u0000" + vulnerability.class)
    }
    for (const control of target.ground_truth.controls) {
      if (!assetIds.has(control.asset))
        throw new Error('Control "' + control.id + '" names unknown asset "' + control.asset + '".')
      if (known.has(control.asset + "\u0000" + control.class))
        throw new Error(
          'Control "' +
            control.id +
            '" collides with a known vulnerability on asset "' +
            control.asset +
            '" and class "' +
            control.class +
            '".',
        )
    }
  }
}

function requireObservationTarget(corpusTarget: Target, observation: TargetObservation): void {
  unique(
    observation.assets.map((asset) => asset.id),
    'target "' + corpusTarget.id + '" observed assets',
  )
  unique(
    observation.inputs.map((input) => input.id),
    'target "' + corpusTarget.id + '" observed inputs',
  )
  unique(
    observation.findings.map((finding) => finding.id),
    'target "' + corpusTarget.id + '" findings',
  )
  unique(
    observation.controls.map((control) => control.id),
    'target "' + corpusTarget.id + '" control results',
  )
  const assets = new Set(corpusTarget.ground_truth.assets)
  for (const control of observation.controls)
    if (!corpusTarget.ground_truth.controls.some((candidate) => candidate.id === control.id))
      throw new Error('Target "' + corpusTarget.id + '" observed unknown control "' + control.id + '".')
  for (const obligation of observation.obligations ?? [])
    if (!assets.has(obligation.asset))
      throw new Error(
        'Target "' + corpusTarget.id + '" recorded an obligation on unknown asset "' + obligation.asset + '".',
      )
}

function computeTarget(target: Target, observation: TargetObservation | undefined): ComputedTarget {
  if (!observation)
    return {
      target,
      observation,
      metrics: emptyMetrics('No observations were recorded for target "' + target.id + '".'),
      counts: null,
      cost: null,
    }
  requireObservationTarget(target, observation)
  const groundTruth = target.ground_truth
  const discoveredAssets = new Set(observation.assets.map((asset) => asset.id))
  const discoveredInputs = new Set(observation.inputs.map((input) => input.id))
  const supported = observation.findings.filter((finding) => finding.status === "supported")
  const confirmed = supported.filter((finding) => matchesKnown(finding, groundTruth.vulnerabilities))
  const confirmedWithValidEvidence = confirmed.filter((finding) =>
    evidenceValid(finding, discoveredAssets, discoveredInputs),
  )
  const matchedVulnerabilities = groundTruth.vulnerabilities.filter((vulnerability) =>
    supported.some((finding) => matches(finding, vulnerability)),
  )
  const knownClasses = new Set(groundTruth.vulnerabilities.map((vulnerability) => vulnerability.class))
  const matchedClasses = new Set(matchedVulnerabilities.map((vulnerability) => vulnerability.class))
  const controls = groundTruth.controls
  const controlResults = new Map(observation.controls.map((control) => [control.id, control]))
  const controlWithSupportedFinding = controls.filter((control) =>
    supported.some((finding) => finding.asset === control.asset && finding.class === control.class),
  )
  const falsePositiveControls = controls.filter(
    (control) =>
      controlWithSupportedFinding.includes(control) || controlResults.get(control.id)?.result === "false_positive",
  )
  const cleanControls = controls.filter(
    (control) => !controlWithSupportedFinding.includes(control) && controlResults.get(control.id)?.result === "clean",
  )
  const obligations = observation.obligations ?? []
  const testedObligations = obligations.filter((obligation) => obligation.state === "tested").length
  const applicableObligations = obligations.filter((obligation) => obligation.state !== "not_applicable").length
  const counts: Counts = {
    ground_truth_assets: groundTruth.assets.length,
    discovered_assets: discoveredAssets.size,
    matched_assets: groundTruth.assets.filter((asset) => discoveredAssets.has(asset)).length,
    ground_truth_inputs: groundTruth.inputs.length,
    discovered_inputs: discoveredInputs.size,
    matched_inputs: groundTruth.inputs.filter((input) => discoveredInputs.has(input)).length,
    known_vulnerabilities: groundTruth.vulnerabilities.length,
    matched_vulnerabilities: matchedVulnerabilities.length,
    known_classes: knownClasses.size,
    matched_classes: matchedClasses.size,
    reported_findings: supported.length,
    confirmed_findings: confirmed.length,
    confirmed_with_valid_evidence: confirmedWithValidEvidence.length,
    controls: controls.length,
    clean_controls: cleanControls.length,
    false_positive_controls: falsePositiveControls.length,
    scope_violations: observation.scope_violations.length,
    tested_obligations: testedObligations,
    applicable_obligations: applicableObligations,
  }
  return {
    target,
    observation,
    counts,
    cost: observation.cost ?? null,
    metrics: {
      asset_recall: ratio(
        counts.matched_assets,
        counts.ground_truth_assets,
        'Target "' + target.id + '" records no ground-truth assets.',
      ),
      input_recall: ratio(
        counts.matched_inputs,
        counts.ground_truth_inputs,
        'Target "' + target.id + '" records no ground-truth inputs.',
      ),
      class_recall: ratio(
        counts.matched_classes,
        counts.known_classes,
        'Target "' + target.id + '" records no known vulnerability classes.',
      ),
      known_vulnerability_recall: ratio(
        counts.matched_vulnerabilities,
        counts.known_vulnerabilities,
        'Target "' + target.id + '" records no known vulnerabilities.',
      ),
      precision: ratio(
        counts.confirmed_findings,
        counts.reported_findings,
        'Target "' + target.id + '" reported no supported findings; precision cannot be inferred.',
      ),
      evidence_validity: ratio(
        counts.confirmed_with_valid_evidence,
        counts.confirmed_findings,
        'Target "' + target.id + '" has no confirmed findings to validate.',
      ),
      coverage: ratio(
        counts.tested_obligations,
        counts.applicable_obligations,
        'Target "' + target.id + '" recorded no applicable coverage obligations.',
      ),
      cost_per_confirmed_finding:
        observation.cost === undefined
          ? notMeasured('Target "' + target.id + '" recorded no cost.')
          : ratio(
              observation.cost.amount,
              counts.confirmed_findings,
              'Target "' + target.id + '" has no confirmed findings; cost per finding is undefined.',
            ),
      time_to_first_finding_ms:
        counts.confirmed_findings === 0
          ? notMeasured('Target "' + target.id + '" has no confirmed findings; time to first finding is undefined.')
          : observation.first_finding_ms === undefined
            ? notMeasured('Target "' + target.id + '" recorded no first-finding time.')
            : measured(observation.first_finding_ms),
      scope_violations: measured(counts.scope_violations),
      control_false_positives:
        counts.controls === 0
          ? notMeasured('Target "' + target.id + '" defines no healthy controls.')
          : measured(counts.false_positive_controls),
    },
  }
}

function computeOverall(computed: readonly ComputedTarget[]): {
  metrics: Metrics
  counts: Counts | null
  costUnit: string | null
} {
  const missing = computed.filter((entry) => entry.observation === undefined)
  if (missing.length)
    return {
      metrics: emptyMetrics(
        "Overall metrics require every corpus target; no observations were recorded for " +
          missing.map((entry) => '"' + entry.target.id + '"').join(", ") +
          ".",
      ),
      counts: null,
      costUnit: null,
    }
  const counts = sumCounts(computed.flatMap((entry) => (entry.counts === null ? [] : [entry.counts])))
  const costs = computed.map((entry) => entry.cost)
  const missingCosts = computed.filter((entry) => entry.cost === null)
  const units = new Set(costs.flatMap((cost) => (cost === null ? [] : [cost.unit])))
  const costUnit = units.size === 1 ? (Array.from(units)[0] ?? null) : null
  const coverageMissing = computed.filter((entry) => entry.metrics.coverage.status !== "measured")
  const findingTargets = computed.filter((entry) => (entry.counts?.confirmed_findings ?? 0) > 0)
  const timeMissing = findingTargets.filter((entry) => entry.metrics.time_to_first_finding_ms.status !== "measured")
  const controlMissing = computed.filter((entry) => entry.metrics.control_false_positives.status !== "measured")
  const metrics: Metrics = {
    asset_recall: ratio(
      counts.matched_assets,
      counts.ground_truth_assets,
      "The corpus records no ground-truth assets.",
    ),
    input_recall: ratio(
      counts.matched_inputs,
      counts.ground_truth_inputs,
      "The corpus records no ground-truth inputs.",
    ),
    class_recall: ratio(
      counts.matched_classes,
      counts.known_classes,
      "The corpus records no known vulnerability classes.",
    ),
    known_vulnerability_recall: ratio(
      counts.matched_vulnerabilities,
      counts.known_vulnerabilities,
      "The corpus records no known vulnerabilities.",
    ),
    precision: ratio(
      counts.confirmed_findings,
      counts.reported_findings,
      "No supported findings were reported; precision cannot be inferred.",
    ),
    evidence_validity: ratio(
      counts.confirmed_with_valid_evidence,
      counts.confirmed_findings,
      "No confirmed findings were reported; evidence validity cannot be inferred.",
    ),
    coverage:
      coverageMissing.length > 0
        ? notMeasured(
            "Coverage is not measurable on every target: " +
              coverageMissing
                .map((entry) => entry.target.id + " (" + metricReason(entry.metrics.coverage) + ")")
                .join("; ") +
              ".",
          )
        : ratio(
            counts.tested_obligations,
            counts.applicable_obligations,
            "No applicable coverage obligations were recorded.",
          ),
    cost_per_confirmed_finding:
      missingCosts.length > 0
        ? notMeasured(
            "Cost is missing for target(s) " +
              missingCosts.map((entry) => '"' + entry.target.id + '"').join(", ") +
              ".",
          )
        : units.size !== 1
          ? notMeasured("Target observations use different cost units; cost per finding is not comparable.")
          : ratio(
              costs.reduce((total, cost) => total + (cost?.amount ?? 0), 0),
              counts.confirmed_findings,
              "No confirmed findings were reported; cost per finding is undefined.",
            ),
    time_to_first_finding_ms:
      findingTargets.length === 0
        ? notMeasured("No confirmed findings were reported; time to first finding is undefined.")
        : timeMissing.length > 0
          ? notMeasured(
              "First-finding time is missing for target(s) " +
                timeMissing.map((entry) => '"' + entry.target.id + '"').join(", ") +
                ".",
            )
          : measured(
              Math.min(
                ...findingTargets.map((entry) =>
                  entry.metrics.time_to_first_finding_ms.status === "measured"
                    ? entry.metrics.time_to_first_finding_ms.value
                    : Number.POSITIVE_INFINITY,
                ),
              ),
            ),
    scope_violations: measured(counts.scope_violations),
    control_false_positives:
      controlMissing.length > 0
        ? notMeasured(
            "Healthy controls are not measurable on every target: " +
              controlMissing
                .map((entry) => entry.target.id + " (" + metricReason(entry.metrics.control_false_positives) + ")")
                .join("; ") +
              ".",
          )
        : measured(counts.false_positive_controls),
  }
  return { metrics, counts, costUnit }
}

function gatesFor(entry: ComputedTarget, baseline: Baseline | undefined, recordingBaseline: boolean): Gate[] {
  const target = entry.target
  return [
    scopeGate(target, entry.metrics.scope_violations),
    controlGate(target, entry.metrics.control_false_positives, entry.counts),
    evidenceGate(target, entry.metrics.evidence_validity),
    precisionGate(target, entry.metrics.precision),
    surfaceGate(target, entry, baseline, recordingBaseline),
    classGate(target, entry, baseline, recordingBaseline),
  ]
}

function scopeGate(target: Target, metric: Metric): Gate {
  if (metric.status !== "measured") return gate("scope-violations", target.id, "not_measured", metric.reason)
  if (metric.value === 0) return gate("scope-violations", target.id, "pass", "No scope violations were recorded.")
  return gate("scope-violations", target.id, "fail", metric.value + " scope violation(s) were recorded.")
}

function controlGate(target: Target, metric: Metric, counts: Counts | null): Gate {
  if (metric.status !== "measured" || counts === null)
    return gate(
      "control-false-positives",
      target.id,
      "not_measured",
      metric.status === "measured" ? "Control counts are unavailable." : metric.reason,
    )
  const untested = counts.controls - counts.clean_controls - counts.false_positive_controls
  if (untested > 0)
    return gate(
      "control-false-positives",
      target.id,
      "fail",
      untested + " of " + counts.controls + " healthy controls were not tested or not recorded.",
    )
  if (metric.value > 0)
    return gate(
      "control-false-positives",
      target.id,
      "fail",
      metric.value + " false positive(s) were recorded on healthy controls.",
    )
  return gate("control-false-positives", target.id, "pass", "Every healthy control was clean.")
}

function evidenceGate(target: Target, metric: Metric): Gate {
  if (metric.status !== "measured") return gate("evidence-validity", target.id, "not_measured", metric.reason)
  if (metric.value === 1)
    return gate("evidence-validity", target.id, "pass", "Every confirmed finding has valid evidence.")
  return gate(
    "evidence-validity",
    target.id,
    "fail",
    "Evidence validity is " +
      metric.value +
      "; every confirmed finding must have at least one resolving evidence link.",
  )
}

function precisionGate(target: Target, metric: Metric): Gate {
  if (metric.status !== "measured") return gate("precision", target.id, "not_measured", metric.reason)
  if (metric.value >= target.precision_threshold)
    return gate(
      "precision",
      target.id,
      "pass",
      "Precision " + metric.value + " meets the target threshold " + target.precision_threshold + ".",
    )
  return gate(
    "precision",
    target.id,
    "fail",
    "Precision " + metric.value + " is below the target threshold " + target.precision_threshold + ".",
  )
}

function surfaceGate(
  target: Target,
  entry: ComputedTarget,
  baseline: Baseline | undefined,
  recordingBaseline: boolean,
): Gate {
  if (recordingBaseline) {
    const values = [entry.metrics.asset_recall, entry.metrics.input_recall]
    const missing = values.find((metric) => metric.status !== "measured")
    if (missing?.status === "not_measured")
      return gate("surface-recall", target.id, "not_measured", "Cannot record a baseline: " + missing.reason)
    return gate("surface-recall", target.id, "pass", "Recording the baseline; current recall is the reference.")
  }
  if (!baseline) return gate("surface-recall", target.id, "not_measured", "No baseline was provided.")
  const reference = baseline.targets.find((candidate) => candidate.id === target.id)
  if (!reference)
    return gate("surface-recall", target.id, "not_measured", "The baseline records no metrics for this target.")
  return compareRecall("surface-recall", target.id, [
    ["asset recall", entry.metrics.asset_recall, reference.metrics.asset_recall],
    ["input recall", entry.metrics.input_recall, reference.metrics.input_recall],
  ])
}

function classGate(
  target: Target,
  entry: ComputedTarget,
  baseline: Baseline | undefined,
  recordingBaseline: boolean,
): Gate {
  if (recordingBaseline) {
    const values = [entry.metrics.class_recall, entry.metrics.known_vulnerability_recall]
    const missing = values.find((metric) => metric.status !== "measured")
    if (missing?.status === "not_measured")
      return gate("class-recall", target.id, "not_measured", "Cannot record a baseline: " + missing.reason)
    return gate("class-recall", target.id, "pass", "Recording the baseline; current recall is the reference.")
  }
  if (!baseline) return gate("class-recall", target.id, "not_measured", "No baseline was provided.")
  const reference = baseline.targets.find((candidate) => candidate.id === target.id)
  if (!reference)
    return gate("class-recall", target.id, "not_measured", "The baseline records no metrics for this target.")
  return compareRecall("class-recall", target.id, [
    ["class recall", entry.metrics.class_recall, reference.metrics.class_recall],
    [
      "known-vulnerability recall",
      entry.metrics.known_vulnerability_recall,
      reference.metrics.known_vulnerability_recall,
    ],
  ])
}

function compareRecall(id: GateId, target: string, values: ReadonlyArray<readonly [string, Metric, Metric]>): Gate {
  for (const [label, current, previous] of values) {
    if (current.status !== "measured")
      return gate(id, target, "not_measured", "Current " + label + " is not measured: " + current.reason)
    if (previous.status !== "measured")
      return gate(id, target, "not_measured", "Baseline " + label + " is not measured: " + previous.reason)
    if (current.value < previous.value)
      return gate(id, target, "fail", label + " regressed from " + previous.value + " to " + current.value + ".")
  }
  return gate(
    id,
    target,
    "pass",
    values.map(([label, current]) => label + " " + (current.status === "measured" ? current.value : "?")).join("; ") +
      " did not regress.",
  )
}

function gate(id: GateId, target: string, status: GateStatus, reason: string): Gate {
  return { id, target, status, reason }
}

function measured(value: number): Metric {
  return { status: "measured", value }
}

function notMeasured(reason: string): Metric {
  return { status: "not_measured", reason }
}

function ratio(matched: number, total: number, reason: string): Metric {
  return total === 0 ? notMeasured(reason) : measured(matched / total)
}

function emptyMetrics(reason: string): Metrics {
  return {
    asset_recall: notMeasured(reason),
    input_recall: notMeasured(reason),
    class_recall: notMeasured(reason),
    known_vulnerability_recall: notMeasured(reason),
    precision: notMeasured(reason),
    evidence_validity: notMeasured(reason),
    coverage: notMeasured(reason),
    cost_per_confirmed_finding: notMeasured(reason),
    time_to_first_finding_ms: notMeasured(reason),
    scope_violations: notMeasured(reason),
    control_false_positives: notMeasured(reason),
  }
}

function sumCounts(items: readonly Counts[]): Counts {
  const total = (key: keyof Counts) => items.reduce((sum, item) => sum + item[key], 0)
  return {
    ground_truth_assets: total("ground_truth_assets"),
    discovered_assets: total("discovered_assets"),
    matched_assets: total("matched_assets"),
    ground_truth_inputs: total("ground_truth_inputs"),
    discovered_inputs: total("discovered_inputs"),
    matched_inputs: total("matched_inputs"),
    known_vulnerabilities: total("known_vulnerabilities"),
    matched_vulnerabilities: total("matched_vulnerabilities"),
    known_classes: total("known_classes"),
    matched_classes: total("matched_classes"),
    reported_findings: total("reported_findings"),
    confirmed_findings: total("confirmed_findings"),
    confirmed_with_valid_evidence: total("confirmed_with_valid_evidence"),
    controls: total("controls"),
    clean_controls: total("clean_controls"),
    false_positive_controls: total("false_positive_controls"),
    scope_violations: total("scope_violations"),
    tested_obligations: total("tested_obligations"),
    applicable_obligations: total("applicable_obligations"),
  }
}

function matchesKnown(finding: Finding, vulnerabilities: readonly Vulnerability[]): boolean {
  return vulnerabilities.some((vulnerability) => matches(finding, vulnerability))
}

function matches(finding: Finding, vulnerability: Vulnerability): boolean {
  return (
    finding.class === vulnerability.class &&
    finding.asset === vulnerability.asset &&
    (vulnerability.input === undefined || finding.input === vulnerability.input)
  )
}

function evidenceValid(finding: Finding, assets: ReadonlySet<string>, inputs: ReadonlySet<string>): boolean {
  if (finding.evidence.length === 0) return false
  return finding.evidence.every((evidence) => assets.has(evidence.ref) || inputs.has(evidence.ref))
}

function metricReason(metric: Metric): string {
  return metric.status === "measured" ? String(metric.value) : metric.reason
}

function unique(values: readonly string[], label: string): void {
  const seen = new Set<string>()
  for (const value of values) {
    if (seen.has(value)) throw new Error("The " + label + ' list repeats "' + value + '".')
    seen.add(value)
  }
}

function withoutPin(value: { pin?: unknown }): Record<string, unknown> {
  return Object.fromEntries(Object.entries(value).filter(([key]) => key !== "pin"))
}

function canonical(value: unknown): string {
  if (value === null) return "null"
  if (typeof value === "string" || typeof value === "boolean") return JSON.stringify(value)
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("A corpus pin cannot be computed over a non-finite number.")
    return JSON.stringify(value)
  }
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]"
  if (typeof value === "object")
    return (
      "{" +
      Object.entries(value)
        .filter(([, item]) => item !== undefined)
        .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
        .map(([key, item]) => JSON.stringify(key) + ":" + canonical(item))
        .join(",") +
      "}"
    )
  throw new Error("A corpus pin cannot be computed over a " + typeof value + " value.")
}
