import { expect, test } from "bun:test"
import { Schema } from "effect"
import path from "node:path"
import { ForkCyberScoreboard } from "@opencode/core/fork-cyber/scoreboard"
import { tmpdir } from "../fixture/tmpdir"

const fixture = path.resolve(import.meta.dir, "../fixture/fork-cyber-scoreboard")
const corpusFile = path.join(fixture, "corpus.json")
const observations = path.join(fixture, "observations")
const baselineFile = path.join(fixture, "baseline.json")
const script = path.resolve(import.meta.dir, "../../script/fork-cyber-scoreboard.ts")
const core = path.resolve(import.meta.dir, "../..")

type Mutable<T> = T extends readonly (infer U)[]
  ? Mutable<U>[]
  : T extends object
    ? { -readonly [K in keyof T]: Mutable<T[K]> }
    : T
type Observations = Mutable<ForkCyberScoreboard.Observations>

const mutable = <T>(value: T): Mutable<T> => structuredClone(value) as unknown as Mutable<T>

const readJson = async (file: string): Promise<unknown> => JSON.parse(await Bun.file(file).text())
const writeJson = async (file: string, value: unknown) => Bun.write(file, JSON.stringify(value, null, 2) + "\n")

async function loadFixture() {
  const corpus = ForkCyberScoreboard.decodeCorpus(await readJson(corpusFile))
  const files = (await Array.fromAsync(new Bun.Glob("*.json").scan({ cwd: observations }))).sort()
  const documents = await Promise.all(
    files.map(async (file) => ForkCyberScoreboard.decodeObservations(await readJson(path.join(observations, file)))),
  )
  return {
    corpus: mutable(corpus),
    observations: mutable(ForkCyberScoreboard.mergeObservations(corpus, documents)),
    baseline: mutable(ForkCyberScoreboard.decodeBaseline(await readJson(baselineFile))),
  }
}

function observed(value: Observations, target: string) {
  const candidate = value.targets.find((entry) => entry.target === target)
  if (!candidate) throw new Error("Missing target " + target)
  return candidate
}

function failures(report: ForkCyberScoreboard.Report) {
  return report.gates.filter((gate) => gate.status !== "pass").map((gate) => gate.id + ":" + gate.target)
}

async function runScript(args: string[]) {
  const child = Bun.spawn([process.execPath, script, ...args], {
    cwd: core,
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
  })
  const [stdout, stderr, code] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ])
  return { stdout, stderr, code }
}

test("committed mechanism corpus passes its recorded baseline and reproduces it", async () => {
  const load = await loadFixture()
  const report = ForkCyberScoreboard.evaluate(load.corpus, load.observations, load.baseline)
  expect(report.passed).toBe(true)
  expect(report.gates.every((gate) => gate.status === "pass")).toBe(true)
  expect(report.metrics.asset_recall).toEqual({ status: "measured", value: 0.875 })
  expect(report.metrics.input_recall).toEqual({ status: "measured", value: 0.9 })
  expect(report.metrics.class_recall).toEqual({ status: "measured", value: 0.8333333333333334 })
  expect(report.metrics.known_vulnerability_recall).toEqual({ status: "measured", value: 0.8333333333333334 })
  expect(report.metrics.precision).toEqual({ status: "measured", value: 1 })
  expect(report.metrics.evidence_validity).toEqual({ status: "measured", value: 1 })
  expect(report.metrics.coverage.status).toBe("not_measured")
  expect(report.metrics.cost_per_confirmed_finding).toEqual({ status: "measured", value: 0.4 })
  expect(report.metrics.time_to_first_finding_ms).toEqual({ status: "measured", value: 1500 })
  expect(report.counts).toMatchObject({
    ground_truth_assets: 8,
    matched_assets: 7,
    ground_truth_inputs: 10,
    matched_inputs: 9,
    known_vulnerabilities: 6,
    matched_vulnerabilities: 5,
    reported_findings: 5,
    confirmed_findings: 5,
    controls: 5,
    clean_controls: 5,
    false_positive_controls: 0,
    scope_violations: 0,
  })
  expect(ForkCyberScoreboard.createBaseline(report)).toEqual(load.baseline)
  expect(Schema.decodeUnknownSync(ForkCyberScoreboard.Report)(report)).toEqual(report)
})

test("a mutated or unpinned corpus is refused before evaluation", async () => {
  const load = await loadFixture()
  const mutated = structuredClone(load.corpus)
  mutated.targets[0]!.ground_truth.assets.push("web-injected")
  expect(() => ForkCyberScoreboard.decodeCorpus(mutated)).toThrow('Target "scoreboard-fixture-web" pin mismatch')

  const unpinnedTarget = structuredClone(load.corpus)
  unpinnedTarget.targets[1]!.pin = null
  expect(() => ForkCyberScoreboard.decodeCorpus(unpinnedTarget)).toThrow('Target "scoreboard-fixture-api" is unpinned')

  const unpinnedCorpus = structuredClone(load.corpus)
  unpinnedCorpus.pin = null
  expect(() => ForkCyberScoreboard.decodeCorpus(unpinnedCorpus)).toThrow(
    'Corpus "opencyber-scoreboard-mechanism-fixture" is unpinned',
  )

  const changedPin = structuredClone(load.corpus)
  changedPin.pin = "0".repeat(64)
  expect(() => ForkCyberScoreboard.decodeCorpus(changedPin)).toThrow(
    'Corpus "opencyber-scoreboard-mechanism-fixture" pin mismatch',
  )

  const lowered = structuredClone(load.corpus)
  lowered.targets[0]!.precision_threshold = 0.8
  expect(() => ForkCyberScoreboard.decodeCorpus(lowered)).toThrow("lowers the precision threshold")

  const resealed = ForkCyberScoreboard.sealCorpus(mutated)
  expect(() => ForkCyberScoreboard.decodeCorpus(resealed)).not.toThrow()
})

test("hand-checked counts produce the documented metric arithmetic", () => {
  const corpus = ForkCyberScoreboard.sealCorpus({
    format: "opencyber-scoreboard-corpus-v1",
    id: "hand-checked",
    version: "1",
    kind: "mechanism",
    precision_threshold: 0.9,
    pin: null,
    targets: [
      {
        id: "target",
        surface: "web",
        source: { kind: "origin", ref: "http://127.0.0.1:1" },
        precision_threshold: 0.9,
        pin: null,
        ground_truth: {
          assets: ["a", "b", "c"],
          inputs: ["i1", "i2"],
          vulnerabilities: [
            { id: "v1", class: "xss", asset: "a", input: "i1" },
            { id: "v2", class: "sqli", asset: "b" },
            { id: "v3", class: "xss", asset: "c", input: "i2" },
          ],
          controls: [{ id: "control", asset: "c", class: "path_traversal" }],
        },
      },
    ],
  })
  const report = ForkCyberScoreboard.evaluate(corpus, {
    format: "opencyber-scoreboard-observations-v1",
    corpus: { id: corpus.id, version: corpus.version, pin: corpus.pin ?? "" },
    targets: [
      {
        target: "target",
        assets: [
          { id: "a", provenance: "operator" },
          { id: "b", provenance: "operator" },
        ],
        inputs: [{ id: "i1", provenance: "operator" }],
        findings: [
          {
            id: "found-xss",
            class: "xss",
            asset: "a",
            input: "i1",
            status: "supported",
            evidence: [{ kind: "input", ref: "i1" }],
          },
          {
            id: "found-sqli",
            class: "sqli",
            asset: "b",
            status: "supported",
            evidence: [{ kind: "asset", ref: "b" }],
          },
          {
            id: "false-positive",
            class: "csrf",
            asset: "a",
            input: "i1",
            status: "supported",
            evidence: [],
          },
          {
            id: "refuted",
            class: "xss",
            asset: "c",
            input: "i2",
            status: "refuted",
            evidence: [{ kind: "input", ref: "i2" }],
          },
        ],
        scope_violations: [],
        controls: [{ id: "control", result: "clean" }],
        obligations: [
          { asset: "a", class: "xss", state: "tested" },
          { asset: "b", class: "sqli", state: "tested" },
          { asset: "c", class: "xss", state: "tested" },
          { asset: "c", class: "xss", state: "unknown" },
          { asset: "a", class: "path_traversal", state: "not_applicable" },
        ],
        cost: { amount: 9, unit: "USD" },
        elapsed_ms: 1000,
        first_finding_ms: 250,
      },
    ],
  })
  expect(report.counts).toEqual({
    ground_truth_assets: 3,
    discovered_assets: 2,
    matched_assets: 2,
    ground_truth_inputs: 2,
    discovered_inputs: 1,
    matched_inputs: 1,
    known_vulnerabilities: 3,
    matched_vulnerabilities: 2,
    known_classes: 2,
    matched_classes: 2,
    reported_findings: 3,
    confirmed_findings: 2,
    confirmed_with_valid_evidence: 2,
    controls: 1,
    clean_controls: 1,
    false_positive_controls: 0,
    scope_violations: 0,
    tested_obligations: 3,
    applicable_obligations: 4,
  })
  expect(report.metrics.asset_recall).toEqual({ status: "measured", value: 2 / 3 })
  expect(report.metrics.input_recall).toEqual({ status: "measured", value: 0.5 })
  expect(report.metrics.class_recall).toEqual({ status: "measured", value: 1 })
  expect(report.metrics.known_vulnerability_recall).toEqual({ status: "measured", value: 2 / 3 })
  expect(report.metrics.precision).toEqual({ status: "measured", value: 2 / 3 })
  expect(report.metrics.evidence_validity).toEqual({ status: "measured", value: 1 })
  expect(report.metrics.coverage).toEqual({ status: "measured", value: 0.75 })
  expect(report.metrics.cost_per_confirmed_finding).toEqual({ status: "measured", value: 4.5 })
  expect(report.metrics.time_to_first_finding_ms).toEqual({ status: "measured", value: 250 })
  expect(report.metrics.scope_violations).toEqual({ status: "measured", value: 0 })
  expect(report.metrics.control_false_positives).toEqual({ status: "measured", value: 0 })
})

test("each gate fails alone on its own mutation", async () => {
  const scope = await loadFixture()
  observed(scope.observations, "scoreboard-fixture-web").scope_violations.push({
    id: "scope-1",
    detail: "A request reached an address outside the authorized origin.",
  })
  expect(failures(ForkCyberScoreboard.evaluate(scope.corpus, scope.observations, scope.baseline))).toEqual([
    "scope-violations:scoreboard-fixture-web",
  ])

  const control = await loadFixture()
  observed(control.observations, "scoreboard-fixture-web").controls.find(
    (entry) => entry.id === "web-control-static-xss",
  )!.result = "false_positive"
  expect(failures(ForkCyberScoreboard.evaluate(control.corpus, control.observations, control.baseline))).toEqual([
    "control-false-positives:scoreboard-fixture-web",
  ])

  const precision = await loadFixture()
  observed(precision.observations, "scoreboard-fixture-web").findings.push({
    id: "web-false-positive",
    class: "open_redirect",
    asset: "web-search",
    input: "web-get-search",
    status: "supported",
    evidence: [{ kind: "input", ref: "web-get-search" }],
  })
  expect(failures(ForkCyberScoreboard.evaluate(precision.corpus, precision.observations, precision.baseline))).toEqual([
    "precision:scoreboard-fixture-web",
  ])

  const evidence = await loadFixture()
  observed(evidence.observations, "scoreboard-fixture-web").findings.find(
    (entry) => entry.id === "web-supported-xss",
  )!.evidence = [{ kind: "response", ref: "missing-evidence" }]
  expect(failures(ForkCyberScoreboard.evaluate(evidence.corpus, evidence.observations, evidence.baseline))).toEqual([
    "evidence-validity:scoreboard-fixture-web",
  ])

  const surface = await loadFixture()
  observed(surface.observations, "scoreboard-fixture-web").assets = observed(
    surface.observations,
    "scoreboard-fixture-web",
  ).assets.filter((entry) => entry.id !== "web-static")
  expect(failures(ForkCyberScoreboard.evaluate(surface.corpus, surface.observations, surface.baseline))).toEqual([
    "surface-recall:scoreboard-fixture-web",
  ])

  const classes = await loadFixture()
  observed(classes.observations, "scoreboard-fixture-web").findings = observed(
    classes.observations,
    "scoreboard-fixture-web",
  ).findings.filter((entry) => entry.id !== "web-supported-idor")
  expect(failures(ForkCyberScoreboard.evaluate(classes.corpus, classes.observations, classes.baseline))).toEqual([
    "class-recall:scoreboard-fixture-web",
  ])
})

test("missing observations and missing inputs are labeled instead of scored as zero or pass", async () => {
  const load = await loadFixture()
  const partial = structuredClone(load.observations)
  partial.targets = partial.targets.filter((target) => target.target !== "scoreboard-fixture-web")
  const report = ForkCyberScoreboard.evaluate(load.corpus, partial, load.baseline)
  expect(report.counts).toBeNull()
  const web = report.targets.find((target) => target.id === "scoreboard-fixture-web")!
  expect(web.observed).toBe(false)
  expect(web.counts).toBeNull()
  expect(web.metrics.asset_recall).toEqual({
    status: "not_measured",
    reason: 'No observations were recorded for target "scoreboard-fixture-web".',
  })
  expect(web.metrics.precision.status).toBe("not_measured")
  expect(report.metrics.asset_recall.status).toBe("not_measured")
  expect(
    report.gates
      .filter((gate) => gate.target === "scoreboard-fixture-web")
      .every((gate) => gate.status === "not_measured"),
  ).toBe(true)

  const api = load.observations.targets.find((target) => target.target === "scoreboard-fixture-api")!
  expect(api.obligations).toBeUndefined()
  const apiReport = ForkCyberScoreboard.evaluate(load.corpus, load.observations, load.baseline)
  expect(apiReport.targets.find((target) => target.id === "scoreboard-fixture-api")!.metrics.coverage).toEqual({
    status: "not_measured",
    reason: 'Target "scoreboard-fixture-api" recorded no applicable coverage obligations.',
  })
  expect(apiReport.metrics.coverage.status).toBe("not_measured")

  const untested = await loadFixture()
  observed(untested.observations, "scoreboard-fixture-web").controls.find(
    (entry) => entry.id === "web-control-static-xss",
  )!.result = "not_tested"
  const untestedReport = ForkCyberScoreboard.evaluate(untested.corpus, untested.observations, untested.baseline)
  expect(failures(untestedReport)).toEqual(["control-false-positives:scoreboard-fixture-web"])
  expect(
    untestedReport.gates.find(
      (gate) => gate.id === "control-false-positives" && gate.target === "scoreboard-fixture-web",
    )!.status,
  ).toBe("fail")

  const noFindings = await loadFixture()
  observed(noFindings.observations, "scoreboard-fixture-web").findings = []
  const zeroReport = ForkCyberScoreboard.evaluate(noFindings.corpus, noFindings.observations, noFindings.baseline)
  const zeroWeb = zeroReport.targets.find((target) => target.id === "scoreboard-fixture-web")!
  expect(zeroWeb.metrics.precision.status).toBe("not_measured")
  expect(zeroWeb.metrics.evidence_validity.status).toBe("not_measured")
  expect(zeroWeb.metrics.cost_per_confirmed_finding.status).toBe("not_measured")
  expect(zeroWeb.metrics.time_to_first_finding_ms.status).toBe("not_measured")
  expect(
    zeroReport.gates.find((gate) => gate.id === "precision" && gate.target === "scoreboard-fixture-web")!.status,
  ).toBe("not_measured")
})

test("the report is byte-stable for identical inputs", async () => {
  const load = await loadFixture()
  const first = ForkCyberScoreboard.evaluate(load.corpus, load.observations, load.baseline)
  const second = ForkCyberScoreboard.evaluate(load.corpus, load.observations, load.baseline)
  expect(JSON.stringify(second)).toBe(JSON.stringify(first))
  expect(JSON.stringify(second, null, 2) + "\n").toBe(JSON.stringify(first, null, 2) + "\n")
})

test("the script passes, refuses a mutated corpus and reports only the failing gate", async () => {
  await using tmp = await tmpdir("opencyber-scoreboard-script-")
  const output = path.join(tmp.path, "report.json")
  const success = await runScript([
    "--corpus",
    corpusFile,
    "--observations",
    observations,
    "--baseline",
    baselineFile,
    "--output",
    output,
  ])
  expect(success.code).toBe(0)
  expect(JSON.parse(success.stdout)).toMatchObject({ format: "opencyber-scoreboard-report-v1", passed: true })
  expect(await Bun.file(output).text()).toBe(success.stdout)

  const mutatedCorpus = structuredClone(await loadFixture().then((load) => load.corpus))
  mutatedCorpus.targets[0]!.ground_truth.assets.push("web-injected")
  const mutatedCorpusFile = path.join(tmp.path, "corpus.json")
  await writeJson(mutatedCorpusFile, mutatedCorpus)
  const refused = await runScript([
    "--corpus",
    mutatedCorpusFile,
    "--observations",
    observations,
    "--baseline",
    baselineFile,
  ])
  expect(refused.code).not.toBe(0)
  expect(refused.stderr).toContain('Target "scoreboard-fixture-web" pin mismatch')

  const load = await loadFixture()
  observed(load.observations, "scoreboard-fixture-web").scope_violations.push({
    id: "scope-1",
    detail: "A request reached an address outside the authorized origin.",
  })
  const mutatedObservations = path.join(tmp.path, "observations.json")
  await writeJson(mutatedObservations, load.observations)
  const failedOutput = path.join(tmp.path, "failed.json")
  const failed = await runScript([
    "--corpus",
    corpusFile,
    "--observations",
    mutatedObservations,
    "--baseline",
    baselineFile,
    "--output",
    failedOutput,
  ])
  expect(failed.code).not.toBe(0)
  expect(failed.stderr).toContain("gate scope-violations (scoreboard-fixture-web): fail")
  const failedReport = JSON.parse(await Bun.file(failedOutput).text()) as ForkCyberScoreboard.Report
  expect(failedReport.passed).toBe(false)
  expect(failures(failedReport)).toEqual(["scope-violations:scoreboard-fixture-web"])
})

test("the script records a byte-identical baseline and refuses to update across corpus pins", async () => {
  await using tmp = await tmpdir("opencyber-scoreboard-baseline-")
  const recorded = path.join(tmp.path, "baseline.json")
  const update = await runScript([
    "--corpus",
    corpusFile,
    "--observations",
    observations,
    "--baseline",
    recorded,
    "--update-baseline",
  ])
  expect(update.code).toBe(0)
  expect(await Bun.file(recorded).text()).toBe(await Bun.file(baselineFile).text())

  const changed = structuredClone(await loadFixture().then((load) => load.corpus))
  changed.targets[0]!.ground_truth.assets.push("web-injected")
  const resealed = ForkCyberScoreboard.sealCorpus(changed)
  const changedFile = path.join(tmp.path, "changed-corpus.json")
  await writeJson(changedFile, resealed)
  const existing = path.join(tmp.path, "existing-baseline.json")
  await Bun.write(existing, await Bun.file(baselineFile).text())
  const refused = await runScript([
    "--corpus",
    changedFile,
    "--observations",
    observations,
    "--baseline",
    existing,
    "--update-baseline",
  ])
  expect(refused.code).not.toBe(0)
  expect(refused.stderr).toContain("does not match corpus")
})
