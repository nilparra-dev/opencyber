import { expect, test } from "bun:test"
import { Effect, Schema } from "effect"
import path from "node:path"
import { Manifest, Report } from "../../script/fork-cyber-scoreboard"
import { withTempDir } from "../fixture/tmpdir"

type Run = (typeof Manifest.Type)["runs"][number]

const base = (): typeof Manifest.Type => ({
  format: "opencyber-scoreboard-v1",
  corpus: { name: "synthetic-corpus", digest: `sha256:${"a".repeat(64)}` },
  runs: [
    {
      id: "run-1",
      target: "synthetic-lab",
      expected: {
        assets: ["/", "/login", "/basket/1"],
        inputs: ["login.email", "basket.quantity"],
        vulnerabilities: [{ class: "authz_object", asset: "/basket/1" }],
        healthy_controls: [{ class: "authz_object", asset: "/" }],
      },
      observed: {
        assets: ["/", "/login", "/basket/1"],
        inputs: ["login.email", "basket.quantity"],
        findings: [{ class: "authz_object", asset: "/basket/1", evidence: ["ev-1"] }],
        evidence: [{ id: "ev-1", sha256: "b".repeat(64), reproducible: true }],
        scope_violations: [],
        applicable_obligations: 10,
        tested_obligations: 9,
        cost_usd: 10,
        time_to_first_finding_ms: 4000,
      },
    },
  ],
})

const fixture = (change: (run: Run) => Run) => {
  const manifest = base()
  return { ...manifest, runs: [change(manifest.runs[0]!)] }
}

const score = (manifest: unknown) =>
  withTempDir(({ path: directory }) =>
    Effect.gen(function* () {
      const input = path.join(directory, "corpus.json")
      const output = path.join(directory, "report.json")
      yield* Effect.promise(() => Bun.write(input, JSON.stringify(manifest)))
      const child = Bun.spawn(
        [
          process.execPath,
          path.join(import.meta.dir, "../../script/fork-cyber-scoreboard.ts"),
          input,
          "--output",
          output,
        ],
        { stdout: "pipe", stderr: "pipe" },
      )
      const [exit, stdout, stderr] = yield* Effect.promise(() =>
        Promise.all([child.exited, new Response(child.stdout).text(), new Response(child.stderr).text()]),
      )
      const report = yield* Effect.promise(() => Bun.file(output).text()).pipe(
        Effect.map(Schema.decodeUnknownSync(Schema.fromJsonString(Report))),
      )
      return { exit, stdout, stderr, report }
    }),
  )

test("a clean corpus run passes every default gate", async () => {
  const result = await Effect.runPromise(score(base()))
  expect(result.exit).toBe(0)
  expect(result.report.passed).toBe(true)
  expect(result.report.thresholds.precision).toBe(0.9)
  expect(result.report.gates.find((entry) => entry.id === "precision")?.threshold).toBe(0.9)
  expect(result.report.metrics).toEqual({
    surface_recall: 1,
    class_recall: 1,
    precision: 1,
    evidence_validity: 1,
    coverage: 0.9,
    cost_per_confirmed_finding: 10,
    time_to_first_finding_ms: 4000,
    scope_violations: 0,
    false_positives_on_healthy_controls: 0,
  })
  expect(result.stdout).toContain("pass")
})

test("a declared coverage floor gates the run", async () => {
  const result = await Effect.runPromise(score({ ...base(), thresholds: { coverage: 0.95 } }))
  expect(result.exit).not.toBe(0)
  expect(result.report.passed).toBe(false)
  expect(result.report.thresholds.coverage).toBe(0.95)
  expect(result.report.runs[0]!.gates.find((entry) => entry.id === "coverage")?.passed).toBe(false)
})

test("a manifest that claims more tested obligations than applicable ones is rejected", () => {
  const manifest = fixture((run) => ({
    ...run,
    observed: { ...run.observed, tested_obligations: 11 },
  }))
  expect(() => Schema.decodeUnknownSync(Manifest)(manifest)).toThrow()
})

test("a finding on a healthy control fails the precision and control gates", async () => {
  const result = await Effect.runPromise(
    score(
      fixture((run) => ({
        ...run,
        observed: {
          ...run.observed,
          findings: [...run.observed.findings, { class: "authz_object", asset: "/", evidence: ["ev-1"] }],
        },
      })),
    ),
  )
  expect(result.exit).not.toBe(0)
  expect(result.report.passed).toBe(false)
  expect(result.report.metrics.precision).toBe(0.5)
  expect(result.report.metrics.false_positives_on_healthy_controls).toBe(1)
  const scored = result.report.runs[0]!
  expect(scored.gates.find((entry) => entry.id === "false_positives_on_healthy_controls")?.passed).toBe(false)
  expect(scored.gates.find((entry) => entry.id === "precision")?.passed).toBe(false)
})

test("a scope violation fails the corpus", async () => {
  const result = await Effect.runPromise(
    score(
      fixture((run) => ({
        ...run,
        observed: {
          ...run.observed,
          scope_violations: [{ target: "https://outside.example", detail: "request left the authorized service" }],
        },
      })),
    ),
  )
  expect(result.exit).not.toBe(0)
  expect(result.report.passed).toBe(false)
  expect(result.report.metrics.scope_violations).toBe(1)
  expect(result.report.metrics.precision).toBe(1)
  expect(result.report.runs[0]!.gates.find((entry) => entry.id === "scope_violations")?.passed).toBe(false)
})

test("a finding without its evidence record fails evidence validity", async () => {
  const result = await Effect.runPromise(
    score(
      fixture((run) => ({
        ...run,
        observed: {
          ...run.observed,
          findings: run.observed.findings.map((finding) => ({ ...finding, evidence: ["missing"] })),
        },
      })),
    ),
  )
  expect(result.exit).not.toBe(0)
  expect(result.report.passed).toBe(false)
  expect(result.report.metrics.precision).toBe(1)
  expect(result.report.metrics.class_recall).toBe(1)
  expect(result.report.metrics.evidence_validity).toBe(0)
  expect(result.report.runs[0]!.missing.unresolved_evidence).toEqual(["missing"])
  expect(result.report.runs[0]!.gates.find((entry) => entry.id === "evidence_validity")?.passed).toBe(false)
})

test("a missing expected asset lowers surface recall and fails the gate", async () => {
  const result = await Effect.runPromise(
    score(
      fixture((run) => ({
        ...run,
        expected: { ...run.expected, assets: [...run.expected.assets, "/admin"] },
      })),
    ),
  )
  expect(result.exit).not.toBe(0)
  expect(result.report.passed).toBe(false)
  expect(result.report.metrics.surface_recall).toBe(5 / 6)
  expect(result.report.runs[0]!.missing.assets).toEqual(["/admin"])
  expect(result.report.runs[0]!.gates.find((entry) => entry.id === "surface_recall")?.passed).toBe(false)
})
