import { expect, test } from "bun:test"
import path from "node:path"
import { ForkCyberCoverageGate } from "@opencode/core/fork-cyber/coverage-gate"
import { tmpdir } from "../fixture/tmpdir"

const fixture = path.resolve(import.meta.dir, "../fixture/fork-cyber-coverage/report.json")
const script = path.resolve(import.meta.dir, "../../script/fork-cyber-coverage-gate.ts")
const core = path.resolve(import.meta.dir, "../..")

type Mutable<T> = T extends readonly (infer U)[]
  ? Mutable<U>[]
  : T extends object
    ? { -readonly [K in keyof T]: Mutable<T[K]> }
    : T
type Report = Mutable<ForkCyberCoverageGate.Report>

const mutable = (value: ForkCyberCoverageGate.Report): Report => structuredClone(value) as unknown as Report

const readJson = async (file: string): Promise<unknown> => JSON.parse(await Bun.file(file).text())
const writeJson = async (file: string, value: unknown) => Bun.write(file, JSON.stringify(value, null, 2) + "\n")
const load = async () => ForkCyberCoverageGate.decode(await readJson(fixture))
const mutate = async (change: (report: Report) => void) => {
  const report = mutable(await load())
  change(report)
  return report
}

const failures = (result: ForkCyberCoverageGate.Result) =>
  result.gates.filter((gate) => gate.status !== "pass").map((gate) => gate.id)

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

test("the committed coverage fixture passes every gate in the fixed order", async () => {
  const report = await load()
  const result = ForkCyberCoverageGate.evaluate(report)
  expect(result.passed).toBe(true)
  expect(result.gates.map((gate) => gate.id)).toEqual([
    "cells-sums",
    "totals-sums",
    "no-hidden-zero",
    "unknown-dispositions",
    "confirmed-reviews",
  ])
  expect(result.gates.every((gate) => gate.status === "pass")).toBe(true)
  expect(report.compiled).toBe(true)
  expect(report.total_obligations).toBe(3)
  expect(report.coverage.cells).toHaveLength(2)
  expect(report.coverage.cells.find((cell) => cell.class === "authz_object")).toMatchObject({
    applicable: 1,
    tested: 1,
    refuted: 1,
    unknown: 0,
  })
  expect(report.coverage.cells.find((cell) => cell.class === "authz_function")).toMatchObject({
    applicable: 2,
    tested: 0,
    unknown: 2,
    blocked: 1,
    not_started: 1,
  })
  expect(report.unknowns.items.map((item) => item.reason).sort()).toEqual(["blocked", "not_started"])
  for (const item of report.unknowns.items) {
    expect(item.class.length).toBeGreaterThan(0)
    expect(item.blocker.length).toBeGreaterThan(0)
    expect(item.next_action.length).toBeGreaterThan(0)
  }
  expect(JSON.stringify(ForkCyberCoverageGate.evaluate(await load()))).toBe(JSON.stringify(result))
})

test("each gate rejects its own corruption without weakening the others", async () => {
  const cells = await mutate((report) => {
    const cell = report.coverage.cells.find((candidate) => candidate.class === "authz_object")!
    cell.observed = 1
    report.coverage.totals.observed = 1
    report.coverage.by_class.authz_object!.observed = 1
  })
  expect(failures(ForkCyberCoverageGate.evaluate(cells))).toEqual(["cells-sums"])

  const totals = await mutate((report) => {
    report.coverage.totals.supported = 1
  })
  expect(failures(ForkCyberCoverageGate.evaluate(totals))).toEqual(["totals-sums"])

  const hiddenClass = await mutate((report) => {
    delete report.coverage.by_class.authz_object
  })
  expect(failures(ForkCyberCoverageGate.evaluate(hiddenClass))).toEqual(["totals-sums"])

  const hidden = await mutate((report) => {
    report.total_obligations = 4
  })
  expect(failures(ForkCyberCoverageGate.evaluate(hidden))).toEqual(["no-hidden-zero"])

  const empty = await mutate((report) => {
    report.coverage.cells = []
    report.coverage.by_class = {}
    report.coverage.totals = {
      applicable: 0,
      tested: 0,
      supported: 0,
      refuted: 0,
      observed: 0,
      inconclusive: 0,
      unknown: 0,
      blocked: 0,
      not_started: 0,
    }
    report.total_obligations = 0
    report.unknowns = {
      total: 0,
      by_reason: {},
      items: [],
      offset: 0,
      limit: 25,
      has_more: false,
      next_offset: null,
    }
    report.reviews = {
      confirmed: 0,
      independently_supported: 0,
      missing_count: 0,
      missing: [],
    }
  })
  expect(failures(ForkCyberCoverageGate.evaluate(empty))).toEqual(["no-hidden-zero"])

  const dispositions = await mutate((report) => {
    report.unknowns.by_reason.not_started = 0
  })
  expect(failures(ForkCyberCoverageGate.evaluate(dispositions))).toEqual(["unknown-dispositions"])

  const reviews = await mutate((report) => {
    report.reviews = {
      confirmed: 1,
      independently_supported: 0,
      missing_count: 1,
      missing: [
        {
          finding: "fixture-finding",
          revision: 1,
          reason: "No independent support review matches the current revision, validation and evidence",
        },
      ],
    }
  })
  expect(failures(ForkCyberCoverageGate.evaluate(reviews))).toEqual(["confirmed-reviews"])
})

test("an unknown without a disposition or a current cell is refused", async () => {
  const blank = await mutate((report) => {
    report.unknowns.items[0]!.next_action = "   "
  })
  expect(failures(ForkCyberCoverageGate.evaluate(blank))).toEqual(["unknown-dispositions"])

  const foreign = await mutate((report) => {
    report.unknowns.items[0]!.class = "mass_assignment"
  })
  expect(failures(ForkCyberCoverageGate.evaluate(foreign))).toEqual(["unknown-dispositions"])

  const paged = await mutate((report) => {
    report.unknowns.has_more = true
  })
  expect(failures(ForkCyberCoverageGate.evaluate(paged))).toEqual(["unknown-dispositions"])

  const negative = await mutate((report) => {
    report.coverage.cells[0]!.tested = -1
  })
  expect(failures(ForkCyberCoverageGate.evaluate(negative))).toEqual(["cells-sums", "totals-sums", "no-hidden-zero"])
})

test("the report without a finding aggregate omits confirmed-reviews instead of inventing one", async () => {
  const report = await mutate((value) => {
    delete value.reviews
  })
  const result = ForkCyberCoverageGate.evaluate(report)
  expect(result.passed).toBe(true)
  expect(result.gates.map((gate) => gate.id)).toEqual([
    "cells-sums",
    "totals-sums",
    "no-hidden-zero",
    "unknown-dispositions",
  ])
})

test("strict decoding refuses unknown fields and invalid counts", async () => {
  const report = await load()
  expect(ForkCyberCoverageGate.decode(report)).toEqual(report)
  expect(() => ForkCyberCoverageGate.decode({ ...report, hidden: true })).toThrow()
  expect(() => ForkCyberCoverageGate.decode({ ...report, total_obligations: -1 })).toThrow()
  expect(() =>
    ForkCyberCoverageGate.decode({
      ...report,
      coverage: { ...report.coverage, cells: [{ ...report.coverage.cells[0]!, applicable: 1.5 }] },
    }),
  ).toThrow()
})

test("the script passes the fixture, writes the output and fails a generated hiding report", async () => {
  await using tmp = await tmpdir("opencyber-coverage-gate-script-")
  const output = path.join(tmp.path, "gate.json")
  const success = await runScript(["--report", fixture, "--output", output])
  expect(success.code).toBe(0)
  expect(JSON.parse(success.stdout)).toMatchObject({ passed: true })
  expect(await Bun.file(output).text()).toBe(success.stdout)

  const totals = await mutate((report) => {
    report.coverage.totals.tested = 0
  })
  const totalsFile = path.join(tmp.path, "totals.json")
  await writeJson(totalsFile, totals)
  const failed = await runScript(["--report", totalsFile])
  expect(failed.code).toBe(1)
  expect(failed.stderr).toContain("gate totals-sums: fail")

  const unknownField = { ...(await load()), extra: true }
  const unknownFieldFile = path.join(tmp.path, "unknown-field.json")
  await writeJson(unknownFieldFile, unknownField)
  const refused = await runScript(["--report", unknownFieldFile])
  expect(refused.code).toBe(1)
  expect(refused.stdout).toBe("")
  expect(refused.stderr).toContain("coverage-gate:")

  const usage = await runScript([])
  expect(usage.code).toBe(1)
  expect(usage.stderr).toContain("Usage: bun script/fork-cyber-coverage-gate.ts")
})
