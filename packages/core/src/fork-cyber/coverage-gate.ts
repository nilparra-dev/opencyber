export * as ForkCyberCoverageGate from "./coverage-gate.js"

import { Schema } from "effect"

// A5 coverage report gates (coverage-runtime.md section 4.9; docs/cyber/coverage.md). The gates are pure and
// deterministic: one report in, the same gates in the same order out. They never read storage, send traffic or
// measure recall. They refuse a report whose own aggregates hide tested work, unknowns or a cell.
//
// The scoreboard remains the A0 regression gate for recall and precision. These gates protect the coverage
// projection, not a capability claim.

export const reportFormat = "opencyber-obligations-report-v1"
export const gateIds = [
  "cells-sums",
  "totals-sums",
  "no-hidden-zero",
  "unknown-dispositions",
  "confirmed-reviews",
] as const
export type GateId = (typeof gateIds)[number]

const Count = Schema.Int.check(Schema.isGreaterThanOrEqualTo(0))
const Text = Schema.String
const Id = Schema.String.check(Schema.isMinLength(1))

const fields = [
  "applicable",
  "tested",
  "supported",
  "refuted",
  "observed",
  "inconclusive",
  "unknown",
  "blocked",
  "not_started",
] as const

export const Counts = Schema.Struct({
  applicable: Count,
  tested: Count,
  supported: Count,
  refuted: Count,
  observed: Count,
  inconclusive: Count,
  unknown: Count,
  blocked: Count,
  not_started: Count,
})
export type Counts = typeof Counts.Type

export const Cell = Schema.Struct({
  asset: Id,
  locator: Text,
  label: Text,
  class: Id,
  ...Counts.fields,
})
export type Cell = typeof Cell.Type

export const UnknownItem = Schema.Struct({
  seq: Count,
  owner: Text,
  obligation: Schema.NullOr(Text),
  asset: Schema.NullOr(Text),
  class: Text,
  reason: Text,
  blocker: Text,
  next_action: Text,
  source: Text,
  created_at: Count,
  locator: Schema.NullOr(Text),
  asset_label: Schema.NullOr(Text),
})
export type UnknownItem = typeof UnknownItem.Type

export const Reviews = Schema.Struct({
  confirmed: Count,
  independently_supported: Count,
  missing_count: Count,
  missing: Schema.Array(
    Schema.Struct({
      finding: Id,
      revision: Count,
      reason: Text,
    }),
  ),
})
export type Reviews = typeof Reviews.Type

export const Report = Schema.Struct({
  format: Schema.Literal(reportFormat),
  status: Schema.optional(Schema.Literals(["evaluated", "not_evaluated"])),
  evaluated: Schema.optional(Schema.Boolean),
  reason: Schema.optional(Text),
  compiled: Schema.Boolean,
  total_obligations: Count,
  coverage: Schema.Struct({
    totals: Counts,
    by_class: Schema.Record(Schema.String, Counts),
    cells: Schema.Array(Cell),
  }),
  rule_packs: Schema.Array(
    Schema.Struct({
      id: Id,
      version: Count,
      sha256: Text,
      reviewed_by: Text,
      reviewed_at: Text,
    }),
  ),
  unknowns: Schema.Struct({
    total: Count,
    by_reason: Schema.Record(Schema.String, Count),
    items: Schema.Array(UnknownItem),
    offset: Count,
    limit: Count,
    has_more: Schema.Boolean,
    next_offset: Schema.NullOr(Count),
  }),
  limitations: Schema.Array(Text),
  // The obligations report does not carry findings. cyber_report merges this aggregate from store.report before it
  // evaluates the gates, so a real report always runs confirmed-reviews.
  reviews: Schema.optional(Reviews),
})
export type Report = typeof Report.Type

export type Gate = {
  id: GateId
  status: "pass" | "fail"
  reason: string
  metrics: Record<string, number>
}

export type Result = {
  passed: boolean
  gates: Array<Gate>
}

const dispositions = new Set(["not_started", "blocked", "inconclusive", "control_failure"])
const missingLimit = 25

// A strict decode is the script's entry point: an unknown field or a negative or non-integer count is refused
// before any gate runs. The tool passes the store's typed report directly.
export function decode(input: unknown): Report {
  return Schema.decodeUnknownSync(Report, { onExcessProperty: "error" })(input)
}

export function evaluate(report: Report): Result {
  const gates = [
    cellsSums(report),
    totalsSums(report),
    noHiddenZero(report),
    unknownDispositions(report),
    confirmedReviews(report),
  ].filter((gate): gate is Gate => gate !== undefined)
  return { passed: gates.every((gate) => gate.status === "pass"), gates }
}

function cellsSums(report: Report): Gate {
  const issues: string[] = []
  for (const cell of report.coverage.cells) {
    const label = cell.asset + "/" + cell.class
    for (const field of fields) {
      const problem = countProblem(cell[field])
      if (problem !== null) issues.push("cell " + label + " field " + field + " " + problem)
    }
    if (cell.applicable !== cell.tested + cell.unknown)
      issues.push(
        "cell " + label + " applicable " + cell.applicable + " != tested " + cell.tested + " + unknown " + cell.unknown,
      )
    if (cell.tested !== cell.supported + cell.refuted + cell.observed)
      issues.push(
        "cell " +
          label +
          " tested " +
          cell.tested +
          " != supported " +
          cell.supported +
          " + refuted " +
          cell.refuted +
          " + observed " +
          cell.observed,
      )
    if (cell.unknown !== cell.blocked + cell.not_started + cell.inconclusive)
      issues.push(
        "cell " +
          label +
          " unknown " +
          cell.unknown +
          " != blocked " +
          cell.blocked +
          " + not_started " +
          cell.not_started +
          " + inconclusive " +
          cell.inconclusive,
      )
  }
  return gate(
    "cells-sums",
    issues,
    { cells: report.coverage.cells.length },
    report.coverage.cells.length +
      " cells satisfy applicable = tested + unknown, tested = supported + refuted + observed and unknown = blocked + not_started + inconclusive.",
  )
}

function totalsSums(report: Report): Gate {
  const issues: string[] = []
  const totals = report.coverage.totals
  for (const field of fields) {
    const problem = countProblem(totals[field])
    if (problem !== null) issues.push("totals field " + field + " " + problem)
  }
  const expected = sumCells(report.coverage.cells)
  for (const field of fields)
    if (totals[field] !== expected[field])
      issues.push("totals " + field + " " + totals[field] + " != cells " + expected[field])
  const classes = new Map<string, MutableCounts>()
  for (const cell of report.coverage.cells) {
    const value = classes.get(cell.class) ?? emptyCounts()
    for (const field of fields) value[field] += cell[field]
    classes.set(cell.class, value)
  }
  for (const [name, value] of classes) {
    const recorded = report.coverage.by_class[name]
    if (recorded === undefined) {
      issues.push("by_class omits class " + name)
      continue
    }
    for (const field of fields)
      if (recorded[field] !== value[field])
        issues.push("by_class " + name + " " + field + " " + recorded[field] + " != cells " + value[field])
  }
  for (const [name, value] of Object.entries(report.coverage.by_class)) {
    if (!classes.has(name)) issues.push("by_class records class " + name + ", which has no cell")
    for (const field of fields) {
      const problem = countProblem(value[field])
      if (problem !== null) issues.push("by_class " + name + " field " + field + " " + problem)
    }
  }
  return gate(
    "totals-sums",
    issues,
    { cells: report.coverage.cells.length, classes: classes.size },
    "Totals and every by_class aggregate equal the sum of their cells.",
  )
}

function noHiddenZero(report: Report): Gate {
  const issues: string[] = []
  const total = report.total_obligations
  const problem = countProblem(total)
  if (problem !== null) issues.push("total_obligations " + problem)
  if (report.compiled !== total > 0)
    issues.push("compiled " + String(report.compiled) + " != total_obligations > 0 (" + total + ")")
  if (report.coverage.totals.applicable !== total)
    issues.push("totals.applicable " + report.coverage.totals.applicable + " != total_obligations " + total)
  let applicable = 0
  for (const cell of report.coverage.cells) {
    applicable += cell.applicable
    if (cell.applicable > 0 && cell.tested + cell.unknown !== cell.applicable)
      issues.push(
        "cell " +
          cell.asset +
          "/" +
          cell.class +
          " applicable " +
          cell.applicable +
          " but tested " +
          cell.tested +
          " + unknown " +
          cell.unknown +
          " = " +
          (cell.tested + cell.unknown),
      )
  }
  if (report.coverage.totals.applicable !== applicable)
    issues.push("totals.applicable " + report.coverage.totals.applicable + " != cell applicable sum " + applicable)
  if (report.coverage.cells.length === 0) {
    if (report.compiled) issues.push("compiled report has no coverage cells")
  } else if (!report.compiled) issues.push("report has coverage cells but compiled is false")
  return gate(
    "no-hidden-zero",
    issues,
    { total_obligations: total, cells: report.coverage.cells.length, applicable },
    report.compiled
      ? "Every applicable obligation appears in a cell whose tested and unknown counts add up to applicable."
      : "The report is explicitly not compiled and has no coverage cells.",
  )
}

function unknownDispositions(report: Report): Gate {
  const issues: string[] = []
  const unknowns = report.unknowns
  let sum = 0
  for (const [reason, count] of Object.entries(unknowns.by_reason)) {
    const problem = countProblem(count)
    if (problem !== null) issues.push("by_reason " + reason + " " + problem)
    if (!dispositions.has(reason)) issues.push("by_reason records unknown disposition " + reason)
    sum += count
  }
  if (sum !== unknowns.total) issues.push("by_reason sums to " + sum + " != unknowns.total " + unknowns.total)
  if (unknowns.items.length > unknowns.total)
    issues.push("items " + unknowns.items.length + " exceed unknowns.total " + unknowns.total)
  const expectedHasMore = unknowns.total > unknowns.offset + unknowns.items.length
  if (unknowns.has_more !== expectedHasMore)
    issues.push("has_more " + String(unknowns.has_more) + " != " + String(expectedHasMore))
  const expectedNext = unknowns.has_more ? unknowns.offset + unknowns.items.length : null
  if (unknowns.next_offset !== expectedNext)
    issues.push("next_offset " + String(unknowns.next_offset) + " != " + String(expectedNext))
  for (const item of unknowns.items) {
    const label = item.asset ?? item.obligation ?? "#" + item.seq
    if (item.class.trim().length === 0) issues.push("unknown " + label + " has an empty class")
    if (item.reason.trim().length === 0) issues.push("unknown " + label + " has an empty reason")
    if (item.blocker.trim().length === 0) issues.push("unknown " + label + " has an empty blocker")
    if (item.next_action.trim().length === 0) issues.push("unknown " + label + " has an empty next_action")
    if (!dispositions.has(item.reason)) issues.push("unknown " + label + " has unknown reason " + item.reason)
    if ((unknowns.by_reason[item.reason] ?? 0) <= 0)
      issues.push("unknown " + label + " reason " + item.reason + " is absent from by_reason")
    if (item.obligation !== null && item.asset === null)
      issues.push("unknown " + label + " names an obligation without an asset")
    if (
      item.asset !== null &&
      !report.coverage.cells.some((cell) => cell.asset === item.asset && cell.class === item.class)
    )
      issues.push("unknown " + label + " has no current cell for " + item.asset + "/" + item.class)
  }
  return gate(
    "unknown-dispositions",
    issues,
    { total: unknowns.total, items: unknowns.items.length, dispositions: Object.keys(unknowns.by_reason).length },
    unknowns.total === 0
      ? "The report records no current unknowns and the page is empty."
      : "Every current unknown has a known disposition, a blocker, a next action and a current asset/class cell.",
  )
}

function confirmedReviews(report: Report): Gate | undefined {
  // The obligations report alone has no findings. Omit the gate instead of inventing a confirmation count; docs/cyber/coverage.md records the omission.
  if (report.reviews === undefined) return undefined
  const reviews = report.reviews
  const issues: string[] = []
  for (const field of ["confirmed", "independently_supported", "missing_count"] as const) {
    const problem = countProblem(reviews[field])
    if (problem !== null) issues.push("reviews." + field + " " + problem)
  }
  if (reviews.confirmed !== reviews.independently_supported + reviews.missing_count)
    issues.push(
      "reviews.confirmed " +
        reviews.confirmed +
        " != independently_supported " +
        reviews.independently_supported +
        " + missing_count " +
        reviews.missing_count,
    )
  if (reviews.missing_count !== 0)
    issues.push(reviews.missing_count + " confirmed finding(s) lack an independent support review")
  const expected = Math.min(reviews.missing_count, missingLimit)
  if (reviews.missing.length !== expected)
    issues.push("reviews.missing has " + reviews.missing.length + " entries; expected " + expected)
  for (const item of reviews.missing) {
    if (item.finding.trim().length === 0) issues.push("missing review names an empty finding")
    const problem = countProblem(item.revision)
    if (problem !== null) issues.push("missing review " + item.finding + " revision " + problem)
    if (item.reason.trim().length === 0) issues.push("missing review " + item.finding + " has an empty reason")
  }
  return gate(
    "confirmed-reviews",
    issues,
    { confirmed: reviews.confirmed, missing: reviews.missing_count },
    reviews.confirmed === 0
      ? "The report records no confirmed findings."
      : "Every confirmed finding has an independent support review for the revision, validation and evidence it confirmed.",
  )
}

function gate(id: GateId, issues: readonly string[], metrics: Record<string, number>, passReason: string): Gate {
  return {
    id,
    status: issues.length === 0 ? "pass" : "fail",
    reason:
      issues.length === 0
        ? passReason
        : issues.length +
          " report violation(s): " +
          issues.slice(0, 3).join("; ") +
          (issues.length > 3 ? "; and " + (issues.length - 3) + " more" : ""),
    metrics: { ...metrics, violations: issues.length },
  }
}

function countProblem(value: number): string | null {
  return Number.isInteger(value) && value >= 0 ? null : "is not a non-negative integer (" + String(value) + ")"
}

type MutableCounts = { -readonly [K in keyof Counts]: number }

function emptyCounts(): MutableCounts {
  return {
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
}

function sumCells(cells: readonly Cell[]): MutableCounts {
  const total = emptyCounts()
  for (const cell of cells) for (const field of fields) total[field] += cell[field]
  return total
}
