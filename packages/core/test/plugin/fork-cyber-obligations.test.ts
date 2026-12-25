import { expect, test } from "bun:test"
import { Database } from "bun:sqlite"
import { Effect, Schema } from "effect"
import path from "node:path"
import { ForkCyberAsg } from "@opencode/core/fork-cyber/asg"
import { ForkCyberCoverageGate } from "@opencode/core/fork-cyber/coverage-gate"
import { ForkCyberDecision } from "@opencode/core/fork-cyber/decision"
import { ForkCyberAuthz } from "@opencode/core/fork-cyber/authz"
import { ForkCyberObligations } from "@opencode/core/fork-cyber/obligations"
import { ForkCyberRulePacks } from "@opencode/core/fork-cyber/rule-packs"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { ForkCyberObligationsTools } from "@opencode/core/fork-cyber/tools/obligations"
import { tmpdirScoped } from "../fixture/tmpdir"

type Store = Effect.Success<ReturnType<typeof ForkCyberStore.open>>
type Actor = { owner: string; session: string; agent: string }

const owner = "owner"
const actor: Actor = { owner, session: owner, agent: "build" }

const route = (locator: string, auth: string): ForkCyberAsg.AssetDraft => ({
  kind: "route",
  locator,
  label: locator,
  provenance: "spec",
  confidence: "confirmed",
  attributes: { auth },
})

const input = (
  locator: string,
  location: ForkCyberAsg.InputLocation,
  name: string,
  ownership = "",
): ForkCyberAsg.InputDraft => ({
  asset: { kind: "route", locator },
  location,
  name,
  type: "string",
  constraints: {},
  required: location === "path",
  auth: "bearerAuth",
  ownership,
  sink: "",
  provenance: "spec",
  confidence: "confirmed",
})

const items = "GET https://lab.test/items/{id}"
const admin = "GET https://lab.test/admin"
const created = "POST https://lab.test/items"
const open = "GET https://lab.test/public"

const graph: ForkCyberAsg.Graph = {
  assets: [
    route(items, "bearerAuth"),
    route(admin, "bearerAuth"),
    route(created, "bearerAuth"),
    route(open, "anonymous"),
  ],
  inputs: [
    input(items, "path", "id", "candidate_object"),
    input(items, "query", "verbose"),
    input(admin, "query", "page"),
    input(created, "body", "customer_id", "candidate_object"),
    input(created, "body", "price"),
    input(open, "query", "q"),
  ],
  edges: [],
  gaps: [],
}

const summary = (oracle: ForkCyberAuthz.Result): ForkCyberAuthz.Summary => ({
  format: "opencyber-authz-v1",
  class: "authz_object",
  method: "GET",
  target: "https://lab.test/items/1",
  control: "https://lab.test/items/1/secure",
  marker_sha256: "a".repeat(64),
  oracle,
  reason: "fixture oracle",
  observation: null,
  healthy_control: { passed: true, reason: "fixture control denied peer" },
  cases: [
    { role: "owner", target_status: 200, target_marker: true, control_status: 200, control_marker: true },
    {
      role: "peer",
      target_status: 200,
      target_marker: oracle === "supported",
      control_status: 403,
      control_marker: false,
    },
    { role: "anonymous", target_status: 401, target_marker: false, control_status: 401, control_marker: false },
  ],
  evidence: ["capture-owner", "capture-control", "capture-peer"],
  limitations: ["fixture"],
})

const laboratory = Effect.gen(function* () {
  const tmp = yield* tmpdirScoped()
  const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
  yield* store.asg.ingest({
    owner,
    execution: "fixture",
    source: "openapi",
    artifact: null,
    sha256: "0".repeat(64),
    bytes: 0,
    graph,
  })
  return { tmp, store }
})

const failure = <A>(effect: Effect.Effect<A, unknown>) =>
  Effect.map(Effect.flip(effect), (error) => (error instanceof Error ? error.message : String(error)))

const obligation = (store: Store, input: { class?: string; asset?: string } = {}) =>
  store.obligations
    .list(owner, { class: input.class, limit: 100 })
    .pipe(
      Effect.map((page) => page.items.find((item) => input.asset === undefined || item.asset_locator === input.asset)),
    )

const claim = Effect.fnUntraced(function* (store: Store, id: string) {
  const detail = yield* store.obligations.get(owner, id)
  return yield* ForkCyberObligationsTools.run(store, actor, {
    action: "claim",
    id,
    revision: detail.obligation.task.revision!,
  })
})

test("migration 15 adds rule packs, obligations, inputs, unknown history and the derived cell view", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const file = path.join(tmp.path, "evidence.sqlite")
        yield* Effect.scoped(
          Effect.gen(function* () {
            const store = yield* ForkCyberStore.open(file)
            yield* store.append(owner, "existing evidence")
          }),
        )
        using database = new Database(file)
        database.run("DROP VIEW coverage_cell")
        for (const table of ["coverage_unknown", "obligation_input", "obligation", "rule_pack"])
          database.run(`DROP TABLE ${table}`)
        database.run("PRAGMA user_version = 14")
        const store = yield* ForkCyberStore.open(file)
        expect(database.query("PRAGMA user_version").get()).toEqual({ user_version: 19 })
        expect((yield* store.notes(owner))[0]?.content).toBe("existing evidence")
        expect(
          database.query("SELECT name FROM sqlite_master WHERE type = 'view' AND name = 'coverage_cell'").get(),
        ).toBeTruthy()
        expect((yield* store.obligations.summary(owner)).compiled).toBe(false)
        const empty = yield* store.obligations.report(owner)
        expect(empty).toMatchObject({ compiled: false, total_obligations: 0 })
        expect(empty.coverage.cells).toEqual([])
        expect(ForkCyberCoverageGate.evaluate(empty)).toMatchObject({
          passed: true,
          gates: [
            { id: "cells-sums", status: "pass" },
            { id: "totals-sums", status: "pass" },
            { id: "no-hidden-zero", status: "pass" },
            { id: "unknown-dispositions", status: "pass" },
          ],
        })
        expect((yield* store.asg.report(owner)).obligations).toMatchObject({ compiled: false, total: 0 })
      }),
    ),
  )
}, 15000)

test("retired cyber_obligations has no native decision declaration and reports stay read-only", async () => {
  expect(ForkCyberDecision.declaration("cyber_obligations")).toBeUndefined()
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store } = yield* laboratory
        yield* store.obligations.compile(owner)
        expect(yield* store.obligations.report(owner)).toMatchObject({
          status: "evaluated",
          evaluated: true,
          total_obligations: 5,
        })
      }),
    ),
  )
})

test("reviewed rule packs are frozen, versioned and hashed", () => {
  const packs = ForkCyberRulePacks.builtin
  expect(packs.map((pack) => `${pack.id}@${pack.version}`)).toEqual([
    "web-json-state-change-v1@1",
    "api-object-authorization-v1@1",
    "api-function-authorization-v1@1",
  ])
  expect(Object.isFrozen(packs)).toBe(true)
  for (const pack of packs) {
    expect(Object.isFrozen(pack)).toBe(true)
    expect(Object.isFrozen(pack.rules)).toBe(true)
    expect(pack.reviewed_by.length).toBeGreaterThan(0)
    expect(pack.reviewed_at).toBe("2026-11-30")
  }
  const expected: Record<string, string> = {
    "web-json-state-change-v1": "928df75def08432e60987485871314afa2232a2d27aa0f2eeb7e0d58fe1f4f01",
    "api-object-authorization-v1": "ea10880d19160e7843ac83a938e0f5f5174ffa240f70f73d1a882fe80c475160",
    "api-function-authorization-v1": "d5c93071b3c48a3a9d07381ca5eb006f71407d9b77c8a0b5c426ccdf3151469b",
  }
  for (const pack of packs) expect(ForkCyberRulePacks.hash(pack)).toBe(expected[pack.id])
  const changed = { ...packs[0]!, title: "changed" }
  expect(ForkCyberRulePacks.hash(changed)).not.toBe(ForkCyberRulePacks.hash(packs[0]!))
  expect(Schema.is(ForkCyberRulePacks.Pack)(packs[0])).toBe(true)
})

test("compiler emits only applicable classes, groups equivalence and is idempotent", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store } = yield* laboratory
        const first = yield* store.obligations.compile(owner)
        expect(first).toMatchObject({
          compiled: true,
          total: 5,
          created: 5,
          existing: 0,
          tasks_created: 5,
          unknowns_created: 5,
        })
        expect(first.rule_packs.map((pack) => `${pack.id}@${pack.version}`)).toEqual([
          "api-function-authorization-v1@1",
          "api-object-authorization-v1@1",
          "web-json-state-change-v1@1",
        ])
        const second = yield* store.obligations.compile(owner)
        expect(second).toMatchObject({
          total: 5,
          created: 0,
          existing: 5,
          tasks_created: 0,
          tasks_existing: 5,
          unknowns_created: 0,
        })
        const list = yield* store.obligations.list(owner, { limit: 100 })
        expect(list.items).toHaveLength(5)
        expect(list.items.filter((item) => item.asset_locator === open)).toEqual([])
        expect(
          list.items
            .filter((item) => item.asset_locator === items)
            .map((item) => item.class)
            .sort(),
        ).toEqual(["authz_function", "authz_object"])
        expect(list.items.filter((item) => item.asset_locator === admin).map((item) => item.class)).toEqual([
          "authz_function",
        ])
        expect(
          list.items
            .filter((item) => item.asset_locator === created)
            .map((item) => item.class)
            .sort(),
        ).toEqual(["authz_object", "mass_assignment"])
        expect(new Set(list.items.map((item) => `${item.asset}:${item.class}`)).size).toBe(5)
        for (const item of list.items) {
          expect(item.task.key).toBe(`obligation:${item.id}`)
          expect(item.task.status).toBe("pending")
          expect(item.phase).toBe("cyber-validate")
          expect(item.hypothesis.length).toBeGreaterThan(0)
          expect(item.procedure.length).toBeGreaterThan(0)
          expect(item.state).toBe("planned")
          expect(item.bucket).toBe("not_started")
        }
        const bola = (yield* obligation(store, { class: "authz_object", asset: items }))!
        const detail = yield* store.obligations.get(owner, bola.id)
        expect(detail.inputs.map((item) => `${item.location}:${item.name}`)).toEqual(["path:id"])
        const mass = (yield* obligation(store, { class: "mass_assignment", asset: created }))!
        const massDetail = yield* store.obligations.get(owner, mass.id)
        expect(massDetail.inputs.map((item) => `${item.location}:${item.name}`).sort()).toEqual([
          "body:customer_id",
          "body:price",
        ])
        expect(detail.unknowns.map((item) => item.reason)).toEqual(["not_started"])
        const report = yield* store.obligations.report(owner)
        expect(report).toMatchObject({ compiled: true, total_obligations: 5 })
        expect(report.coverage.totals).toMatchObject({
          applicable: 5,
          tested: 0,
          unknown: 5,
          not_started: 5,
        })
        expect(ForkCyberCoverageGate.evaluate(report)).toMatchObject({ passed: true })
        expect(report.coverage.cells).toHaveLength(5)
        expect(report.coverage.by_class).toMatchObject({
          authz_function: { applicable: 2 },
          authz_object: { applicable: 2 },
          mass_assignment: { applicable: 1 },
        })
        expect(report.unknowns.total).toBe(5)
        const secondPage = yield* store.obligations.report(owner, 2)
        expect(secondPage.coverage.cells).toEqual(report.coverage.cells)
        expect(secondPage.unknowns).toMatchObject({
          total: 5,
          offset: 2,
          limit: 25,
          has_more: false,
          next_offset: null,
        })
        expect(secondPage.unknowns.items).toHaveLength(3)
        expect(ForkCyberCoverageGate.evaluate(secondPage)).toMatchObject({ passed: true })
        expect(report.rule_packs).toHaveLength(3)
        expect((yield* store.asg.report(owner)).obligations).toMatchObject({
          compiled: true,
          total: 5,
          tested: 0,
          rule_packs: first.rule_packs.map(({ id, version, sha256 }) => ({ id, version, sha256 })),
        })
        const compiledGraph = ForkCyberObligations.compile({
          owner,
          assets: graph.assets.map((asset) => ({
            id: ForkCyberAsg.assetID(owner, asset.kind, asset.locator),
            kind: asset.kind,
            locator: asset.locator,
            label: asset.label,
            provenance: asset.provenance,
            confidence: asset.confidence,
            attributes: asset.attributes,
          })),
          inputs: graph.inputs.map((item) => {
            const asset = ForkCyberAsg.assetID(owner, item.asset.kind, item.asset.locator)
            return {
              id: ForkCyberAsg.inputID(owner, asset, item.location, item.name),
              asset,
              location: item.location,
              name: item.name,
              type: item.type,
              ownership: item.ownership,
            }
          }),
        })
        expect(compiledGraph.map((item) => item.id)).toEqual(list.items.map((item) => item.id))
      }),
    ),
  )
}, 20000)

test("reserved obligation tasks cannot be created, claimed or finished through coordination", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store } = yield* laboratory
        yield* store.obligations.compile(owner)
        const bola = (yield* obligation(store, { class: "authz_object", asset: items }))!
        const key = `obligation:${bola.id}`
        expect(
          (yield* failure(
            store.coordination.run(actor, {
              action: "create",
              key: "obligation:forged",
              asset: "https://lab.test/items/1",
              procedure: "Forged coverage",
              phase: "cyber-validate",
              hypothesis: "forged",
            }),
          )).includes("reserved"),
        ).toBe(true)
        expect(
          (yield* failure(store.coordination.run(actor, { action: "claim", key, revision: 1 }))).includes("reserved"),
        ).toBe(true)
        expect(
          (yield* failure(
            store.coordination.run(actor, {
              action: "complete",
              key,
              revision: 1,
              outcome: "supported",
              rationale: "forged",
              evidence: ["missing"],
            }),
          )).includes("reserved"),
        ).toBe(true)
        expect((yield* store.obligations.get(owner, bola.id)).obligation.phase).toBe("cyber-validate")
        const claimed = yield* claim(store, bola.id)
        expect(claimed).toMatchObject({ status: "active", revision: 2, agent: "build" })
      }),
    ),
  )
}, 20000)

test("authorization completion requires a passing summary and matching oracle", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store } = yield* laboratory
        yield* store.obligations.compile(owner)
        const bola = (yield* obligation(store, { class: "authz_object", asset: items }))!
        yield* claim(store, bola.id)
        yield* store.start({
          id: "benign",
          owner,
          session: owner,
          agent: "build",
          tool: "read",
          input: {},
        })
        yield* store.finish(owner, "benign", "completed", { note: "not an authz summary" })
        const benignOutput = (yield* store.artifacts(owner, "benign")).find((item) => item.kind === "output")!
        expect(
          (yield* failure(
            ForkCyberObligationsTools.run(store, actor, {
              action: "complete",
              id: bola.id,
              revision: 2,
              outcome: "supported",
              rationale: "forged",
              evidence: [benignOutput.id],
            }),
          )).includes("opencyber-authz-v1"),
        ).toBe(true)
        yield* store.start({
          id: "validation",
          owner,
          session: owner,
          agent: "build",
          tool: "cyber_authz",
          input: {},
        })
        const validation = yield* store.finish(owner, "validation", "completed", summary("supported"))
        expect(
          (yield* failure(
            ForkCyberObligationsTools.run(store, actor, {
              action: "complete",
              id: bola.id,
              revision: 2,
              outcome: "refuted",
              rationale: "outcome does not match the oracle",
              evidence: [validation[0]!.id],
            }),
          )).includes("does not match"),
        ).toBe(true)
        const completed = yield* ForkCyberObligationsTools.run(store, actor, {
          action: "complete",
          id: bola.id,
          revision: 2,
          outcome: "supported",
          rationale: "Peer read the owner's marker; the healthy control denied it",
          evidence: [validation[0]!.id],
        })
        expect(completed).toMatchObject({ status: "completed", outcome: "supported" })
        const report = yield* store.obligations.report(owner)
        expect(report.coverage.totals).toMatchObject({
          applicable: 5,
          tested: 1,
          supported: 1,
          unknown: 4,
          not_started: 4,
        })
        expect(report.unknowns.total).toBe(4)
        expect(
          report.coverage.cells.find((cell) => cell.asset === bola.asset && cell.class === "authz_object"),
        ).toMatchObject({ applicable: 1, tested: 1, supported: 1, unknown: 0, not_started: 0 })
        expect((yield* store.coordination.get(owner, `obligation:${bola.id}`)).evidence).toEqual([
          { artifact: validation[0]!.id },
        ])
      }),
    ),
  )
}, 25000)

test("stale revisions and running executions are rejected; inconclusive and block append unknowns", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store } = yield* laboratory
        yield* store.obligations.compile(owner)
        const mass = (yield* obligation(store, { class: "mass_assignment", asset: created }))!
        yield* store.start({
          id: "unattached",
          owner,
          session: owner,
          agent: "build",
          tool: "read",
          input: {},
        })
        yield* store.finish(owner, "unattached", "completed", { note: "another task" })
        const unattachedOutput = (yield* store.artifacts(owner, "unattached")).find((item) => item.kind === "output")!
        yield* claim(store, mass.id)
        expect(
          (yield* failure(
            ForkCyberObligationsTools.run(store, actor, {
              action: "complete",
              id: mass.id,
              revision: 2,
              outcome: "observed",
              rationale: "evidence belongs to another task",
              evidence: [unattachedOutput.id],
            }),
          )).includes("completed output evidence from this task"),
        ).toBe(true)
        expect(
          (yield* failure(
            ForkCyberObligationsTools.run(store, actor, {
              action: "complete",
              id: mass.id,
              revision: 1,
              outcome: "observed",
              rationale: "stale revision",
              evidence: ["missing"],
            }),
          )).includes("stale"),
        ).toBe(true)
        yield* store.start({
          id: "running",
          owner,
          session: owner,
          agent: "build",
          tool: "cyber_authz",
          input: {},
        })
        expect(
          (yield* failure(
            ForkCyberObligationsTools.run(store, actor, {
              action: "complete",
              id: mass.id,
              revision: 2,
              outcome: "observed",
              rationale: "running execution",
              evidence: ["missing"],
            }),
          )).includes("running executions"),
        ).toBe(true)
        yield* store.finish(owner, "running", "completed", { note: "fixture" })
        const runningOutput = (yield* store.artifacts(owner, "running")).find((item) => item.kind === "output")!
        yield* ForkCyberObligationsTools.run(store, actor, {
          action: "complete",
          id: mass.id,
          revision: 2,
          outcome: "observed",
          rationale: "Fixture recorded the request without a state change",
          evidence: [runningOutput.id],
        })

        const bola = (yield* obligation(store, { class: "authz_object", asset: items }))!
        yield* claim(store, bola.id)
        yield* store.start({
          id: "inconclusive",
          owner,
          session: owner,
          agent: "build",
          tool: "cyber_authz",
          input: {},
        })
        const inconclusiveOutput = yield* store.finish(owner, "inconclusive", "completed", summary("inconclusive"))
        yield* ForkCyberObligationsTools.run(store, actor, {
          action: "complete",
          id: bola.id,
          revision: 2,
          outcome: "inconclusive",
          rationale: "Anonymous access returned the marker; this is not BOLA",
          evidence: [inconclusiveOutput[0]!.id],
        })
        const afterInconclusive = yield* store.obligations.report(owner)
        expect(afterInconclusive.unknowns.by_reason.inconclusive).toBe(1)
        expect(afterInconclusive.coverage.totals).toMatchObject({ tested: 1, unknown: 4, inconclusive: 1 })

        const other = (yield* obligation(store, { class: "authz_function", asset: admin }))!
        yield* claim(store, other.id)
        const blocked = yield* ForkCyberObligationsTools.run(store, actor, {
          action: "block",
          id: other.id,
          revision: 2,
          reason: "The target has no lower-privileged identity in this engagement",
        })
        expect(blocked).toMatchObject({ status: "blocked" })
        const report = yield* store.obligations.report(owner)
        expect(report.unknowns.by_reason.blocked).toBe(1)
        expect(report.coverage.totals.blocked).toBe(1)
      }),
    ),
  )
}, 25000)

test("coverage unknowns are append-only and the archive carries obligations", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { tmp, store } = yield* laboratory
        yield* store.obligations.compile(owner)
        yield* store.asg.ingest({
          owner: "other",
          execution: "other",
          source: "openapi",
          artifact: null,
          sha256: "1".repeat(64),
          bytes: 0,
          graph: { assets: [route(open, "anonymous")], inputs: [], edges: [], gaps: [] },
        })
        const archive = yield* store.exportArchive(owner)
        expect(archive.rule_packs).toHaveLength(3)
        expect(archive.obligations).toHaveLength(5)
        expect(archive.obligation_inputs.length).toBeGreaterThan(0)
        expect(archive.coverage_unknowns).toHaveLength(5)
        const analysis = yield* store.analysisArchive(owner)
        expect(analysis.obligations).toEqual(archive.obligations)
        expect(analysis.coverage_unknowns).toEqual(archive.coverage_unknowns)
        using database = new Database(path.join(tmp.path, "evidence.sqlite"))
        expect(() => database.run("UPDATE coverage_unknown SET blocker = 'rewritten' WHERE owner = 'owner'")).toThrow(
          "append-only",
        )
        yield* store.purge(owner)
        const purged = yield* store.exportArchive(owner)
        expect(purged.obligations).toEqual([])
        expect(purged.obligation_inputs).toEqual([])
        expect(purged.coverage_unknowns).toEqual([])
        expect(purged.rule_packs).toHaveLength(3)
        expect((yield* store.asg.report(owner)).obligations).toMatchObject({ total: 0 })
        expect((yield* store.asg.report("other")).obligations).toMatchObject({ compiled: false, total: 0 })
      }),
    ),
  )
}, 25000)

test("a pack recorded with the same id and version but different content is refused", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { tmp, store } = yield* laboratory
        yield* store.obligations.compile(owner)
        using database = new Database(path.join(tmp.path, "evidence.sqlite"))
        database.run("UPDATE rule_pack SET sha256 = 'tampered' WHERE id = 'api-object-authorization-v1'")
        const message = yield* failure(store.obligations.compile(owner))
        expect(message).toContain("does not match its recorded manifest")
      }),
    ),
  )
}, 20000)

test("a new pack version supersedes old obligations without duplicating current work", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { tmp, store } = yield* laboratory
        yield* store.obligations.compile(owner)
        const bola = (yield* obligation(store, { class: "authz_object", asset: items }))!
        using database = new Database(path.join(tmp.path, "evidence.sqlite"))
        database.run(
          `INSERT INTO rule_pack(id, version, sha256, manifest, reviewed_by, reviewed_at, created_at)
           VALUES ('api-object-authorization-v1', 0, 'old', '{}', 'fixture', '2026-01-01', 1)`,
        )
        database.run(
          `INSERT INTO obligation(id, owner, asset, rule_id, rule_version, rule, class, oracle, risk, phase,
             priority, equivalence_key, hypothesis, procedure, created_at, superseded_at)
           VALUES ('old-obligation', 'owner', '${bola.asset}', 'api-object-authorization-v1', 0, 'old',
             'authz_object', 'cross_identity_diff', 'R1', 'cyber-validate', 1, 'old', 'old', 'old', 1, NULL)`,
        )
        const compiled = yield* store.obligations.compile(owner)
        expect(compiled.superseded).toBe(1)
        const list = yield* store.obligations.list(owner, { limit: 100 })
        expect(list.items.some((item) => item.id === "old-obligation")).toBe(false)
        const historical = yield* store.obligations.list(owner, { limit: 100, includeSuperseded: true })
        expect(historical.items.find((item) => item.id === "old-obligation")?.state).toBe("superseded")
      }),
    ),
  )
}, 20000)
