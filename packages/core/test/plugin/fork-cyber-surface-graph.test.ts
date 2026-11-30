import { expect } from "bun:test"
import { Context, Effect, Exit, Layer } from "effect"
import { SqlClient } from "effect/sql"
import path from "node:path"
import { sqliteLayer } from "#sqlite"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { ForkCyberSurfaceGraph } from "@opencode/core/fork-cyber/surface-graph"
import { tmpdirScoped } from "../fixture/tmpdir"
import { it } from "../lib/effect"

// A second client over the same file exercises real SQLite locking, as separate clients do in production.
const connect = Effect.fn("forkCyberSurfaceGraph.connect")(function* (file: string) {
  const context = yield* Layer.build(sqliteLayer({ filename: file, disableWAL: true }))
  const sql = Context.get(context, SqlClient.SqlClient)
  yield* sql`PRAGMA busy_timeout = 5000`
  yield* sql`PRAGMA foreign_keys = ON`
  return sql
})

const open = Effect.fn(function* (file: string) {
  const sql = yield* connect(file)
  yield* ForkCyberSurfaceGraph.migrate(sql, 17)
  return { sql, graph: ForkCyberSurfaceGraph.make(sql) }
})

const primary = { owner: "owner", session: "owner", agent: "build" }
const asset = {
  owner: primary.owner,
  id: "host:api",
  kind: "host",
  locator: "api.example.test",
  provenance: "spec",
  confidence: "likely",
  first_seen: 100,
  last_seen: 100,
} as const

it.live("creates the schema idempotently and keeps asset, input and threat upserts stable", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const file = path.join(tmp.path, "evidence.sqlite")
    yield* ForkCyberStore.open(file)
    const { sql, graph } = yield* open(file)
    yield* ForkCyberSurfaceGraph.migrate(sql, 17)

    const tables = yield* sql<{ name: string }>`SELECT name FROM sqlite_master WHERE type = 'table'
      AND name IN ('surface_asset','surface_input','threat','obligation','obligation_evidence','coverage_cell','unknown')
      ORDER BY name`
    expect(tables.map((table) => table.name)).toEqual([
      "coverage_cell",
      "obligation",
      "obligation_evidence",
      "surface_asset",
      "surface_input",
      "threat",
      "unknown",
    ])
    const indexes = yield* sql<{ name: string }>`SELECT name FROM sqlite_master WHERE type = 'index'
      AND name IN ('surface_input_asset','threat_asset','obligation_asset_class','obligation_state','coverage_cell_class')
      ORDER BY name`
    expect(indexes.map((index) => index.name)).toEqual([
      "coverage_cell_class",
      "obligation_asset_class",
      "obligation_state",
      "surface_input_asset",
      "threat_asset",
    ])
    const version = yield* sql<{ user_version: number }>`PRAGMA user_version`
    expect(version[0]?.user_version).toBe(17)

    yield* graph.upsertAsset(asset)
    yield* graph.upsertAsset({ ...asset, provenance: "crawl", confidence: "confirmed", last_seen: 200 })
    expect(yield* graph.listAssets(primary.owner)).toEqual([
      {
        id: "host:api",
        kind: "host",
        locator: "api.example.test",
        provenance: "crawl",
        confidence: "confirmed",
        first_seen: 100,
        last_seen: 200,
      },
    ])
    // A weaker later observation cannot demote a confirmed node.
    yield* graph.upsertAsset({ ...asset, confidence: "candidate", last_seen: 300 })
    yield* graph.upsertAsset({ ...asset, confidence: "confirmed", last_seen: 250 })
    expect((yield* graph.listAssets(primary.owner))[0]).toMatchObject({ confidence: "confirmed", last_seen: 300 })
    expect(Exit.isFailure(yield* graph.upsertAsset({ ...asset, kind: "service" }).pipe(Effect.exit))).toBe(true)
    // The same id under another engagement is a separate node, not a conflict.
    yield* graph.upsertAsset({ ...asset, owner: "other" })
    expect(yield* graph.listAssets("other")).toHaveLength(1)
    expect(yield* graph.listAssets(primary.owner)).toHaveLength(1)

    yield* graph.upsertInput({
      owner: primary.owner,
      id: "input:login-email",
      asset: "host:api",
      location: "body",
      name: "email",
      type: "string",
      constraints: "at most 320 characters",
      required: true,
    })
    yield* graph.upsertInput({
      owner: primary.owner,
      id: "input:login-email",
      asset: "host:api",
      location: "body",
      name: "email",
      type: "string",
      constraints: "at most 320 characters",
      required: false,
      auth: "anonymous",
      ownership: "account",
      sink: "sql",
      canonicalization: "lowercase",
    })
    expect(yield* graph.listInputs(primary.owner)).toEqual([
      {
        id: "input:login-email",
        asset: "host:api",
        location: "body",
        name: "email",
        type: "string",
        constraints: "at most 320 characters",
        required: false,
        auth: "anonymous",
        ownership: "account",
        sink: "sql",
        canonicalization: "lowercase",
      },
    ])
    expect(
      Exit.isFailure(
        yield* graph
          .upsertInput({
            owner: primary.owner,
            id: "input:login-email",
            asset: "host:missing",
            location: "body",
            name: "email",
          })
          .pipe(Effect.exit),
      ),
    ).toBe(true)

    yield* graph.upsertThreat({
      owner: primary.owner,
      id: "threat:object-authz",
      asset: "host:api",
      category: "authorization",
      abuse_case: "Read another account's object",
      invariant: "An object is visible only to its owner",
      source: "stride",
    })
    yield* graph.upsertThreat({
      owner: primary.owner,
      id: "threat:object-authz",
      asset: "host:api",
      category: "authorization",
      abuse_case: "BOLA on the object read",
      invariant: "An object is visible only to its owner",
      source: "api-top-10",
    })
    expect(yield* graph.listThreats(primary.owner)).toEqual([
      {
        id: "threat:object-authz",
        asset: "host:api",
        category: "authorization",
        abuse_case: "BOLA on the object read",
        invariant: "An object is visible only to its owner",
        source: "api-top-10",
      },
    ])
  }),
)

it.live("claims through the deterministic obligation task and completes with that task's evidence", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const file = path.join(tmp.path, "evidence.sqlite")
    const store = yield* ForkCyberStore.open(file)
    const { graph } = yield* open(file)
    yield* graph.upsertAsset({
      owner: primary.owner,
      id: "route:order-read",
      kind: "route",
      locator: "GET /api/orders/{id}",
      provenance: "spec",
      confidence: "confirmed",
    })
    yield* graph.upsertInput({
      owner: primary.owner,
      id: "input:order-id",
      asset: "route:order-read",
      location: "path",
      name: "id",
      type: "string",
      required: true,
      auth: "required",
      ownership: "order",
    })
    yield* graph.upsertObligation({
      owner: primary.owner,
      id: "obl-bola",
      asset: "route:order-read",
      input: "input:order-id",
      class: "authz_object",
      oracle: "cross_identity_diff",
      risk: "R1",
      priority: 5,
      equivalence_key: "order-object",
      rule_id: "api-object-authz-v1",
    })
    expect(yield* graph.listObligations(primary.owner)).toMatchObject([
      { id: "obl-bola", state: "derived", task: "obligation:obl-bola", evidence: [] },
    ])
    // The obligation cannot claim itself: coordination owns the execution lock.
    expect(Exit.isFailure(yield* graph.claimObligation({ ...primary, id: "obl-bola" }).pipe(Effect.exit))).toBe(true)

    const key = ForkCyberSurfaceGraph.taskKey("obl-bola")
    yield* store.coordination.run(primary, {
      action: "create",
      key,
      asset: "route:order-read",
      procedure: "authz_object",
      phase: "cyber-exploit-web",
      hypothesis: "Another account can read this order",
    })
    yield* store.coordination.run(primary, { action: "claim", key, revision: 1 })
    expect(
      Exit.isFailure(
        yield* graph.claimObligation({ ...primary, id: "obl-bola", agent: "cyber-report" }).pipe(Effect.exit),
      ),
    ).toBe(true)

    const second = ForkCyberSurfaceGraph.make(yield* connect(file))
    const claims = yield* Effect.all(
      [
        graph.claimObligation({ ...primary, id: "obl-bola" }).pipe(Effect.exit),
        second.claimObligation({ ...primary, id: "obl-bola" }).pipe(Effect.exit),
      ],
      { concurrency: 2 },
    )
    expect(claims.filter(Exit.isSuccess)).toHaveLength(1)
    expect(yield* graph.listObligations(primary.owner)).toMatchObject([
      { state: "claimed", session: primary.session, agent: primary.agent },
    ])
    expect(Exit.isFailure(yield* graph.claimObligation({ ...primary, id: "obl-bola" }).pipe(Effect.exit))).toBe(true)

    // Completion before the task completes, or with evidence the task did not accept, must roll back.
    expect(
      Exit.isFailure(
        yield* graph
          .completeObligation({
            ...primary,
            id: "obl-bola",
            outcome: "supported",
            rationale: "Too early",
            evidence: ["missing"],
          })
          .pipe(Effect.exit),
      ),
    ).toBe(true)
    yield* store.start({ ...primary, id: "probe-bola", tool: "http_request", input: { path: "/orders/42" } })
    const probe = (yield* store.finish(primary.owner, "probe-bola", "completed", { status: 200 }))[0]!.id
    yield* store.start({ ...primary, id: "probe-bola-control", tool: "http_request", input: { path: "/orders/7" } })
    const control = (yield* store.finish(primary.owner, "probe-bola-control", "completed", { status: 403 }))[0]!.id
    yield* store.coordination.run(primary, {
      action: "complete",
      key,
      revision: 2,
      outcome: "supported",
      rationale: "Bob received Alice's order",
      evidence: [probe, control],
    })
    yield* store.start({ ...primary, id: "unrelated", tool: "read", input: {} })
    const unrelated = yield* store.finish(primary.owner, "unrelated", "completed", { content: "other work" })
    expect(
      Exit.isFailure(
        yield* graph
          .completeObligation({
            ...primary,
            id: "obl-bola",
            outcome: "supported",
            rationale: "Bob received Alice's order",
            evidence: [unrelated[0]!.id],
          })
          .pipe(Effect.exit),
      ),
    ).toBe(true)
    const completed = yield* graph.completeObligation({
      ...primary,
      id: "obl-bola",
      outcome: "supported",
      rationale: "Bob received Alice's order",
      evidence: [probe, control, probe],
    })
    expect(completed).toMatchObject({ state: "supported", rationale: "Bob received Alice's order" })
    expect(completed.evidence).toEqual([probe, control].sort())
    expect(
      Exit.isFailure(
        yield* graph
          .completeObligation({
            ...primary,
            id: "obl-bola",
            outcome: "supported",
            rationale: "Again",
            evidence: [probe],
          })
          .pipe(Effect.exit),
      ),
    ).toBe(true)
  }),
)

it.live("coverage derives per-asset and per-class counts, including gaps and reasons", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const file = path.join(tmp.path, "evidence.sqlite")
    const store = yield* ForkCyberStore.open(file)
    const { sql, graph } = yield* open(file)
    yield* graph.upsertAsset({
      owner: primary.owner,
      id: "route:order-read",
      kind: "route",
      locator: "GET /api/orders/{id}",
      provenance: "spec",
      confidence: "confirmed",
    })
    yield* graph.upsertAsset({
      owner: primary.owner,
      id: "route:order-create",
      kind: "route",
      locator: "POST /api/orders",
      provenance: "code",
      confidence: "likely",
    })
    const obligation = {
      owner: primary.owner,
      asset: "route:order-read",
      oracle: "cross_identity_diff",
      risk: "R1",
      priority: 1,
      rule_id: "api-object-authz-v1",
    } as const
    yield* graph.upsertObligation({ ...obligation, id: "obl-order-read", class: "authz_object" })
    yield* graph.upsertObligation({
      ...obligation,
      id: "obl-order-injection",
      class: "injection",
      oracle: "sink_specific",
      risk: "R2",
    })
    yield* graph.upsertObligation({
      ...obligation,
      id: "obl-order-refuted",
      class: "authz_object",
      priority: 2,
    })
    yield* graph.upsertObligation({
      ...obligation,
      id: "obl-order-create",
      asset: "route:order-create",
      class: "mass_assignment",
      oracle: "field_effect_diff",
      priority: 4,
    })
    yield* graph.upsertObligation({
      ...obligation,
      id: "obl-order-create-authz",
      asset: "route:order-create",
      class: "authz_object",
      state: "not_applicable",
    })

    const read = ForkCyberSurfaceGraph.taskKey("obl-order-read")
    yield* store.coordination.run(primary, {
      action: "create",
      key: read,
      asset: "route:order-read",
      procedure: "authz_object",
      phase: "cyber-exploit-web",
      hypothesis: "Another account can read this order",
    })
    yield* store.coordination.run(primary, { action: "claim", key: read, revision: 1 })
    yield* graph.claimObligation({ ...primary, id: "obl-order-read" })
    yield* store.start({ ...primary, id: "order-read", tool: "http_request", input: {} })
    const artifact = (yield* store.finish(primary.owner, "order-read", "completed", { status: 200 }))[0]!.id
    yield* store.coordination.run(primary, {
      action: "complete",
      key: read,
      revision: 2,
      outcome: "supported",
      rationale: "Bob received Alice's order",
      evidence: [artifact],
    })
    yield* graph.completeObligation({
      ...primary,
      id: "obl-order-read",
      outcome: "supported",
      rationale: "Bob received Alice's order",
      evidence: [artifact],
    })

    const injection = ForkCyberSurfaceGraph.taskKey("obl-order-injection")
    yield* store.coordination.run(primary, {
      action: "create",
      key: injection,
      asset: "route:order-read",
      procedure: "injection",
      phase: "cyber-exploit-web",
      hypothesis: "The id reaches a SQL sink",
    })
    yield* store.coordination.run(primary, { action: "claim", key: injection, revision: 1 })
    yield* graph.claimObligation({ ...primary, id: "obl-order-injection" })
    yield* store.coordination.run(primary, {
      action: "block",
      key: injection,
      revision: 2,
      reason: "No reachable sink in scope",
    })
    yield* graph.blockObligation({
      ...primary,
      id: "obl-order-injection",
      reason: "No reachable sink in scope",
    })

    const refuted = ForkCyberSurfaceGraph.taskKey("obl-order-refuted")
    yield* store.coordination.run(primary, {
      action: "create",
      key: refuted,
      asset: "route:order-read",
      procedure: "authz_object",
      phase: "cyber-exploit-web",
      hypothesis: "The owner check is missing",
    })
    yield* store.coordination.run(primary, { action: "claim", key: refuted, revision: 1 })
    yield* graph.claimObligation({ ...primary, id: "obl-order-refuted" })
    yield* store.start({ ...primary, id: "order-refuted", tool: "http_request", input: {} })
    const denied = (yield* store.finish(primary.owner, "order-refuted", "completed", { status: 403 }))[0]!.id
    yield* store.coordination.run(primary, {
      action: "complete",
      key: refuted,
      revision: 2,
      outcome: "refuted",
      rationale: "The other account was denied",
      evidence: [denied],
    })
    yield* graph.completeObligation({
      ...primary,
      id: "obl-order-refuted",
      outcome: "refuted",
      rationale: "The other account was denied",
      evidence: [denied],
    })

    yield* graph.upsertUnknown({
      owner: primary.owner,
      asset: "route:order-read",
      class: "injection",
      reason: "Sink is behind a feature flag",
      blocker: "feature_flag",
      next_action: "Enable the flag in a lab",
    })
    yield* graph.upsertUnknown({
      owner: primary.owner,
      asset: "route:order-create",
      class: "mass_assignment",
      reason: "Compiler has not scheduled this class",
      next_action: "Run the next compiler pass",
    })
    // A stale reason must not create a gap once the cell is tested.
    yield* graph.upsertUnknown({
      owner: primary.owner,
      asset: "route:order-read",
      class: "authz_object",
      reason: "Stale reason from the first pass",
    })

    const report = yield* graph.coverage(primary.owner)
    expect(report.cells).toEqual([
      {
        asset: "route:order-create",
        class: "authz_object",
        applicable: 0,
        tested: 0,
        supported: 0,
        refuted: 0,
        unknown: 0,
        blocked: 0,
        not_applicable: 1,
        gap: 0,
      },
      {
        asset: "route:order-create",
        class: "mass_assignment",
        applicable: 1,
        tested: 0,
        supported: 0,
        refuted: 0,
        unknown: 1,
        blocked: 0,
        not_applicable: 0,
        gap: 1,
      },
      {
        asset: "route:order-read",
        class: "authz_object",
        applicable: 2,
        tested: 2,
        supported: 1,
        refuted: 1,
        unknown: 0,
        blocked: 0,
        not_applicable: 0,
        gap: 0,
      },
      {
        asset: "route:order-read",
        class: "injection",
        applicable: 1,
        tested: 0,
        supported: 0,
        refuted: 0,
        unknown: 1,
        blocked: 1,
        not_applicable: 0,
        gap: 1,
      },
    ])
    expect(report.assets).toEqual([
      {
        asset: "route:order-create",
        applicable: 1,
        tested: 0,
        supported: 0,
        refuted: 0,
        unknown: 1,
        blocked: 0,
        not_applicable: 1,
        gap: 1,
      },
      {
        asset: "route:order-read",
        applicable: 3,
        tested: 2,
        supported: 1,
        refuted: 1,
        unknown: 1,
        blocked: 1,
        not_applicable: 0,
        gap: 1,
      },
    ])
    expect(report.classes).toEqual([
      {
        class: "authz_object",
        applicable: 2,
        tested: 2,
        supported: 1,
        refuted: 1,
        unknown: 0,
        blocked: 0,
        not_applicable: 1,
        gap: 0,
      },
      {
        class: "injection",
        applicable: 1,
        tested: 0,
        supported: 0,
        refuted: 0,
        unknown: 1,
        blocked: 1,
        not_applicable: 0,
        gap: 1,
      },
      {
        class: "mass_assignment",
        applicable: 1,
        tested: 0,
        supported: 0,
        refuted: 0,
        unknown: 1,
        blocked: 0,
        not_applicable: 0,
        gap: 1,
      },
    ])
    expect(report.gaps).toEqual([
      {
        asset: "route:order-create",
        class: "mass_assignment",
        missing: 1,
        reasons: [
          {
            reason: "Compiler has not scheduled this class",
            blocker: null,
            next_action: "Run the next compiler pass",
          },
        ],
      },
      {
        asset: "route:order-read",
        class: "injection",
        missing: 1,
        reasons: [
          {
            reason: "Sink is behind a feature flag",
            blocker: "feature_flag",
            next_action: "Enable the flag in a lab",
          },
        ],
      },
    ])
    const stored = yield* sql<{
      count: number
    }>`SELECT count(*) AS count FROM coverage_cell WHERE owner = ${primary.owner}`
    expect(stored[0]?.count).toBe(4)
    expect(yield* graph.coverage(primary.owner)).toEqual(report)
    expect(yield* graph.coverage("other")).toEqual({ cells: [], assets: [], classes: [], gaps: [] })
  }),
)

it.live("unknown rows replace their reason and stay inside one engagement", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const file = path.join(tmp.path, "evidence.sqlite")
    yield* ForkCyberStore.open(file)
    const { graph } = yield* open(file)
    yield* graph.upsertAsset({
      owner: primary.owner,
      id: "host:api",
      kind: "host",
      locator: "api.example.test",
      provenance: "spec",
      confidence: "confirmed",
    })
    yield* graph.upsertAsset({
      owner: "other",
      id: "host:other",
      kind: "host",
      locator: "other.example.test",
      provenance: "spec",
      confidence: "confirmed",
    })
    const first = yield* graph.upsertUnknown({
      owner: primary.owner,
      asset: "host:api",
      class: "surface_recall",
      reason: "Authenticated area not reached",
    })
    const updated = yield* graph.upsertUnknown({
      owner: primary.owner,
      asset: "host:api",
      class: "surface_recall",
      reason: "Authenticated area not reached; login blocked",
      blocker: "auth_flow",
      next_action: "Replay the login HAR",
    })
    expect(updated).toMatchObject({
      reason: "Authenticated area not reached; login blocked",
      blocker: "auth_flow",
      next_action: "Replay the login HAR",
      created_at: first.created_at,
    })
    expect(yield* graph.unknowns(primary.owner)).toHaveLength(1)
    yield* graph.upsertUnknown({
      owner: "other",
      asset: "host:other",
      class: "surface_recall",
      reason: "Out of scope for this engagement",
    })
    expect(yield* graph.unknowns(primary.owner)).toHaveLength(1)
    expect(yield* graph.unknowns("other")).toHaveLength(1)
    expect(yield* graph.clearUnknown(primary.owner, "host:api", "surface_recall")).toBe(true)
    expect(yield* graph.clearUnknown(primary.owner, "host:api", "surface_recall")).toBe(false)
    expect(yield* graph.unknowns(primary.owner)).toEqual([])
    expect(yield* graph.unknowns("other")).toHaveLength(1)
    expect(
      Exit.isFailure(
        yield* graph
          .upsertUnknown({
            owner: primary.owner,
            asset: "host:missing",
            class: "surface_recall",
            reason: "No asset",
          })
          .pipe(Effect.exit),
      ),
    ).toBe(true)
  }),
)
