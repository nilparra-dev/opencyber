import { expect, setDefaultTimeout, test } from "bun:test"
import { Effect, Exit, Schema } from "effect"
import path from "node:path"
import { ForkCyberObligations } from "@opencode/core/fork-cyber/obligations"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { ForkCyberSurfaceGraph } from "@opencode/core/fork-cyber/surface-graph"
import { tmpdirScoped } from "../fixture/tmpdir"
import { it } from "../lib/effect"

setDefaultTimeout(30_000)

const primary = { owner: "owner", session: "owner", agent: "build" }

const assets = [
  {
    id: "route:order-read",
    kind: "route",
    locator: "GET /api/orders/{id}",
    provenance: "spec",
    confidence: "confirmed",
  },
  {
    id: "route:order-create",
    kind: "route",
    locator: "POST /api/orders",
    provenance: "spec",
    confidence: "confirmed",
  },
  {
    id: "route:order-update",
    kind: "route",
    locator: "PATCH /api/orders/{id}",
    provenance: "spec",
    confidence: "confirmed",
  },
  {
    id: "route:health",
    kind: "route",
    locator: "GET /health",
    provenance: "spec",
    confidence: "confirmed",
  },
  {
    id: "route:search",
    kind: "route",
    locator: "GET /search",
    provenance: "crawl",
    confidence: "likely",
  },
  {
    id: "route:proxy",
    kind: "route",
    locator: "GET /proxy",
    provenance: "spec",
    confidence: "confirmed",
  },
  {
    id: "route:download",
    kind: "route",
    locator: "GET /files",
    provenance: "spec",
    confidence: "confirmed",
  },
  {
    id: "route:redirect",
    kind: "route",
    locator: "GET /continue",
    provenance: "spec",
    confidence: "confirmed",
  },
  {
    id: "route:checkout",
    kind: "route",
    locator: "POST /checkout",
    provenance: "spec",
    confidence: "confirmed",
  },
  {
    id: "route:mixed",
    kind: "route",
    locator: "GET /mixed",
    provenance: "spec",
    confidence: "confirmed",
  },
  {
    id: "host:api",
    kind: "host",
    locator: "api.example.test",
    provenance: "spec",
    confidence: "confirmed",
  },
] satisfies ReadonlyArray<Omit<ForkCyberSurfaceGraph.Asset, "first_seen" | "last_seen">>

type SeedInput = {
  id: string
  asset: string
  location: string
  name: string
  type?: string | null
  required?: boolean
  auth?: string | null
  ownership?: string | null
  sink?: string | null
}

const inputs = [
  {
    id: "input:order-id",
    asset: "route:order-read",
    location: "path",
    name: "id",
    type: "string",
    required: true,
    auth: "required",
    ownership: "order",
  },
  {
    id: "input:order-filter",
    asset: "route:order-read",
    location: "query",
    name: "status",
    type: "string",
    auth: "required",
    sink: "sql:orders",
  },
  {
    id: "input:order-sort",
    asset: "route:order-read",
    location: "query",
    name: "sort",
    type: "string",
    auth: "required",
    sink: "sql:orders",
  },
  {
    id: "input:create-name",
    asset: "route:order-create",
    location: "body",
    name: "name",
    type: "json",
    auth: "required",
  },
  {
    id: "input:create-price",
    asset: "route:order-create",
    location: "body",
    name: "price",
    type: "json",
    auth: "required",
  },
  {
    id: "input:update-id",
    asset: "route:order-update",
    location: "path",
    name: "id",
    type: "string",
    required: true,
    auth: "required",
    ownership: "order",
  },
  {
    id: "input:update-name",
    asset: "route:order-update",
    location: "body",
    name: "name",
    type: "json",
    auth: "required",
  },
  {
    id: "input:health-probe",
    asset: "route:health",
    location: "query",
    name: "probe",
    type: "string",
    auth: "anonymous",
  },
  {
    id: "input:search-q",
    asset: "route:search",
    location: "query",
    name: "q",
    type: "string",
    auth: "anonymous",
    sink: "sql:search",
  },
  {
    id: "input:search-sort",
    asset: "route:search",
    location: "query",
    name: "sort",
    type: "string",
    auth: "anonymous",
    sink: "sql:search",
  },
  {
    id: "input:search-lang",
    asset: "route:search",
    location: "query",
    name: "lang",
    type: "string",
    auth: "anonymous",
    sink: "html:results",
  },
  {
    id: "input:proxy-url",
    asset: "route:proxy",
    location: "query",
    name: "url",
    type: "string",
    auth: "required",
    sink: "http:fetch",
  },
  {
    id: "input:download-path",
    asset: "route:download",
    location: "query",
    name: "path",
    type: "string",
    auth: "required",
    sink: "file:local",
  },
  {
    id: "input:redirect-next",
    asset: "route:redirect",
    location: "query",
    name: "next",
    type: "string",
    auth: "required",
    sink: "redirect:external",
  },
  {
    id: "input:checkout-total",
    asset: "route:checkout",
    location: "body",
    name: "total",
    type: "json",
    auth: "required",
    sink: "expression:price",
  },
  {
    id: "input:checkout-coupon",
    asset: "route:checkout",
    location: "body",
    name: "coupon",
    type: "json",
    auth: "required",
  },
  {
    id: "input:mixed-public",
    asset: "route:mixed",
    location: "query",
    name: "p",
    type: "string",
    auth: "anonymous",
    ownership: "order",
    sink: "sql:search",
  },
  {
    id: "input:mixed-user",
    asset: "route:mixed",
    location: "query",
    name: "u",
    type: "string",
    auth: "required",
    ownership: "account",
    sink: "sql:search",
  },
] satisfies ReadonlyArray<SeedInput>

type Graph = ReturnType<typeof ForkCyberSurfaceGraph.make>

const seed = (graph: Graph, owner: string) =>
  Effect.gen(function* () {
    yield* Effect.forEach(assets, (asset) => graph.upsertAsset({ owner, ...asset, first_seen: 100, last_seen: 100 }))
    yield* Effect.forEach(inputs, (input) => graph.upsertInput({ owner, ...input }))
  })

const surfaceAssets: ReadonlyArray<ForkCyberSurfaceGraph.Asset> = assets.map((asset) => ({
  ...asset,
  first_seen: 100,
  last_seen: 100,
}))
const surfaceInputs: ReadonlyArray<ForkCyberSurfaceGraph.SurfaceInput> = inputs.map((input) => ({
  ...input,
  type: input.type ?? null,
  constraints: null,
  required: input.required ?? false,
  auth: input.auth ?? null,
  ownership: input.ownership ?? null,
  sink: input.sink ?? null,
  canonicalization: null,
}))

const source = { assets: surfaceAssets, inputs: surfaceInputs }
const plan = ForkCyberObligations.compile(source)

const classesOf = (asset: string) =>
  new Set(plan.obligations.filter((obligation) => obligation.asset === asset).map((obligation) => obligation.class))

test("compiles only applicable classes for each asset", () => {
  expect([...classesOf("route:order-read")].sort()).toEqual(["authz_function", "authz_object", "injection"])
  expect([...classesOf("route:order-create")].sort()).toEqual([
    "authz_function",
    "authz_object",
    "business_logic",
    "mass_assignment",
  ])
  expect([...classesOf("route:order-update")].sort()).toEqual([
    "authz_function",
    "authz_object",
    "business_logic",
    "mass_assignment",
  ])
  // Anonymous routes are not planned for authorization classes, and a GET with no body is not mass assignment.
  expect([...classesOf("route:health")]).toEqual([])
  expect([...classesOf("route:search")].sort()).toEqual(["injection", "xss"])
  expect([...classesOf("route:proxy")].sort()).toEqual(["authz_function", "authz_object", "ssrf"])
  expect([...classesOf("route:download")].sort()).toEqual(["authz_function", "authz_object", "path_traversal"])
  expect([...classesOf("route:redirect")].sort()).toEqual(["authz_function", "authz_object", "open_redirect"])
  expect([...classesOf("route:checkout")].sort()).toEqual([
    "authz_function",
    "authz_object",
    "business_logic",
    "injection",
    "mass_assignment",
  ])
  expect([...classesOf("route:mixed")].sort()).toEqual(["authz_function", "authz_object", "injection"])
  // A host is outside the web/API pack; no payload is invented for it.
  expect([...classesOf("host:api")]).toEqual([])
})

test("groups inputs that share handler, sink and authorization path", () => {
  const injection = plan.obligations.filter(
    (obligation) => obligation.asset === "route:search" && obligation.class === "injection",
  )
  expect(injection).toHaveLength(1)
  expect(injection[0]).toMatchObject({
    input: "input:search-q",
    covered_inputs: ["input:search-sort"],
    equivalence_key: "route:search|/search|sql|anonymous",
  })

  const readInjection = plan.obligations.find(
    (obligation) => obligation.asset === "route:order-read" && obligation.class === "injection",
  )
  expect(readInjection).toMatchObject({
    input: "input:order-filter",
    covered_inputs: ["input:order-sort"],
    equivalence_key: "route:order-read|/api/orders/{id}|sql|required",
  })

  // The HTML sink is not an injection sink; it produces its own class instead of a second injection probe.
  const xss = plan.obligations.find((obligation) => obligation.asset === "route:search" && obligation.class === "xss")
  expect(xss).toMatchObject({ input: "input:search-lang", equivalence_key: "route:search|/search|html|anonymous" })

  // The same handler and sink with different authorization paths are two obligations, not one.
  const mixed = plan.obligations.filter(
    (obligation) => obligation.asset === "route:mixed" && obligation.class === "injection",
  )
  expect(mixed).toHaveLength(2)
  expect(mixed.map((obligation) => obligation.input).sort()).toEqual(["input:mixed-public", "input:mixed-user"])
  expect(new Set(mixed.map((obligation) => obligation.equivalence_key)).size).toBe(2)
  expect(mixed.find((obligation) => obligation.input === "input:mixed-public")?.equivalence_key).toContain("|anonymous")
  expect(mixed.find((obligation) => obligation.input === "input:mixed-user")?.equivalence_key).toContain("|required")

  // The ownership class is part of an object authorization path, so two object types are two obligations.
  const mixedAuthz = plan.obligations.filter(
    (obligation) => obligation.asset === "route:mixed" && obligation.class === "authz_object",
  )
  expect(mixedAuthz).toHaveLength(2)
  expect(mixedAuthz.map((obligation) => obligation.equivalence_key).sort()).toEqual([
    "route:mixed|/mixed|object|anonymous|order",
    "route:mixed|/mixed|object|required|account",
  ])

  expect(plan.stats.equivalence_savings).toBeGreaterThanOrEqual(2)
  expect(plan.groups.every((group) => group.inputs.length <= 3)).toBe(true)
})

test("emits deterministic ids and a stable order regardless of input order", () => {
  const reversed = ForkCyberObligations.compile({
    assets: [...surfaceAssets].reverse(),
    inputs: [...surfaceInputs].reverse(),
  })
  expect(reversed.obligations.map((obligation) => obligation.id)).toEqual(
    plan.obligations.map((obligation) => obligation.id),
  )
  expect(reversed.obligations.map((obligation) => obligation.equivalence_key)).toEqual(
    plan.obligations.map((obligation) => obligation.equivalence_key),
  )
  expect(new Set(plan.obligations.map((obligation) => obligation.id)).size).toBe(plan.obligations.length)
  for (const obligation of plan.obligations) expect(obligation.id).toMatch(/^ob-[a-z_]+-[0-9a-f]{16}$/)
  expect(ForkCyberObligations.packSummary(ForkCyberObligations.defaultRulePack)).toMatchObject({
    id: "web-api",
    version: 1,
    rules: 9,
  })
  expect(ForkCyberObligations.packSummary(ForkCyberObligations.defaultRulePack).hash).toMatch(/^[0-9a-f]{64}$/)
})

test("accepts the seven actions and rejects an unknown action", () => {
  const id = "ob-authz_object-0123456789abcdef"
  const valid = [
    { action: "compile" },
    { action: "compile", dry_run: true, classes: ["injection"] },
    { action: "list", state: "derived" },
    { action: "get", id },
    { action: "claim", id, revision: 1 },
    { action: "complete", id, outcome: "supported", rationale: "Control and probe differ", evidence: ["artifact"] },
    { action: "block", id, reason: "Feature is out of scope" },
    { action: "gaps", offset: 0 },
  ]
  for (const input of valid) expect(Schema.is(ForkCyberObligations.Action)(input)).toBe(true)
  expect(Schema.is(ForkCyberObligations.Action)({ action: "explode" })).toBe(false)
  expect(Schema.is(ForkCyberObligations.Action)({ action: "get", id: "not a task key" })).toBe(false)
})

test("role ceilings bound which obligations a phase may claim", () => {
  expect(ForkCyberObligations.withinCeiling("cyber-recon", "R1")).toBe(true)
  expect(ForkCyberObligations.withinCeiling("cyber-recon", "R2")).toBe(false)
  expect(ForkCyberObligations.withinCeiling("cyber-exploit-web", "R2")).toBe(true)
  expect(ForkCyberObligations.withinCeiling("cyber-report", "R1")).toBe(false)
  expect(ForkCyberObligations.withinCeiling("build", "R3")).toBe(true)
})

it.live("claims only through a coordination task and records coverage after completion", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
    const graph = store.surfaceGraph
    yield* seed(graph, primary.owner)

    const compiled = yield* ForkCyberObligations.compileAction(store, primary, { action: "compile" })
    expect(compiled).toMatchObject({
      dry_run: false,
      planned: plan.obligations.length,
      created: plan.obligations.length,
    })
    expect(compiled.tasks_created).toBe(plan.obligations.length)
    expect(compiled.task_conflicts).toEqual([])
    expect(
      Exit.isFailure(
        yield* ForkCyberObligations.run(store, { ...primary, agent: "cyber-report" }, { action: "compile" }).pipe(
          Effect.exit,
        ),
      ),
    ).toBe(true)

    // An obligation inserted without its deterministic task cannot be claimed.
    yield* graph.upsertObligation({
      owner: primary.owner,
      id: "ob-manual-deadbeef",
      asset: "route:order-read",
      class: "injection",
      oracle: "sink_specific",
      risk: "R2",
      priority: 1,
      rule_id: "web-injection-v1",
    })
    expect(
      Exit.isFailure(
        yield* ForkCyberObligations.claimAction(store, primary, { action: "claim", id: "ob-manual-deadbeef" }).pipe(
          Effect.exit,
        ),
      ),
    ).toBe(true)

    const injection = plan.obligations.find(
      (obligation) => obligation.asset === "route:search" && obligation.class === "injection",
    )!
    const listed = yield* ForkCyberObligations.listAction(store, primary, { action: "list", asset: "route:search" })
    expect(listed.items.map((obligation) => obligation.id)).toContain(injection.id)

    const claimed = yield* ForkCyberObligations.claimAction(store, primary, { action: "claim", id: injection.id })
    expect(claimed.obligation).toMatchObject({ state: "claimed", session: primary.session, agent: primary.agent })
    expect(claimed.task).toMatchObject({ status: "active", session: primary.session, agent: primary.agent })
    expect(
      Exit.isFailure(
        yield* ForkCyberObligations.claimAction(store, primary, { action: "claim", id: injection.id }).pipe(
          Effect.exit,
        ),
      ),
    ).toBe(true)

    // Completing the obligation before its task is refused.
    expect(
      Exit.isFailure(
        yield* ForkCyberObligations.completeAction(store, primary, {
          action: "complete",
          id: injection.id,
          outcome: "supported",
          rationale: "Too early",
          evidence: ["missing"],
        }).pipe(Effect.exit),
      ),
    ).toBe(true)

    yield* store.start({ ...primary, id: "probe-search", tool: "http_request", input: { path: "/search?q=1" } })
    const artifact = (yield* store.finish(primary.owner, "probe-search", "completed", { status: 200 }))[0]!.id
    yield* store.coordination.run(primary, {
      action: "complete",
      key: claimed.obligation.task,
      revision: claimed.task!.revision,
      outcome: "supported",
      rationale: "The q parameter reached the SQL sink",
      evidence: [artifact],
    })

    // The completed task's outcome is the oracle result; a different verdict is refused.
    expect(
      Exit.isFailure(
        yield* ForkCyberObligations.completeAction(store, primary, {
          action: "complete",
          id: injection.id,
          outcome: "refuted",
          rationale: "Wrong verdict",
          evidence: [artifact],
        }).pipe(Effect.exit),
      ),
    ).toBe(true)

    const completed = yield* ForkCyberObligations.completeAction(store, primary, {
      action: "complete",
      id: injection.id,
      outcome: "supported",
      rationale: "The q parameter reached the SQL sink",
      evidence: [artifact],
    })
    expect(completed.obligation).toMatchObject({ state: "supported", evidence: [artifact] })
    expect(completed.cell).toMatchObject({ applicable: 1, tested: 1, supported: 1, gap: 0 })

    const gaps = yield* ForkCyberObligations.gapsAction(store, primary, { action: "gaps" })
    const cell = gaps.coverage.cells.find((row) => row.asset === "route:search" && row.class === "injection")
    expect(cell).toMatchObject({ applicable: 1, tested: 1, supported: 1, unknown: 0, gap: 0 })
    expect(gaps.work.items.some((obligation) => obligation.id === injection.id)).toBe(false)

    const fetched = yield* ForkCyberObligations.getAction(store, primary, { action: "get", id: injection.id })
    expect(fetched.rule).toMatchObject({ id: "web-injection-v1" })
    expect(fetched.task).toMatchObject({ status: "completed", outcome: "supported" })

    // Recompiling keeps the terminal definition and its coverage instead of rewriting the oracle result.
    const again = yield* ForkCyberObligations.compileAction(store, primary, { action: "compile" })
    expect(again.created).toBe(0)
    expect(again.retained).toBeGreaterThanOrEqual(1)
    const supported = yield* ForkCyberObligations.listAction(store, primary, { action: "list", state: "supported" })
    expect(supported.items.map((obligation) => obligation.id)).toContain(injection.id)
    expect(gaps.uncompiled.count).toBe(0)
    expect(gaps.orphaned.count).toBe(1)
  }),
)

it.live("refuses a phase above an obligation's risk ceiling", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
    const graph = store.surfaceGraph
    yield* seed(graph, primary.owner)
    yield* ForkCyberObligations.compileAction(store, primary, { action: "compile" })
    const injection = plan.obligations.find(
      (obligation) => obligation.class === "injection" && obligation.risk === "R2",
    )!
    expect(
      Exit.isFailure(
        yield* ForkCyberObligations.claimAction(
          store,
          { ...primary, agent: "cyber-recon" },
          {
            action: "claim",
            id: injection.id,
          },
        ).pipe(Effect.exit),
      ),
    ).toBe(true)
  }),
)
