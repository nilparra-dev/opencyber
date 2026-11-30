import { expect, test } from "bun:test"
import { Database } from "bun:sqlite"
import { Effect, Schema } from "effect"
import { mkdir } from "node:fs/promises"
import path from "node:path"
import { ForkCyberAsg } from "@opencode/core/fork-cyber/asg"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { ForkCyberSurfaceMapTools } from "@opencode/core/fork-cyber/tools/surface-map"
import { tmpdirScoped } from "../fixture/tmpdir"

const fixture = path.resolve(import.meta.dir, "../fixture/fork-cyber-asg")
const groundTruth = (await Bun.file(path.join(fixture, "ground-truth.json")).json()) as {
  endpoints: string[]
  parameters: string[]
}
const base = "https://app.northwind.test"

type Store = Effect.Success<ReturnType<typeof ForkCyberStore.open>>
type Assessment = ForkCyberSurfaceMapTools.Assessment
type IngestCapture = {
  execution: string
  evidence: string
  completion_evidence: string[]
  artifact: string
  file: string | null
  sha256: string
  bytes: number
  counts: { assets: number; inputs: number; edges: number; gaps: number; new_gaps: number; created: number; merged: number }
  gaps: ReadonlyArray<{ reason: string; blocker: string }>
  obligations: {
    format: string
    compiled: boolean
    total: number
    tested: number
    by_class: Record<string, number>
    rule_packs: Array<{ id: string; version: number; sha256: string }>
  }
}
type ListCapture = {
  items: Array<{ id: string; kind: string; locator: string; provenance: string; confidence: string }>
  limit: number
  has_more: boolean
  next_cursor: number | null
}
type GapsCapture = {
  items: Array<{ seq: number; source: string; reason: string; blocker: string }>
  limit: number
  has_more: boolean
  next_cursor: number | null
}
type AssetCapture = {
  asset: { id: string; locator: string; provenance: string; confidence: string; attributes: Record<string, unknown> }
  provenance: { primary: string; confidence: string; sources: string[]; first_seen: number; last_seen: number }
  inputs: Array<{ name: string; location: string; provenance: string; type: string }>
  edges: { outgoing: unknown[]; incoming: unknown[] }
}
type ReportCapture = {
  assets: { total: number; by_kind: Record<string, number>; by_provenance: Record<string, number> }
  inputs: { total: number; by_location: Record<string, number> }
  coverage: {
    total_routes: number
    documented_routes: number
    total_inputs: number
    documented_inputs: number
    documented_route_ratio: number | null
    documented_input_ratio: number | null
  }
  gaps: { total: number; by_source: Record<string, number>; by_reason: Record<string, number> }
  ingests: { count: number; last_at: number | null }
  obligations: string
}

const laboratory = Effect.gen(function* () {
  const tmp = yield* tmpdirScoped()
  const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
  const assessment: Assessment = {
    owner: "owner",
    session: "session",
    agent: "build",
    directory: fixture,
    permission: () => Effect.void,
  }
  return { tmp, store, assessment }
})

const ingest = (
  store: Store,
  assessment: Assessment,
  source: ForkCyberAsg.Source,
  file: string,
  options: { base?: string; unreached?: readonly string[] } = {},
) => ForkCyberSurfaceMapTools.run(store, assessment, { action: "ingest", source, file, ...options })

const capture = (value: unknown) => value as unknown as IngestCapture
const listing = (value: unknown) => value as unknown as ListCapture
const listedGaps = (value: unknown) => value as unknown as GapsCapture
const asset = (value: unknown) => value as unknown as AssetCapture
const report = (value: unknown) => value as unknown as ReportCapture
const failure = <A>(effect: Effect.Effect<A, unknown>) =>
  Effect.map(Effect.flip(effect), (error) => (error instanceof Error ? error.message : String(error)))

async function text(file: string) {
  return Bun.file(path.join(fixture, file)).text()
}

test("migrations 14 and 15 create the attack surface graph and obligations and preserve existing rows", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const file = path.join(tmp.path, "evidence.sqlite")
        yield* Effect.scoped(
          Effect.gen(function* () {
            const store = yield* ForkCyberStore.open(file)
            yield* store.append("owner", "existing evidence")
          }),
        )
        using database = new Database(file)
        for (const table of ["surface_edge", "surface_input", "surface_asset", "surface_gap", "surface_ingest"])
          database.run(`DROP TABLE ${table}`)
        database.run("PRAGMA user_version = 13")
        const store = yield* ForkCyberStore.open(file)
        expect(database.query("PRAGMA user_version").get()).toEqual({ user_version: 19 })
        expect((yield* store.notes("owner"))[0]?.content).toBe("existing evidence")
        expect(listing(yield* store.asg.list("owner"))).toMatchObject({ items: [], has_more: false, next_cursor: null })
        expect((yield* store.asg.report("owner")).obligations).toMatchObject({
          compiled: false,
          total: 0,
          rule_packs: [],
        })
      }),
    ),
  )
}, 15000)

test("every ingest source produces routes, inputs, provenance and confidence", async () => {
  const openapi = ForkCyberAsg.parseOpenApi("openapi", await text("openapi.json"))
  expect(openapi.ok).toBe(true)
  if (!openapi.ok) return
  expect(openapi.graph.assets.filter((item) => item.kind === "route")).toHaveLength(13)
  expect(openapi.graph.assets.filter((item) => item.kind === "operation")).toHaveLength(13)
  expect(openapi.graph.inputs).toHaveLength(33)
  expect(openapi.graph.edges.filter((item) => item.kind === "handles")).toHaveLength(13)
  const list = openapi.graph.inputs.filter((item) => item.asset.locator === "GET https://api.northwind.test/v1/orders")
  expect(list.find((item) => item.name === "status")?.constraints).toMatchObject({ enum: ["open", "paid", "shipped"] })
  expect(list.find((item) => item.name === "x-tenant")?.required).toBe(true)
  expect(list.find((item) => item.name === "x-tenant")?.constraints).toMatchObject({ pattern: "^[a-z0-9-]+$" })
  expect(
    openapi.graph.assets.find((item) => item.locator === "GET https://api.northwind.test/v1/orders")?.attributes.auth,
  ).toBe("bearerAuth")
  expect(
    openapi.graph.assets.find((item) => item.locator === "POST https://api.northwind.test/v1/auth/login")?.attributes
      .auth,
  ).toBe("anonymous")
  const created = openapi.graph.inputs.filter((item) => item.asset.locator === "POST https://api.northwind.test/v1/orders")
  expect(created.find((item) => item.name === "customer_id")?.constraints).toMatchObject({ format: "uuid" })
  expect(created.find((item) => item.name === "customer_id")?.required).toBe(true)
  expect(created.find((item) => item.name === "items.sku")?.required).toBe(true)
  expect(created.find((item) => item.name === "items.quantity")?.constraints).toMatchObject({ minimum: 1 })
  expect(created.find((item) => item.name === "shipping.zip")?.constraints).toMatchObject({ pattern: "^[0-9]{5}$" })
  expect(created.find((item) => item.name === "priority")?.constraints).toMatchObject({ enum: ["standard", "express"] })

  const har = ForkCyberAsg.parseHar("har", await text("har.json"))
  expect(har.ok).toBe(true)
  if (!har.ok) return
  expect(har.graph.assets.filter((item) => item.kind === "route")).toHaveLength(4)
  expect(har.graph.inputs).toHaveLength(10)
  expect(har.graph.assets.every((item) => item.provenance === "har" && item.confidence === "confirmed")).toBe(true)
  expect(har.graph.inputs.map((item) => item.name).sort()).toContain("x-api-key")
  expect(har.graph.inputs.find((item) => item.name === "items")?.type).toBe("array")
  // Captured values are never part of the graph.
  expect(JSON.stringify(har.graph.inputs)).not.toContain("fixture")
  expect(JSON.stringify(har.graph.inputs)).not.toContain("Bearer")

  const html = ForkCyberAsg.parseHtml("html", await text("page.html"), { base })
  expect(html.ok).toBe(true)
  if (!html.ok) return
  expect(html.graph.assets.filter((item) => item.kind === "route")).toHaveLength(5)
  expect(html.graph.inputs).toHaveLength(6)
  const ticket = html.graph.inputs.filter(
    (item) => item.asset.locator === "POST https://app.northwind.test/support/tickets",
  )
  expect(ticket.find((item) => item.name === "severity")?.constraints).toMatchObject({ enum: ["low", "high"] })
  expect(ticket.find((item) => item.name === "message")?.required).toBe(true)
  expect(html.graph.gaps).toEqual([])

  const javascript = ForkCyberAsg.parseJavaScript("js", await text("bundle.js"), { base })
  expect(javascript.ok).toBe(true)
  if (!javascript.ok) return
  expect(javascript.graph.assets.filter((item) => item.kind === "route")).toHaveLength(7)
  expect(javascript.graph.inputs).toHaveLength(1)
  expect(javascript.graph.inputs[0]).toMatchObject({ name: "format", location: "query", provenance: "code" })
  expect(
    javascript.graph.assets.find((item) => item.locator === "GET https://app.northwind.test/api/profile")?.confidence,
  ).toBe("likely")
  expect(
    javascript.graph.assets.some((item) => item.locator === "GET https://app.northwind.test/login"),
  ).toBe(false)
  expect(
    javascript.graph.assets.some((item) => item.locator === "POST https://app.northwind.test/api/preferences"),
  ).toBe(true)
})

test("canonicalization normalizes routes, inputs and query order", () => {
  expect(ForkCyberAsg.canonicalUrl("HTTPS://API.Northwind.TEST:443//v1//orders/?b=2&a=1#top")).toBe(
    "https://api.northwind.test/v1/orders?a=1&b=2",
  )
  expect(ForkCyberAsg.canonicalPath("/v1//orders/")).toBe("/v1/orders")
  expect(ForkCyberAsg.canonicalPath("/v1/orders/{orderId}")).toBe("/v1/orders/{orderId}")
  expect(ForkCyberAsg.canonicalRoute("post", "https://api.northwind.test/v1/orders")).toBe(
    "POST https://api.northwind.test/v1/orders",
  )
  expect(ForkCyberAsg.canonicalInputKey("GET https://x.test/a", "query", "q")).toBe("GET https://x.test/a|query|q")
  expect(ForkCyberAsg.assetID("owner", "route", "GET https://x.test/a")).toBe(
    ForkCyberAsg.assetID("owner", "route", "GET https://x.test/a"),
  )
  expect(ForkCyberAsg.assetID("owner", "route", "GET https://x.test/a")).not.toBe(
    ForkCyberAsg.assetID("other", "route", "GET https://x.test/a"),
  )
})

test("duplicate routes merge, provenance keeps its primary source and confidence never drops", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store, assessment } = yield* laboratory
        yield* ingest(store, assessment, "openapi", "openapi.json")
        const before = listing(yield* store.asg.list("owner", { kind: "route", limit: 100 })).items.find(
          (item) => item.locator === "POST https://api.northwind.test/v1/orders",
        )!
        const first = asset(yield* store.asg.get("owner", before.id))
        expect(first.provenance.sources).toEqual(["spec"])
        yield* ingest(store, assessment, "har", "har.json")
        const merged = asset(yield* store.asg.get("owner", before.id))
        expect(merged.asset.id).toBe(before.id)
        expect(merged.asset.provenance).toBe("spec")
        expect(merged.asset.confidence).toBe("confirmed")
        expect(merged.provenance.sources).toEqual(["spec", "har"])
        expect(merged.inputs.find((item) => item.location === "query" && item.name === "dry_run")?.provenance).toBe(
          "har",
        )
        expect(merged.inputs.find((item) => item.location === "body" && item.name === "customer_id")?.provenance).toBe(
          "spec",
        )
        expect(merged.inputs.find((item) => item.location === "header" && item.name === "authorization")).toBeDefined()
        expect(merged.edges.outgoing.length).toBeGreaterThan(0)
        expect(first.asset.id).toBe(merged.asset.id)
      }),
    ),
  )
}, 15000)

test("confidence only rises and sources union when code meets a crawl", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const project = path.join(tmp.path, "project")
        yield* Effect.promise(() => mkdir(project, { recursive: true }))
        yield* Effect.promise(() => Bun.write(path.join(project, "candidate.js"), 'const route = "/api/upgrade"\n'))
        yield* Effect.promise(() =>
          Bun.write(path.join(project, "page.html"), '<html><body><a href="/api/upgrade">Upgrade</a></body></html>'),
        )
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const assessment: Assessment = {
          owner: "owner",
          session: "session",
          agent: "build",
          directory: project,
          permission: () => Effect.void,
        }
        yield* ingest(store, assessment, "js", "candidate.js", { base })
        const route = listing(yield* store.asg.list("owner", { kind: "route", limit: 100 })).items.find(
          (item) => item.locator === "GET https://app.northwind.test/api/upgrade",
        )!
        expect(asset(yield* store.asg.get("owner", route.id))).toMatchObject({
          asset: { provenance: "code", confidence: "candidate" },
        })
        yield* ingest(store, assessment, "html", "page.html", { base })
        const raised = asset(yield* store.asg.get("owner", route.id))
        expect(raised.asset.provenance).toBe("crawl")
        expect(raised.asset.confidence).toBe("likely")
        expect(raised.provenance.sources).toEqual(["crawl", "code"])
        yield* ingest(store, assessment, "js", "candidate.js", { base })
        const repeated = asset(yield* store.asg.get("owner", route.id))
        expect(repeated.asset.provenance).toBe("crawl")
        expect(repeated.asset.confidence).toBe("likely")
        expect(repeated.provenance.sources).toEqual(["crawl", "code"])
      }),
    ),
  )
}, 15000)

test("re-ingesting the same artifact is idempotent for the graph and still records an ingest", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store, assessment } = yield* laboratory
        const first = capture(yield* ingest(store, assessment, "openapi", "openapi.json"))
        const routes = listing(yield* store.asg.list("owner", { kind: "route", limit: 100 })).items
        const inputs = (yield* store.asg.report("owner")).coverage.total_inputs
        expect(first.counts.created).toBeGreaterThan(0)
        expect(first.counts.merged).toBe(0)
        const second = capture(yield* ingest(store, assessment, "openapi", "openapi.json"))
        expect(listing(yield* store.asg.list("owner", { kind: "route", limit: 100 })).items).toHaveLength(routes.length)
        expect((yield* store.asg.report("owner")).coverage.total_inputs).toBe(inputs)
        expect(second.sha256).toBe(first.sha256)
        expect(second.counts.created).toBe(0)
        expect(second.counts.merged).toBeGreaterThan(0)
        expect((yield* store.asg.ingests("owner")).items).toHaveLength(2)
        expect((yield* store.executions("owner")).filter((item) => item.tool === "cyber_surface_map")).toHaveLength(2)
        const route = listing(yield* store.asg.list("owner", { kind: "route", limit: 100 })).items[0]!
        expect(route.id).toBe(ForkCyberAsg.assetID("owner", "route", route.locator))
      }),
    ),
  )
}, 15000)

test("owner isolation hides assets, inputs, gaps and report counts", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store, assessment } = yield* laboratory
        yield* ingest(store, assessment, "openapi", "openapi.json", { unreached: ["partner API"] })
        const route = listing(yield* store.asg.list("owner", { kind: "route", limit: 1 })).items[0]!
        expect(listing(yield* store.asg.list("other")).items).toEqual([])
        expect(listedGaps(yield* store.asg.gaps("other")).items).toEqual([])
        expect((yield* failure(store.asg.get("other", route.id))).includes("not found")).toBe(true)
        const other = report(yield* store.asg.report("other"))
        expect(other.assets.total).toBe(0)
        expect(other.inputs.total).toBe(0)
        expect(other.gaps.total).toBe(0)
        expect(other.ingests.count).toBe(0)
      }),
    ),
  )
}, 15000)

test("ingest refuses unconfined files, oversized files and another owner's artifact", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const project = path.join(tmp.path, "project")
        yield* Effect.promise(() => mkdir(project, { recursive: true }))
        yield* Effect.promise(() => Bun.write(path.join(tmp.path, "outside.json"), "{}"))
        yield* Effect.promise(() => Bun.write(path.join(project, "big.json"), "x".repeat(2 * 1024 * 1024 + 1)))
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const assessment: Assessment = {
          owner: "owner",
          session: "session",
          agent: "build",
          directory: project,
          permission: () => Effect.void,
        }
        expect(
          (yield* failure(ingest(store, assessment, "openapi", path.join(project, "big.json")))).includes(
            "project-relative",
          ),
        ).toBe(true)
        expect((yield* failure(ingest(store, assessment, "openapi", "../outside.json"))).includes("outside")).toBe(
          true,
        )
        expect((yield* failure(ingest(store, assessment, "openapi", "big.json"))).includes("2 MiB")).toBe(true)
        expect(
          (yield* failure(
            ingest(store, assessment, "openapi", "big.json", { base: "not a url" }),
          )).includes("2 MiB"),
        ).toBe(true)
        const permissionRefused = yield* failure(
          ForkCyberSurfaceMapTools.run(
            store,
            { ...assessment, permission: () => Effect.fail(new Error("permission denied")) },
            { action: "ingest", source: "openapi", file: "big.json" },
          ),
        )
        expect(permissionRefused).toBe("permission denied")
        yield* store.start({
          id: "source-execution",
          owner: "owner",
          session: "session",
          agent: "build",
          tool: "fixture",
          input: {},
        })
        const artifact = yield* store.artifact(
          "owner",
          "source-execution",
          "input",
          Buffer.from("{}"),
          "application/json",
        )
        expect(
          (yield* failure(
            ForkCyberSurfaceMapTools.run(
              store,
              { ...assessment, owner: "other" },
              { action: "ingest", source: "openapi", artifact: artifact[0]!.id },
            ),
          )).includes("not found"),
        ).toBe(true)
        expect(Schema.is(ForkCyberSurfaceMapTools.Ingest)({ action: "ingest", source: "openapi" })).toBe(false)
        expect(
          Schema.is(ForkCyberSurfaceMapTools.Ingest)({
            action: "ingest",
            source: "openapi",
            file: "a.json",
            artifact: "artifact",
          }),
        ).toBe(false)
        expect(
          Schema.is(ForkCyberSurfaceMapTools.Ingest)({
            action: "ingest",
            source: "openapi",
            file: "a.json",
          }),
        ).toBe(true)
      }),
    ),
  )
}, 15000)

test("failures and unknown areas become durable gaps instead of silence", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store, assessment } = yield* laboratory
        expect((yield* failure(ingest(store, assessment, "openapi", "gaps/malformed.json"))).includes("JSON")).toBe(
          true,
        )
        expect((yield* failure(ingest(store, assessment, "openapi", "gaps/openapi.yaml"))).includes("YAML")).toBe(
          true,
        )
        expect((yield* failure(ingest(store, assessment, "openapi", "gaps/openapi.yaml"))).includes("YAML")).toBe(
          true,
        )
        expect((yield* failure(ingest(store, assessment, "postman", "gaps/malformed.json"))).includes("Postman")).toBe(
          true,
        )
        const relative = capture(yield* ingest(store, assessment, "html", "gaps/relative.html"))
        expect(relative.gaps.map((item) => item.reason)).toContain("relative_url_without_base")
        expect(
          listing(yield* store.asg.list("owner", { kind: "route", limit: 100 })).items.some(
            (item) => item.locator === "POST /login",
          ),
        ).toBe(true)
        const unreached = capture(
          yield* ingest(store, assessment, "openapi", "openapi.json", {
            unreached: ["authenticated admin area not reached", "scope-filtered partner service"],
          }),
        )
        expect(unreached.gaps.filter((item) => item.reason === "unreached")).toHaveLength(2)
        const gaps = listedGaps(yield* store.asg.gaps("owner", { source: "openapi", limit: 100 }))
        const reasons = gaps.items.map((item) => item.reason)
        expect(reasons).toContain("malformed_document")
        expect(reasons).toContain("unsupported_format")
        expect(reasons.filter((reason) => reason === "unreached")).toHaveLength(2)
        // The duplicate YAML attempt did not append a second identical gap.
        expect(gaps.items.filter((item) => item.blocker.includes("YAML"))).toHaveLength(1)
        const executions = (yield* store.executions("owner")).filter((item) => item.tool === "cyber_surface_map")
        expect(executions.filter((item) => item.status === "error")).toHaveLength(4)
        expect(executions.filter((item) => item.status === "completed")).toHaveLength(2)
      }),
    ),
  )
}, 15000)

test("parser gaps cover unsupported versions, missing servers, unresolved refs and truncation", () => {
  const version = ForkCyberAsg.parseOpenApi("openapi", JSON.stringify({ openapi: "4.0.0", paths: {} }))
  expect(version.ok).toBe(false)
  expect(version.ok ? [] : version.gaps.map((item) => item.reason)).toContain("unsupported_version")
  const server = ForkCyberAsg.parseOpenApi("openapi", JSON.stringify({ openapi: "3.0.3", paths: { "/x": { get: {} } } }))
  expect(server.ok).toBe(true)
  if (server.ok) expect(server.graph.gaps.map((item) => item.reason)).toContain("missing_server")
  const reference = ForkCyberAsg.parseOpenApi(
    "openapi",
    JSON.stringify({
      openapi: "3.0.3",
      servers: [{ url: "https://api.example.test" }],
      paths: { "/x": { get: { parameters: [{ $ref: "#/components/parameters/missing" }] } } },
    }),
  )
  expect(reference.ok).toBe(true)
  if (reference.ok) expect(reference.graph.gaps.map((item) => item.reason)).toContain("unresolved_ref")
  const many = Array.from({ length: ForkCyberAsg.MAX_JS_FINDINGS + 20 }, (_, index) => `"/api/item${index}"`).join(",")
  const truncated = ForkCyberAsg.parseJavaScript("js", many)
  expect(truncated.ok).toBe(true)
  if (truncated.ok)
    expect(truncated.graph.gaps.map((item) => item.reason)).toContain("truncated")
})

test("report counts documentation coverage and the compiled obligation summary", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store, assessment } = yield* laboratory
        yield* ingest(store, assessment, "openapi", "openapi.json")
        yield* ingest(store, assessment, "har", "har.json")
        yield* ingest(store, assessment, "html", "page.html", { base })
        yield* ingest(store, assessment, "js", "bundle.js", { base })
        const captured = report(yield* store.asg.report("owner"))
        expect(captured.assets.by_kind.route).toBe(27)
        expect(captured.assets.by_kind.host).toBe(3)
        expect(captured.inputs.total).toBe(48)
        expect(captured.inputs.by_location).toMatchObject({ query: 12, header: 4, cookie: 2, body: 17, path: 7, form: 6 })
        expect(captured.coverage).toMatchObject({
          total_routes: 27,
          documented_routes: 13,
          total_inputs: 48,
          documented_inputs: 33,
        })
        expect(captured.coverage.documented_route_ratio).toBeCloseTo(13 / 27, 10)
        expect(captured.coverage.documented_input_ratio).toBeCloseTo(33 / 48, 10)
        expect(captured.ingests.count).toBe(4)
        expect(captured.obligations).toMatchObject({ compiled: false, total: 0 })
        expect((yield* store.asg.report("owner")).gaps.total).toBe(0)
      }),
    ),
  )
}, 20000)

test("list and gaps paginate with bounded limits and stable cursors", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store, assessment } = yield* laboratory
        yield* ingest(store, assessment, "openapi", "openapi.json", {
          unreached: ["admin area", "partner API", "VPN-only service"],
        })
        const first = listing(yield* store.asg.list("owner", { limit: 5 }))
        expect(first.items).toHaveLength(5)
        expect(first.has_more).toBe(true)
        expect(first.next_cursor).toBe(5)
        const second = listing(yield* store.asg.list("owner", { limit: 5, offset: first.next_cursor! }))
        expect(second.items).toHaveLength(5)
        expect(second.items.some((item) => first.items.some((entry) => entry.id === item.id))).toBe(false)
        expect(listing(yield* store.asg.list("owner", { kind: "route", limit: 100 })).items.every((item) => item.kind === "route")).toBe(true)
        expect(
          listing(yield* store.asg.list("owner", { provenance: "spec", limit: 100 })).items.every(
            (item) => item.provenance === "spec",
          ),
        ).toBe(true)
        const gaps = listedGaps(yield* store.asg.gaps("owner", { limit: 1 }))
        expect(gaps.items).toHaveLength(1)
        expect(gaps.has_more).toBe(true)
        expect(gaps.next_cursor).toBe(1)
        const next = listedGaps(yield* store.asg.gaps("owner", { limit: 1, offset: 1 }))
        expect(next.items[0]?.seq).toBeGreaterThan(gaps.items[0]!.seq)
      }),
    ),
  )
}, 15000)

test("portable and analysis archives carry the ASG and purge leaves other owners untouched", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store, assessment } = yield* laboratory
        const result = capture(
          yield* ingest(store, assessment, "openapi", "openapi.json", { unreached: ["authenticated area"] }),
        )
        yield* ingest(store, { ...assessment, owner: "other" }, "har", "har.json")
        const archive = yield* store.exportArchive("owner")
        expect(archive.format).toBe("opencyber-archive-v2")
        expect(archive.surface_assets).toHaveLength(result.counts.assets)
        expect(archive.surface_inputs).toHaveLength(result.counts.inputs)
        expect(archive.surface_edges).toHaveLength(result.counts.edges)
        expect(archive.surface_ingests).toHaveLength(1)
        expect(archive.surface_gaps).toHaveLength(result.counts.gaps)
        expect(archive.surface_assets.every((row) => row.owner === "owner")).toBe(true)
        expect(
          archive.surface_assets.some(
            (row) => row.kind === "route" && row.locator === "POST https://api.northwind.test/v1/orders",
          ),
        ).toBe(true)
        expect(
          archive.surface_inputs.some((row) => row.location === "body" && row.name === "customer_id"),
        ).toBe(true)
        expect(archive.surface_edges.some((row) => row.kind === "handles")).toBe(true)
        expect(archive.surface_ingests[0]).toMatchObject({ source: "openapi", artifact: result.artifact })
        expect(JSON.parse(String(archive.surface_ingests[0]?.counts))).toEqual(result.counts)
        expect(archive.surface_gaps[0]).toMatchObject({ reason: "unreached" })
        const assetIDs = archive.surface_assets.map((row) => String(row.id))
        expect(assetIDs).toEqual([...assetIDs].sort())
        const inputKeys = archive.surface_inputs.map(
          (row) => `${row.asset}\u0000${row.location}\u0000${row.name}`,
        )
        expect(inputKeys).toEqual([...inputKeys].sort())
        const edgeKeys = archive.surface_edges.map(
          (row) => `${row.from_asset}\u0000${row.to_asset}\u0000${row.kind}`,
        )
        expect(edgeKeys).toEqual([...edgeKeys].sort())
        const ingestSeqs = archive.surface_ingests.map((row) => Number(row.seq))
        expect(ingestSeqs).toEqual([...ingestSeqs].sort((left, right) => left - right))
        const gapSeqs = archive.surface_gaps.map((row) => Number(row.seq))
        expect(gapSeqs).toEqual([...gapSeqs].sort((left, right) => left - right))
        const analysis = yield* store.analysisArchive("owner")
        expect(analysis.format).toBe("opencyber-analysis-evidence-v1")
        expect(analysis.surface_assets).toEqual(archive.surface_assets)
        expect(analysis.surface_inputs).toEqual(archive.surface_inputs)
        expect(analysis.surface_edges).toEqual(archive.surface_edges)
        expect(analysis.surface_ingests).toEqual(archive.surface_ingests)
        expect(analysis.surface_gaps).toEqual(archive.surface_gaps)
        expect(analysis.shared_context).toContain("attack surface graph")
        yield* store.purge("owner")
        const purged = yield* store.exportArchive("owner")
        expect(purged.surface_assets).toEqual([])
        expect(purged.surface_inputs).toEqual([])
        expect(purged.surface_edges).toEqual([])
        expect(purged.surface_ingests).toEqual([])
        expect(purged.surface_gaps).toEqual([])
        const surviving = yield* store.exportArchive("other")
        expect(surviving.surface_assets.length).toBeGreaterThan(0)
        expect(surviving.surface_inputs.length).toBeGreaterThan(0)
        expect(surviving.surface_edges.length).toBeGreaterThan(0)
        expect(surviving.surface_ingests).toHaveLength(1)
        expect(surviving.surface_gaps).toEqual([])
      }),
    ),
  )
}, 20000)

test("the tool exposes list, get, gaps and report over the recorded graph", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store, assessment } = yield* laboratory
        yield* ingest(store, assessment, "openapi", "openapi.json", { unreached: ["authenticated area"] })
        const first = listing(
          yield* ForkCyberSurfaceMapTools.run(store, assessment, { action: "list", kind: "route", limit: 2 }),
        )
        expect(first.items).toHaveLength(2)
        expect(first.has_more).toBe(true)
        expect(first.next_cursor).toBe(2)
        const detail = asset(
          yield* ForkCyberSurfaceMapTools.run(store, assessment, { action: "get", id: first.items[0]!.id }),
        )
        expect(detail.asset.id).toBe(first.items[0]!.id)
        expect(detail.inputs.length).toBeGreaterThan(0)
        const gaps = listedGaps(
          yield* ForkCyberSurfaceMapTools.run(store, assessment, { action: "gaps", source: "openapi" }),
        )
        expect(gaps.items.map((item) => item.reason)).toContain("unreached")
        const summary = report(yield* ForkCyberSurfaceMapTools.run(store, assessment, { action: "report" }))
        expect(summary.coverage.total_routes).toBe(13)
        expect(summary.obligations).toMatchObject({ compiled: false, total: 0 })
      }),
    ),
  )
}, 15000)

test("one execution and source artifact are recorded per ingest with completion evidence", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store, assessment } = yield* laboratory
        const result = capture(
          yield* ingest(store, assessment, "openapi", "openapi.json", { unreached: ["authenticated area"] }),
        )
        const execution = (yield* store.executions("owner")).find((item) => item.id === result.execution)
        expect(execution).toMatchObject({ tool: "cyber_surface_map", status: "completed" })
        const artifacts = yield* store.artifacts("owner", result.execution)
        expect(artifacts.filter((item) => item.kind === "surface.source")).toHaveLength(1)
        expect(artifacts.some((item) => item.id === result.evidence && item.kind === "output")).toBe(true)
        const source = yield* store.readArtifact("owner", result.artifact)
        expect(ForkCyberStore.digest(source.bytes)).toBe(result.sha256)
        expect(source.media_type).toBe("application/json")
        const output = yield* store.readArtifact("owner", result.evidence)
        expect(output.status).toBe("completed")
        expect(JSON.parse(output.bytes.toString())).toMatchObject({
          counts: result.counts,
          obligations: { compiled: false, total: 0 },
        })
        const ingests = (yield* store.asg.ingests("owner")).items
        expect(ingests).toHaveLength(1)
        expect(ingests[0]).toMatchObject({
          execution: result.execution,
          source: "openapi",
          artifact: result.artifact,
          sha256: result.sha256,
          bytes: result.bytes,
          counts: result.counts,
        })
        expect(result.counts.new_gaps).toBe(1)
        yield* store.purge("owner")
        expect(listing(yield* store.asg.list("owner")).items).toEqual([])
        expect(listedGaps(yield* store.asg.gaps("owner")).items).toEqual([])
        expect(report(yield* store.asg.report("owner")).ingests.count).toBe(0)
      }),
    ),
  )
}, 15000)

test("corpus benchmark reaches 95% endpoint recall and 90% parameter recall", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store, assessment } = yield* laboratory
        yield* ingest(store, assessment, "openapi", "openapi.json")
        yield* ingest(store, assessment, "har", "har.json")
        yield* ingest(store, assessment, "html", "page.html", { base })
        yield* ingest(store, assessment, "js", "bundle.js", { base })
        const routes = listing(yield* store.asg.list("owner", { kind: "route", limit: 100 })).items
        const foundEndpoints = new Set(routes.map((item) => item.locator))
        const foundParameters = new Set<string>()
        for (const route of routes) {
          const detail = asset(yield* store.asg.get("owner", route.id))
          for (const input of detail.inputs)
            foundParameters.add(`${route.locator}|${input.location}|${input.name}`)
        }
        const endpointHits = groundTruth.endpoints.filter((item) => foundEndpoints.has(item))
        const parameterHits = groundTruth.parameters.filter((item) => foundParameters.has(item))
        const endpointRecall = endpointHits.length / groundTruth.endpoints.length
        const parameterRecall = parameterHits.length / groundTruth.parameters.length
        expect(groundTruth.endpoints.length).toBeGreaterThanOrEqual(12)
        expect(groundTruth.parameters.length).toBeGreaterThanOrEqual(24)
        expect(
          endpointRecall,
          `endpoint recall ${endpointHits.length}/${groundTruth.endpoints.length} = ${endpointRecall.toFixed(4)}; missing: ${groundTruth.endpoints
            .filter((item) => !foundEndpoints.has(item))
            .join(", ")}`,
        ).toBeGreaterThanOrEqual(0.95)
        expect(
          parameterRecall,
          `parameter recall ${parameterHits.length}/${groundTruth.parameters.length} = ${parameterRecall.toFixed(4)}; missing: ${groundTruth.parameters
            .filter((item) => !foundParameters.has(item))
            .join(", ")}`,
        ).toBeGreaterThanOrEqual(0.9)
      }),
    ),
  )
}, 20000)
