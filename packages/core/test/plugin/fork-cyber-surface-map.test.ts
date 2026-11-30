import { expect } from "bun:test"
import { Context, Effect, Layer, Schema } from "effect"
import { SqlClient } from "effect/sql"
import path from "node:path"
import { sqliteLayer } from "#sqlite"
import { ForkCyberDecision } from "@opencode/core/fork-cyber/decision"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { ForkCyberSurfaceMap } from "@opencode/core/fork-cyber/surface-map"
import { ForkCyberSurfaceMapTools } from "@opencode/core/fork-cyber/tools/surface-map"
import { tmpdirScoped } from "../fixture/tmpdir"
import { it } from "../lib/effect"

const actor = { owner: "owner", session: "owner", agent: "build" }

const openapi = {
  openapi: "3.0.3",
  info: { title: "Orders", version: "1" },
  servers: [{ url: "https://api.example.test/v1" }],
  security: [{ bearerAuth: [] }],
  paths: {
    "/orders/{id}": {
      parameters: [{ name: "id", in: "path", required: true, schema: { type: "string", pattern: "^[0-9]+$" } }],
      get: {
        operationId: "getOrder",
        parameters: [
          { name: "expand", in: "query", schema: { type: "string", enum: ["items", "customer"] } },
          { name: "X-Request-Id", in: "header", schema: { type: "string", format: "uuid" } },
        ],
        responses: { "200": { description: "ok" } },
      },
    },
    "/orders": {
      post: {
        security: [],
        requestBody: {
          required: true,
          content: {
            "application/json": { schema: { $ref: "#/components/schemas/OrderInput" } },
          },
        },
        responses: { "201": { description: "created" } },
      },
    },
    "/health": { get: { security: [], responses: { "200": { description: "ok" } } } },
  },
  components: {
    schemas: {
      OrderInput: {
        type: "object",
        required: ["customer", "items"],
        properties: {
          customer: { $ref: "#/components/schemas/Customer" },
          items: {
            type: "array",
            items: {
              type: "object",
              required: ["sku"],
              properties: {
                sku: { type: "string", maxLength: 32 },
                quantity: { type: "integer", minimum: 1 },
              },
            },
          },
          note: { type: "string" },
        },
      },
      Customer: {
        type: "object",
        required: ["email"],
        properties: { email: { type: "string", format: "email" } },
      },
    },
  },
}

const openapiText = () => JSON.stringify(openapi)

it.live("ingests OpenAPI operations into deterministic assets and inputs", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const store = yield* ForkCyberStore.open(path.join(tmp.path, "surface-map.sqlite"))
    const first = yield* ForkCyberSurfaceMap.ingest(store, actor, {
      bytes: Buffer.from(openapiText()),
      label: "openapi.json",
      format: "openapi",
    })

    expect(first.format).toBe("openapi")
    expect(first.counts.assets).toEqual({ created: 4, updated: 0 })
    expect(first.counts.inputs).toEqual({ created: 7, updated: 0 })
    expect(first.counts.assets_by_kind).toEqual({ host: 1, route: 3 })
    expect(first.counts.inputs_by_location).toEqual({ body: 4, header: 1, path: 1, query: 1 })
    expect(first.unresolved).toEqual({ total: 0, by_reason: {}, items: [], truncated: false })
    expect(first.network_requests).toBe(0)
    expect(first.model_calls).toBe(0)
    expect(first.edges).toBeNull()
    expect(first.preview.assets).toContain("route:GET /v1/orders/{id}")

    const evidence = yield* store.readArtifact(actor.owner, first.evidence)
    expect(evidence.kind).toBe("output")
    const sourceArtifact = yield* store.readArtifact(actor.owner, first.source.artifact)
    expect(sourceArtifact.kind).toBe("surface_map.source")

    const assets = yield* store.surfaceGraph.listAssets(actor.owner)
    expect(assets.map((entry) => entry.id)).toEqual([
      "host:api.example.test",
      "route:GET /v1/health",
      "route:GET /v1/orders/{id}",
      "route:POST /v1/orders",
    ])
    expect(assets.find((entry) => entry.id === "route:GET /v1/orders/{id}")).toMatchObject({
      kind: "route",
      locator: "GET /v1/orders/{id}",
      provenance: "spec",
      confidence: "confirmed",
    })

    const inputs = yield* store.surfaceGraph.listInputs(actor.owner)
    expect(inputs.map((entry) => entry.id)).toEqual([
      "input:route:GET /v1/orders/{id}/header.X-Request-Id",
      "input:route:GET /v1/orders/{id}/path.id",
      "input:route:GET /v1/orders/{id}/query.expand",
      "input:route:POST /v1/orders/body.customer.email",
      "input:route:POST /v1/orders/body.items[].quantity",
      "input:route:POST /v1/orders/body.items[].sku",
      "input:route:POST /v1/orders/body.note",
    ])
    expect(inputs.find((entry) => entry.id === "input:route:GET /v1/orders/{id}/path.id")).toEqual({
      id: "input:route:GET /v1/orders/{id}/path.id",
      asset: "route:GET /v1/orders/{id}",
      location: "path",
      name: "id",
      type: "string",
      constraints: "pattern=^[0-9]+$",
      required: true,
      auth: "bearerAuth",
      ownership: null,
      sink: null,
      canonicalization: null,
    })
    expect(inputs.find((entry) => entry.id === "input:route:POST /v1/orders/body.customer.email")?.constraints).toBe(
      "content_type=application/json; body_required=true; format=email",
    )
    expect(inputs.find((entry) => entry.id === "input:route:POST /v1/orders/body.items[].sku")?.constraints).toBe(
      "content_type=application/json; body_required=true; maxLength=32",
    )
    expect(inputs.find((entry) => entry.id === "input:route:POST /v1/orders/body.note")?.required).toBe(false)

    const second = yield* ForkCyberSurfaceMap.ingest(store, actor, {
      bytes: Buffer.from(openapiText()),
      label: "openapi.json",
      format: "openapi",
    })
    expect(second.counts.assets).toEqual({ created: 0, updated: 4 })
    expect(second.counts.inputs).toEqual({ created: 0, updated: 7 })
    expect(yield* store.surfaceGraph.listAssets(actor.owner)).toHaveLength(4)
    expect(yield* store.surfaceGraph.listInputs(actor.owner)).toHaveLength(7)

    const listed = yield* ForkCyberSurfaceMap.list(store, actor, { action: "list" })
    expect(listed.total).toBe(4)
    expect(listed.items.map((entry) => entry.id)).toEqual([
      "host:api.example.test",
      "route:GET /v1/health",
      "route:GET /v1/orders/{id}",
      "route:POST /v1/orders",
    ])
    expect(listed.items.find((entry) => entry.id === "route:POST /v1/orders")?.input_count).toBe(4)
    const routes = yield* ForkCyberSurfaceMap.list(store, actor, { action: "list", kind: "route", limit: 2 })
    expect(routes.total).toBe(3)
    expect(routes.items).toHaveLength(2)
    expect(routes.has_more).toBe(true)
    expect(routes.next_offset).toBe(2)

    const route = yield* ForkCyberSurfaceMap.get(store, actor, {
      action: "get",
      id: "route:GET /v1/orders/{id}",
    })
    expect(route.asset?.id).toBe("route:GET /v1/orders/{id}")
    expect(route.input).toBeNull()
    expect(route.inputs?.total).toBe(3)

    const input = yield* ForkCyberSurfaceMap.get(store, actor, {
      action: "get",
      id: "input:route:GET /v1/orders/{id}/path.id",
    })
    expect(input.asset?.id).toBe("route:GET /v1/orders/{id}")
    expect(input.input?.name).toBe("id")
    expect(input.inputs).toBeNull()

    const failure = yield* ForkCyberSurfaceMap.get(store, actor, { action: "get", id: "route:missing" }).pipe(
      Effect.flip,
    )
    expect(failure.message).toContain("route:missing")
  }),
)

it.live("ingests HAR, HTML and JavaScript without values or target traffic", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const store = yield* ForkCyberStore.open(path.join(tmp.path, "surface-map.sqlite"))
    const har = {
      log: {
        entries: [
          {
            request: {
              method: "POST",
              url: "https://shop.example.test/api/cart?currency=EUR",
              headers: [
                { name: "Authorization", value: "Bearer SECRET" },
                { name: "Content-Type", value: "application/json" },
              ],
              postData: { mimeType: "application/json", text: JSON.stringify({ sku: "A-1", quantity: 2 }) },
            },
          },
          { request: { method: "GET", url: "https://shop.example.test/assets/app.js", headers: [] } },
        ],
      },
    }
    const harResult = yield* ForkCyberSurfaceMap.ingest(store, actor, {
      bytes: Buffer.from(JSON.stringify(har)),
      label: "capture.har",
      format: "har",
    })
    expect(harResult.counts.assets).toEqual({ created: 2, updated: 0 })
    expect(harResult.counts.inputs).toEqual({ created: 3, updated: 0 })
    expect(harResult.counts.inputs_by_location).toEqual({ body: 2, query: 1 })
    expect(harResult.skipped).toEqual({ static_asset: 1 })
    expect(JSON.stringify(harResult)).not.toContain("SECRET")
    expect(JSON.stringify(harResult)).not.toContain("A-1")
    const cart = yield* ForkCyberSurfaceMap.get(store, actor, { action: "get", id: "route:POST /api/cart" })
    expect(cart.asset).toMatchObject({ provenance: "har", confidence: "likely" })
    expect(cart.inputs?.items.map((entry) => entry.id)).toEqual([
      "input:route:POST /api/cart/body.quantity",
      "input:route:POST /api/cart/body.sku",
      "input:route:POST /api/cart/query.currency",
    ])
    expect(cart.inputs?.items.every((entry) => entry.auth === "authorization")).toBe(true)

    const html = [
      "<!doctype html><html><body>",
      '<a href="/account">Account</a>',
      '<a href="/static/logo.png">Logo</a>',
      '<form action="/login" method="post">',
      '<input name="email" type="email" required maxlength="320">',
      '<input name="password" type="password" required>',
      '<input type="submit" value="Login">',
      "</form>",
      '<script>fetch("/api/session", {method: "DELETE"})</script>',
      '<script src="/assets/main.js"></script>',
      "</body></html>",
    ].join("")
    const htmlResult = yield* ForkCyberSurfaceMap.ingest(store, actor, {
      bytes: Buffer.from(html),
      label: "page.html",
      format: "html",
      base: "https://shop.example.test/",
    })
    expect(htmlResult.format).toBe("html")
    expect(htmlResult.counts.assets).toEqual({ created: 3, updated: 1 })
    expect(htmlResult.counts.inputs).toEqual({ created: 2, updated: 0 })
    expect(htmlResult.skipped).toEqual({ static_asset: 1 })
    expect(htmlResult.unresolved.by_reason).toEqual({ not_ingested: 1 })
    const login = yield* ForkCyberSurfaceMap.get(store, actor, { action: "get", id: "route:POST /login" })
    expect(login.asset).toMatchObject({ provenance: "crawl", confidence: "likely" })
    expect(login.inputs?.items.map((entry) => entry.id)).toEqual([
      "input:route:POST /login/form.email",
      "input:route:POST /login/form.password",
    ])
    expect(login.inputs?.items[0]?.constraints).toBe("maxLength=320")
    expect(login.inputs?.items[0]?.required).toBe(true)
    const session = yield* ForkCyberSurfaceMap.get(store, actor, {
      action: "get",
      id: "route:DELETE /api/session",
    })
    expect(session.asset).toMatchObject({ provenance: "inferred", confidence: "candidate" })

    const script = [
      'const base = "/api/v1";',
      'const endpoint = "/api/v1/health";',
      "axios.post('/api/v1/orders', { sku: 'x' });",
      "await fetch(endpoint);",
      'const target = "https://cdn.example.test/api/config?fresh=1";',
      "await fetch(target);",
      "await fetch(`/api/v1/users/${id}`);",
    ].join("\n")
    const scriptResult = yield* ForkCyberSurfaceMap.ingest(store, actor, {
      bytes: Buffer.from(script),
      label: "bundle.js",
    })
    expect(scriptResult.format).toBe("javascript")
    expect(scriptResult.counts.assets).toEqual({ created: 4, updated: 0 })
    expect(scriptResult.counts.inputs).toEqual({ created: 1, updated: 0 })
    expect(scriptResult.unresolved.by_reason).toEqual({ template_expression: 1 })
    const routes = yield* store.surfaceGraph.listAssets(actor.owner)
    expect(routes.map((entry) => entry.id)).toContain("route:ANY /api/v1/health")
    expect(routes.map((entry) => entry.id)).toContain("route:POST /api/v1/orders")
    expect(routes.map((entry) => entry.id)).toContain("route:ANY /api/config")
    expect(routes.map((entry) => entry.id)).not.toContain("route:ANY /api/v1")
    const config = yield* ForkCyberSurfaceMap.get(store, actor, { action: "get", id: "route:ANY /api/config" })
    expect(config.inputs?.items.map((entry) => entry.id)).toEqual(["input:route:ANY /api/config/query.fresh"])
    expect((yield* store.executions(actor.owner)).every((entry) => entry.tool === "cyber_surface_map")).toBe(true)
  }),
)

it.live("imports a generic graph, validates edges and resolves them against stored assets", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const store = yield* ForkCyberStore.open(path.join(tmp.path, "surface-map.sqlite"))
    const graph = {
      nodes: [
        {
          kind: "route",
          locator: "GET /api/orders/{id}",
          provenance: "manual",
          confidence: "confirmed",
          inputs: [{ location: "path", name: "id", type: "string", required: true, auth: "required" }],
        },
        { kind: "object", locator: "order", provenance: "manual", confidence: "likely" },
      ],
      inputs: [
        { asset: "route:GET /api/orders/{id}", location: "query", name: "expand" },
        { asset: "route:GET /api/missing", location: "query", name: "ghost" },
      ],
      edges: [
        { from: "route:GET /api/orders/{id}", to: "object:order", kind: "reads" },
        { from: "route:GET /api/orders/{id}", to: "object:missing", kind: "writes" },
        { from: "route:GET /api/orders/{id}", to: "object:order", kind: "explodes" },
      ],
    }
    const first = yield* ForkCyberSurfaceMap.ingest(store, actor, {
      bytes: Buffer.from(JSON.stringify(graph)),
      label: "graph.json",
      format: "graph",
    })
    expect(first.counts.assets).toEqual({ created: 2, updated: 0 })
    expect(first.counts.inputs).toEqual({ created: 2, updated: 0 })
    expect(first.edges).toEqual({
      total: 3,
      resolved: 1,
      unresolved: 2,
      stored: false,
      kinds: { explodes: 1, reads: 1, writes: 1 },
    })
    expect(first.unresolved.by_reason).toEqual({ missing_node: 1, missing_asset: 1, unknown_edge_kind: 1 })
    const route = yield* ForkCyberSurfaceMap.get(store, actor, {
      action: "get",
      id: "route:GET /api/orders/{id}",
    })
    expect(route.asset).toMatchObject({ provenance: "manual", confidence: "confirmed" })
    expect(route.inputs?.items.map((entry) => entry.id)).toEqual([
      "input:route:GET /api/orders/{id}/path.id",
      "input:route:GET /api/orders/{id}/query.expand",
    ])

    const second = yield* ForkCyberSurfaceMap.ingest(store, actor, {
      bytes: Buffer.from(
        JSON.stringify({
          nodes: [],
          edges: [{ from: "route:GET /api/orders/{id}", to: "object:order", kind: "reads" }],
        }),
      ),
      label: "graph.json",
      format: "graph",
    })
    expect(second.counts.assets).toEqual({ created: 0, updated: 0 })
    expect(second.counts.inputs).toEqual({ created: 0, updated: 0 })
    expect(second.edges).toMatchObject({ total: 1, resolved: 1, unresolved: 0 })
  }),
)

it.live("reports assets without inputs, orphan inputs and terminal obligations without evidence", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const file = path.join(tmp.path, "surface-map.sqlite")
    const store = yield* ForkCyberStore.open(file)
    const document = {
      openapi: "3.0.3",
      paths: {
        "/orders": {
          post: {
            requestBody: {
              required: true,
              content: {
                "application/json": { schema: { type: "object", properties: { sku: { type: "string" } } } },
              },
            },
            responses: {},
          },
        },
        "/health": { get: { responses: {} } },
      },
    }
    yield* ForkCyberSurfaceMap.ingest(store, actor, {
      bytes: Buffer.from(JSON.stringify(document)),
      label: "openapi.json",
      format: "openapi",
    })
    yield* ForkCyberSurfaceMap.ingest(store, actor, {
      bytes: Buffer.from(
        JSON.stringify({
          nodes: [{ kind: "route", locator: "GET /orphan", provenance: "manual", confidence: "likely" }],
        }),
      ),
      label: "graph.json",
      format: "graph",
    })
    yield* store.surfaceGraph.upsertObligation({
      owner: actor.owner,
      id: "obl-orders",
      asset: "route:POST /orders",
      class: "injection",
      oracle: "sink_specific",
      risk: "R2",
      priority: 1,
      rule_id: "test-v1",
    })
    const context = yield* Layer.build(sqliteLayer({ filename: file, disableWAL: true }))
    const sql = Context.get(context, SqlClient.SqlClient)
    yield* sql`PRAGMA busy_timeout = 5000`
    yield* sql`UPDATE obligation SET state = 'supported' WHERE owner = ${actor.owner} AND id = 'obl-orders'`

    const page = yield* ForkCyberSurfaceMap.gaps(store, actor, { action: "gaps", limit: 1 })
    expect(page.checked).toEqual({ assets: 3, inputs: 1, obligations: 1 })
    expect(page.assets_without_inputs.total).toBe(2)
    expect(page.assets_without_inputs.items.map((entry) => entry.id)).toEqual(["route:GET /health"])
    expect(page.assets_without_inputs.has_more).toBe(true)
    expect(page.assets_without_inputs.next_offset).toBe(1)
    expect(page.inputs_without_asset.total).toBe(0)
    expect(page.obligations_without_evidence.total).toBe(1)
    expect(page.obligations_without_evidence.items[0]).toMatchObject({
      id: "obl-orders",
      asset: "route:POST /orders",
      class: "injection",
      state: "supported",
    })
    const next = yield* ForkCyberSurfaceMap.gaps(store, actor, { action: "gaps", offset: 1, limit: 1 })
    expect(next.assets_without_inputs.items.map((entry) => entry.id)).toEqual(["route:GET /orphan"])
    expect(next.assets_without_inputs.has_more).toBe(false)
  }),
)

it.live("declares its actions, denies another role and refuses paths outside the project", () =>
  Effect.gen(function* () {
    const decode = Schema.decodeUnknownOption(ForkCyberSurfaceMap.Action)
    expect(decode({ action: "ingest", file: "openapi.json" })._tag).toBe("Some")
    expect(decode({ action: "ingest", content: "{}" })._tag).toBe("Some")
    expect(decode({ action: "list", limit: 10 })._tag).toBe("Some")
    expect(decode({ action: "get", id: "route:GET /x" })._tag).toBe("Some")
    expect(decode({ action: "gaps", offset: 0 })._tag).toBe("Some")
    for (const value of [
      { action: "delete" },
      { action: "list", limit: 0 },
      { action: "get" },
      { action: "gaps", offset: -1 },
      {},
    ])
      expect(decode(value)._tag).toBe("None")
    expect(ForkCyberDecision.actionID("cyber_surface_map", { action: "ingest" })).toBe("cyber_surface_map.ingest")

    const tmp = yield* tmpdirScoped()
    const project = path.join(tmp.path, "project")
    yield* Effect.tryPromise(() => Bun.write(path.join(project, "openapi.json"), "{}"))
    yield* Effect.tryPromise(() => Bun.write(path.join(tmp.path, "outside.json"), "{}"))

    const source = yield* ForkCyberSurfaceMapTools.resolve(project, { file: "openapi.json" }, () => Effect.void)
    expect(source.label).toBe("openapi.json")
    expect(source.path).toBe(path.join(project, "openapi.json"))
    expect(Buffer.from(source.bytes).toString()).toBe("{}")
    const inline = yield* ForkCyberSurfaceMapTools.resolve(project, { content: "{}" }, () => Effect.void)
    expect(inline.label).toBe("inline")
    expect(inline.path).toBeNull()
    for (const input of [
      { file: "../outside.json" },
      { file: path.join(tmp.path, "outside.json") },
      { file: "missing.json" },
      {},
      { file: "openapi.json", content: "{}" },
    ]) {
      const failure = yield* ForkCyberSurfaceMapTools.resolve(project, input, () => Effect.void).pipe(Effect.flip)
      expect(failure).toBeInstanceOf(Error)
    }

    const store = yield* ForkCyberStore.open(path.join(tmp.path, "surface-map.sqlite"))
    const denied = yield* ForkCyberSurfaceMap.ingest(
      store,
      { ...actor, agent: "cyber-postex" },
      { bytes: Buffer.from(openapiText()), label: "openapi.json", format: "openapi" },
    ).pipe(Effect.flip)
    expect(denied.message).toContain("cyber-postex")
    const deniedList = yield* ForkCyberSurfaceMap.list(
      store,
      { ...actor, agent: "cyber-postex" },
      {
        action: "list",
      },
    ).pipe(Effect.flip)
    expect(deniedList.message).toContain("cyber-postex")
    expect(yield* store.executions(actor.owner)).toEqual([])
  }),
)
