import { expect, setDefaultTimeout, test } from "bun:test"
import { Effect, Schema, type Scope } from "effect"
import path from "node:path"
import { ForkCyberApiTest } from "@opencode/core/fork-cyber/api-test"
import { ForkCyberDiagnostics } from "@opencode/core/fork-cyber/diagnostics"
import { ForkCyberApiTestTools } from "@opencode/core/fork-cyber/tools/api-test"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { tmpdirScoped } from "../fixture/tmpdir"

setDefaultTimeout(30_000)

const owner = "owner"
const origin = "https://app.example.test"
const actor = { owner, session: "session", agent: "build" }
const source = { artifact: "fixture", sha256: "a".repeat(64), bytes: 1 }

type Store = Effect.Success<ReturnType<typeof ForkCyberStore.open>>

const withStore = <A>(body: (store: Store) => Effect.Effect<A, unknown, Scope.Scope>) =>
  Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        return yield* body(yield* ForkCyberStore.open(path.join(tmp.path, "api-test.sqlite")))
      }),
    ),
  )

const seedArtifact = (store: Store, id: string, body: string) =>
  Effect.gen(function* () {
    yield* store.start({
      id,
      owner,
      session: "session",
      agent: "build",
      tool: "cyber_api_test",
      input: {},
    })
    const [artifact] = yield* store.artifact(owner, id, "operator.document", Buffer.from(body), "application/json")
    return artifact!.id
  })

const seedPlan = (store: Store, plan: ForkCyberApiTest.Plan) =>
  seedArtifact(store, crypto.randomUUID(), JSON.stringify(plan))

type FakeReply = { status: number; body: string }
const executor = (respond: (request: ForkCyberApiTest.ExecutorRequest) => FakeReply) => {
  const requests: ForkCyberApiTest.ExecutorRequest[] = []
  return {
    requests,
    run: (request: ForkCyberApiTest.ExecutorRequest) =>
      Effect.suspend(() => {
        requests.push(request)
        const reply = respond(request)
        return Effect.succeed({
          url: request.url,
          status: reply.status,
          headers: [],
          body: reply.body,
          evidence: "evidence-" + requests.length,
        })
      }),
  }
}

const openapiDocument = JSON.stringify({
  openapi: "3.0.3",
  info: { title: "Synthetic API", version: "1.0.0" },
  servers: [{ url: "/api" }],
  security: [{ bearerAuth: [] }],
  paths: {
    "/public": {
      get: {
        security: [],
        responses: {
          "200": {
            description: "ok",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["ok"],
                  properties: { ok: { type: "boolean" } },
                },
              },
            },
          },
        },
      },
    },
    "/users/{id}": {
      get: {
        parameters: [
          { name: "id", in: "path", required: true, schema: { type: "integer", minimum: 1, maximum: 99 } },
          { name: "verbose", in: "query", schema: { type: "boolean" } },
        ],
        responses: {
          "200": {
            description: "ok",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["id", "name"],
                  properties: { id: { type: "integer" }, name: { type: "string" } },
                },
              },
            },
          },
        },
      },
    },
    "/users": {
      post: {
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["name", "role"],
                properties: {
                  name: { type: "string", minLength: 1, maxLength: 20 },
                  role: { type: "string", enum: ["user", "admin"] },
                  age: { type: "integer", minimum: 0, maximum: 120 },
                },
                additionalProperties: false,
              },
            },
          },
        },
        responses: {
          "201": {
            description: "created",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["id"],
                  properties: { id: { type: "string" } },
                },
              },
            },
          },
        },
      },
    },
    "/health": { get: { security: [], responses: { "200": { description: "ok" } } } },
  },
})

const introspection = JSON.stringify({
  data: {
    __schema: {
      queryType: { name: "Query" },
      mutationType: { name: "Mutation" },
      subscriptionType: null,
      types: [
        {
          name: "Query",
          kind: "OBJECT",
          fields: [
            {
              name: "viewer",
              description: "Requires an authenticated session",
              args: [],
              type: { kind: "OBJECT", name: "User", ofType: null },
            },
            {
              name: "users",
              description: null,
              args: [],
              type: {
                kind: "LIST",
                name: null,
                ofType: {
                  kind: "NON_NULL",
                  name: null,
                  ofType: { kind: "OBJECT", name: "User", ofType: null },
                },
              },
            },
            {
              name: "health",
              description: "Public endpoint",
              args: [],
              type: { kind: "SCALAR", name: "Boolean", ofType: null },
            },
          ],
        },
        {
          name: "Mutation",
          kind: "OBJECT",
          fields: [
            {
              name: "deleteUser",
              description: null,
              args: [
                {
                  name: "id",
                  type: {
                    kind: "NON_NULL",
                    name: null,
                    ofType: { kind: "SCALAR", name: "ID", ofType: null },
                  },
                  defaultValue: null,
                },
              ],
              type: { kind: "SCALAR", name: "Boolean", ofType: null },
            },
          ],
        },
        {
          name: "User",
          kind: "OBJECT",
          fields: [
            {
              name: "id",
              description: null,
              args: [],
              type: {
                kind: "NON_NULL",
                name: null,
                ofType: { kind: "SCALAR", name: "ID", ofType: null },
              },
            },
            {
              name: "name",
              description: null,
              args: [],
              type: { kind: "SCALAR", name: "String", ofType: null },
            },
          ],
        },
      ],
    },
  },
})

function openapiPlan() {
  const result = ForkCyberApiTest.openapiPlan(openapiDocument, source)
  if ("error" in result) throw new Error(result.error)
  return result.plan
}

function graphqlPlan() {
  const result = ForkCyberApiTest.graphqlPlan(introspection, source)
  if ("error" in result) throw new Error(result.error)
  return result.plan
}

function casesOf(plan: ForkCyberApiTest.Plan, operation: string) {
  return plan.cases.filter((entry) => entry.operation === operation)
}

test("openapi lists operations and builds the five schema-derived case classes", () => {
  const plan = openapiPlan()
  expect(plan.format).toBe("openapi")
  expect(plan.operations).toHaveLength(4)
  expect(plan.cases).toHaveLength(13)
  expect(new Set(plan.cases.map((entry) => entry.id)).size).toBe(plan.cases.length)
  expect(plan.stats).toMatchObject({ operations: 4, cases: 13, executable: 13, blocked: 0 })
  expect(plan.stats.operations_without_authorization_metadata).toBe(2)
  expect(plan.operations.find((entry) => entry.key === "GET /api/users/{id}")).toMatchObject({
    method: "GET",
    path: "/api/users/{id}",
    auth: { anonymous: false, schemes: ["bearerAuth"] },
  })

  const created = casesOf(plan, "POST /api/users")
  expect(created.map((entry) => entry.class)).toEqual([
    "valid",
    "boundary",
    "wrong_type",
    "missing_required",
    "extra_property",
  ])
  expect(JSON.parse(created[0]!.request.body!)).toEqual({ name: "opencyber", role: "user" })
  expect(JSON.parse(created[1]!.request.body!)).toEqual({ name: "a".repeat(20), role: "user" })
  expect(JSON.parse(created[2]!.request.body!)).toEqual({ name: 0, role: "user" })
  expect(JSON.parse(created[3]!.request.body!)).toEqual({ role: "user" })
  expect(JSON.parse(created[4]!.request.body!)).toEqual({
    name: "opencyber",
    role: "user",
    unexpected: "opencyber",
  })

  const read = casesOf(plan, "GET /api/users/{id}")
  expect(read.map((entry) => [entry.class, entry.request.path])).toEqual([
    ["valid", "/api/users/1"],
    ["boundary", "/api/users/99"],
    ["wrong_type", "/api/users/0"],
    ["extra_property", "/api/users/1"],
  ])

  const decoded = Schema.decodeUnknownSync(Schema.fromJsonString(ForkCyberApiTest.Plan))(JSON.stringify(plan))
  expect(decoded.cases).toHaveLength(13)
})

test("openapi plan bounds the operation and case volume", () => {
  const paths = Object.fromEntries(
    Array.from({ length: 120 }, (_, index) => [
      "/r" + index,
      { get: { security: [], responses: { "200": { description: "ok" } } } },
    ]),
  )
  const result = ForkCyberApiTest.openapiPlan(JSON.stringify({ openapi: "3.0.3", paths }), source)
  if ("error" in result) throw new Error(result.error)
  expect(result.plan.operations).toHaveLength(100)
  expect(result.plan.cases.length).toBeLessThanOrEqual(256)
  expect(result.plan.cases).toHaveLength(200)
  expect(result.plan.limitations).toContain("Only the first 100 operations are planned.")
  expect(new Set(result.plan.cases.map((entry) => entry.id)).size).toBe(result.plan.cases.length)
})

test("graphql lists queries and mutations and flags fields without authorization metadata", () => {
  const plan = graphqlPlan()
  expect(plan.format).toBe("graphql")
  expect(plan.operations).toHaveLength(4)
  expect(plan.operations.filter((entry) => entry.kind === "query")).toHaveLength(3)
  expect(plan.operations.filter((entry) => entry.kind === "mutation")).toHaveLength(1)
  expect(plan.cases).toHaveLength(8)
  expect(plan.stats).toMatchObject({ operations: 4, cases: 8, executable: 6, blocked: 2 })
  expect(plan.fields_without_authorization_metadata).toEqual(["Query.users", "Mutation.deleteUser"])

  const viewer = plan.operations.find((entry) => entry.key === "Query.viewer")
  const health = plan.operations.find((entry) => entry.key === "Query.health")
  expect(viewer).toMatchObject({ authorization_metadata: "description", reason: null })
  expect(health).toMatchObject({ authorization_metadata: "description", reason: null })
  expect(plan.cases.find((entry) => entry.operation === "Query.viewer")!.expected.authorization_required).toBe(true)
  expect(plan.cases.find((entry) => entry.operation === "Query.health")!.expected.authorization_required).toBe(false)

  const users = plan.cases.filter((entry) => entry.operation === "Query.users")
  expect(users.map((entry) => entry.identity)).toEqual(["anonymous", "declared"])
  expect(users[0]).toMatchObject({ class: "query", risk: "R1", executable: true })
  expect(JSON.parse(users[0]!.request.body!)).toEqual({ query: "query { users { id name } }" })

  const mutation = plan.cases.filter((entry) => entry.operation === "Mutation.deleteUser")
  expect(mutation.map((entry) => [entry.class, entry.risk, entry.executable])).toEqual([
    ["mutation", "R2", false],
    ["mutation", "R2", false],
  ])
  expect(mutation[0]!.blocked_reason).toContain("R2")

  const decoded = Schema.decodeUnknownSync(Schema.fromJsonString(ForkCyberApiTest.Plan))(JSON.stringify(plan))
  expect(decoded.operations).toHaveLength(4)
})

test("analysis actions refuse artifacts that are not the expected document", () => {
  const swagger = ForkCyberApiTest.openapiPlan(JSON.stringify({ swagger: "2.0", paths: {} }), source)
  expect(swagger).toEqual({ error: "The artifact is not an OpenAPI 3.x document; Swagger 2.0 is not supported" })
  const html = ForkCyberApiTest.openapiPlan("<html>not a document</html>", source)
  expect("error" in html).toBe(true)
  if ("error" in html) expect(html.error).toBe("The artifact is not a JSON OpenAPI document")
  const graph = ForkCyberApiTest.graphqlPlan(JSON.stringify({ data: {} }), source)
  expect("error" in graph).toBe(true)
  if ("error" in graph) expect(graph.error).toContain("introspection")
})

test("run reports a schema violation for a 2xx response", async () => {
  await withStore((store) =>
    Effect.gen(function* () {
      const plan = openapiPlan()
      const control = plan.cases.find((entry) => entry.operation === "GET /api/public" && entry.class === "valid")!
      const planArtifact = yield* seedPlan(store, plan)
      const fake = executor(() => ({ status: 200, body: JSON.stringify({ ok: "yes" }) }))
      const result = yield* ForkCyberApiTest.runPlan(
        store,
        actor,
        { action: "run", plan: planArtifact, origin, identity: "anonymous", cases: [control.id] },
        fake.run,
      )
      expect(fake.requests).toHaveLength(1)
      expect(fake.requests[0]!.url).toBe(origin + "/api/public")
      const observed = result.cases[0]!
      expect(observed).toMatchObject({
        status: 200,
        schema_violation: true,
        server_error: false,
        data_leak: false,
        authorization_difference: false,
        outcome: "schema_violation",
      })
      expect(observed.body_sha256).toMatch(/^[0-9a-f]{64}$/)
      expect(result.signals).toHaveLength(1)
      expect(result.signals[0]!.outcome).toBe("schema_violation")
    }),
  )
})

test("run reports a 5xx without calling it a schema violation", async () => {
  await withStore((store) =>
    Effect.gen(function* () {
      const plan = openapiPlan()
      const control = plan.cases.find((entry) => entry.operation === "GET /api/health" && entry.class === "valid")!
      const planArtifact = yield* seedPlan(store, plan)
      const fake = executor(() => ({ status: 503, body: "unavailable" }))
      const result = yield* ForkCyberApiTest.runPlan(
        store,
        actor,
        { action: "run", plan: planArtifact, origin, identity: "anonymous", cases: [control.id] },
        fake.run,
      )
      expect(result.cases[0]).toMatchObject({
        status: 503,
        server_error: true,
        schema_violation: false,
        outcome: "server_error",
      })
      expect(result.signals[0]!.outcome).toBe("server_error")
    }),
  )
})

test("run reports the synthetic marker as a data leak", async () => {
  await withStore((store) =>
    Effect.gen(function* () {
      const plan = openapiPlan()
      const control = plan.cases.find((entry) => entry.operation === "GET /api/public" && entry.class === "valid")!
      const planArtifact = yield* seedPlan(store, plan)
      const fake = executor(() => ({
        status: 200,
        body: JSON.stringify({ ok: true, leak: "opencyber-canary-1234" }),
      }))
      const result = yield* ForkCyberApiTest.runPlan(
        store,
        actor,
        {
          action: "run",
          plan: planArtifact,
          origin,
          identity: "anonymous",
          marker: "opencyber-canary-1234",
          cases: [control.id],
        },
        fake.run,
      )
      expect(result.cases[0]).toMatchObject({ status: 200, data_leak: true, outcome: "data_leak" })
      expect(result.signals).toHaveLength(1)
      expect(result.signals[0]!.outcome).toBe("data_leak")
    }),
  )
})

test("run reports an authorization difference and never treats a public 200 as a signal", async () => {
  await withStore((store) =>
    Effect.gen(function* () {
      const plan = openapiPlan()
      const planArtifact = yield* seedPlan(store, plan)
      const protectedCase = plan.cases.find(
        (entry) => entry.operation === "GET /api/users/{id}" && entry.class === "valid",
      )!
      const publicCase = plan.cases.find((entry) => entry.operation === "GET /api/public" && entry.class === "valid")!

      const allowed = executor(() => ({ status: 200, body: JSON.stringify({ id: 1, name: "Alice" }) }))
      const difference = yield* ForkCyberApiTest.runPlan(
        store,
        actor,
        { action: "run", plan: planArtifact, origin, identity: "anonymous", cases: [protectedCase.id] },
        allowed.run,
      )
      expect(difference.cases[0]).toMatchObject({
        status: 200,
        authorization_difference: true,
        outcome: "authorization_difference",
      })
      expect(difference.signals).toHaveLength(1)

      const denied = executor(() => ({ status: 401, body: "{}" }))
      const deniedResult = yield* ForkCyberApiTest.runPlan(
        store,
        actor,
        { action: "run", plan: planArtifact, origin, identity: "anonymous", cases: [protectedCase.id] },
        denied.run,
      )
      expect(deniedResult.cases[0]).toMatchObject({
        status: 401,
        authorization_difference: false,
        outcome: "no_change",
      })
      expect(deniedResult.signals).toHaveLength(0)

      const healthy = executor(() => ({ status: 200, body: JSON.stringify({ ok: true }) }))
      const healthyResult = yield* ForkCyberApiTest.runPlan(
        store,
        actor,
        { action: "run", plan: planArtifact, origin, identity: "anonymous", cases: [publicCase.id] },
        healthy.run,
      )
      expect(healthyResult.cases[0]).toMatchObject({ status: 200, no_change: true, outcome: "no_change" })
      expect(healthyResult.signals).toHaveLength(0)
    }),
  )
})

test("run caps automatic selection at 64 cases", async () => {
  await withStore((store) =>
    Effect.gen(function* () {
      const paths = Object.fromEntries(
        Array.from({ length: 40 }, (_, index) => [
          "/r" + index,
          { get: { security: [], responses: { "200": { description: "ok" } } } },
        ]),
      )
      const built = ForkCyberApiTest.openapiPlan(JSON.stringify({ openapi: "3.0.3", paths }), source)
      if ("error" in built) throw new Error(built.error)
      expect(built.plan.cases).toHaveLength(80)
      const planArtifact = yield* seedPlan(store, built.plan)
      const fake = executor(() => ({ status: 200, body: "{}" }))
      const result = yield* ForkCyberApiTest.runPlan(
        store,
        actor,
        { action: "run", plan: planArtifact, origin, identity: "anonymous" },
        fake.run,
      )
      expect(fake.requests).toHaveLength(64)
      expect(result.cases).toHaveLength(64)
      expect(result.selected).toBe(64)
      expect(result.truncated).toBe(true)
      expect(result.stats.selected).toBe(64)
      expect(result.limitations).toContain("Only the first 64 executable cases were run.")
    }),
  )
})

test("run refuses an R2 case before sending traffic", async () => {
  await withStore((store) =>
    Effect.gen(function* () {
      const plan = graphqlPlan()
      const mutation = plan.cases.find((entry) => entry.operation === "Mutation.deleteUser")!
      const planArtifact = yield* seedPlan(store, plan)
      const fake = executor(() => ({ status: 200, body: "{}" }))
      const error = yield* ForkCyberApiTest.runPlan(
        store,
        actor,
        {
          action: "run",
          plan: planArtifact,
          origin,
          identity: "anonymous",
          endpoint: "/graphql",
          cases: [mutation.id],
        },
        fake.run,
      ).pipe(Effect.flip)
      expect(String(error)).toContain("R2")
      expect(error).toBeInstanceOf(ForkCyberDiagnostics.Failure)
      if (error instanceof ForkCyberDiagnostics.Failure)
        expect(error.diagnostic.recovery).toContain("cyber_web_test.validate")
      expect(fake.requests).toHaveLength(0)
    }),
  )
})

test("run refuses a case planned for another identity", async () => {
  await withStore((store) =>
    Effect.gen(function* () {
      const plan = graphqlPlan()
      const declared = plan.cases.find((entry) => entry.operation === "Query.users" && entry.identity === "declared")!
      const planArtifact = yield* seedPlan(store, plan)
      const fake = executor(() => ({ status: 200, body: "{}" }))
      const error = yield* ForkCyberApiTest.runPlan(
        store,
        actor,
        {
          action: "run",
          plan: planArtifact,
          origin,
          identity: "anonymous",
          endpoint: "/graphql",
          cases: [declared.id],
        },
        fake.run,
      ).pipe(Effect.flip)
      expect(String(error)).toContain("another identity")
      expect(fake.requests).toHaveLength(0)
    }),
  )
})

test("run refuses a marker that already appears in a selected request", async () => {
  await withStore((store) =>
    Effect.gen(function* () {
      const plan = openapiPlan()
      const control = plan.cases.find((entry) => entry.operation === "GET /api/public" && entry.class === "valid")!
      const marked: ForkCyberApiTest.Case = {
        ...control,
        request: { ...control.request, query: { unexpected: "opencyber-canary-1234" } },
      }
      const planArtifact = yield* seedPlan(store, { ...plan, cases: [marked] })
      const fake = executor(() => ({ status: 200, body: "{}" }))
      const error = yield* ForkCyberApiTest.runPlan(
        store,
        actor,
        {
          action: "run",
          plan: planArtifact,
          origin,
          identity: "anonymous",
          marker: "opencyber-canary-1234",
          cases: [marked.id],
        },
        fake.run,
      ).pipe(Effect.flip)
      expect(String(error)).toContain("echoed value is not a data leak")
      expect(fake.requests).toHaveLength(0)
    }),
  )
})

test("the stored analysis plan can be paged by class", async () => {
  await withStore((store) =>
    Effect.gen(function* () {
      const artifact = yield* seedArtifact(store, crypto.randomUUID(), openapiDocument)
      const analyzed = yield* ForkCyberApiTest.runOpenApi(store, actor, { action: "openapi", artifact })
      expect(analyzed.plan).toBeString()
      expect(analyzed.operations).toHaveLength(4)
      expect(analyzed.cases).toBe(13)
      const paged = yield* ForkCyberApiTest.runCases(store, actor, {
        action: "cases",
        plan: analyzed.plan,
        class: "boundary",
      })
      expect(paged.total).toBe(2)
      expect(paged.items).toHaveLength(2)
      expect(paged.items.every((entry) => entry.class === "boundary")).toBe(true)
    }),
  )
})

test("the action schema accepts four actions and rejects unknown actions and oversized selections", () => {
  expect(Schema.is(ForkCyberApiTestTools.Action)({ action: "openapi", artifact: "artifact-1" })).toBe(true)
  expect(Schema.is(ForkCyberApiTestTools.Action)({ action: "graphql", artifact: "artifact-1" })).toBe(true)
  expect(Schema.is(ForkCyberApiTestTools.Action)({ action: "cases", plan: "artifact-1", limit: 10 })).toBe(true)
  expect(
    Schema.is(ForkCyberApiTestTools.Action)({
      action: "run",
      plan: "artifact-1",
      origin,
      identity: "anonymous",
    }),
  ).toBe(true)
  expect(Schema.is(ForkCyberApiTestTools.Action)({ action: "scan", artifact: "artifact-1" })).toBe(false)
  const ids = (count: number) => Array.from({ length: count }, (_, index) => "case-" + String(index).padStart(16, "0"))
  expect(
    Schema.is(ForkCyberApiTestTools.Action)({
      action: "run",
      plan: "artifact-1",
      origin,
      identity: "anonymous",
      cases: ids(64),
    }),
  ).toBe(true)
  expect(
    Schema.is(ForkCyberApiTestTools.Action)({
      action: "run",
      plan: "artifact-1",
      origin,
      identity: "anonymous",
      cases: ids(65),
    }),
  ).toBe(false)
  expect(ForkCyberApiTestTools.description).toContain(
    '{"action":"openapi","artifact":"0f8fad5b-d9cb-469f-a165-70867728950e"}',
  )
  expect(ForkCyberApiTestTools.description).toContain('{"action":"run"')
})
