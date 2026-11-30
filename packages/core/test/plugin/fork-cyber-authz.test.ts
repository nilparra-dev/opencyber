import { expect, test } from "bun:test"
import { Effect, Schema } from "effect"
import { ForkCyberAuthz } from "@opencode/core/fork-cyber/authz"
import { ForkCyberHttpSequence } from "@opencode/core/fork-cyber/http-sequence"
import { ForkCyberWebSession } from "@opencode/core/fork-cyber/web-session"
import { ForkCyberAuthzTools } from "@opencode/core/fork-cyber/tools/authz"

const origin = "https://app.example.test"
const owner = "owner"

const cipher: ForkCyberWebSession.Cipher = {
  seal: (value) => ({ nonce: "test", ciphertext: Buffer.from(value, "utf8").toString("base64") }),
  open: (sealed) => Buffer.from(sealed.ciphertext, "base64").toString("utf8"),
}

const cookie = (name: string, value: string): ForkCyberWebSession.Cookie => ({
  name,
  value,
  path: "/",
  expires: null,
  secure: false,
  http_only: true,
})

function provider(): ForkCyberWebSession.Provider & {
  records: Map<string, ForkCyberWebSession.Stored>
} {
  const records = new Map<string, ForkCyberWebSession.Stored>()
  return {
    records,
    read: (reader: string, name: string) => Effect.sync(() => records.get(`${reader}:${name}`)),
    write: (record: ForkCyberWebSession.Stored) =>
      Effect.sync(() => {
        records.set(`${record.owner}:${record.label}`, record)
      }),
  }
}

function empty(): ForkCyberWebSession.Provider {
  return {
    read: () => Effect.succeed(undefined),
    write: () => Effect.void,
  }
}

function seed(store: ReturnType<typeof provider>, label: string, value: string) {
  store.records.set(`${owner}:${label}`, {
    owner,
    label,
    origin,
    sealed: cipher.seal(JSON.stringify({ cookies: [cookie("sid", value)], headers: {} })),
    updated_at: 1,
  })
}

function sessions() {
  const store = provider()
  seed(store, "alice", "alice-secret")
  seed(store, "bob", "bob-secret")
  const open = (request: ForkCyberAuthz.SessionRequest) =>
    ForkCyberWebSession.lease({
      provider: request.role === "anonymous" ? empty() : store,
      cipher,
      owner,
      label: request.label,
      origin,
    })
  return { store, open }
}

function response(
  request: ForkCyberHttpSequence.ExecutorRequest,
  status: number,
  body: string,
  evidence: string,
): ForkCyberHttpSequence.Reply {
  return { url: request.url, status, headers: [], body, evidence }
}

function executor(reply: (request: ForkCyberHttpSequence.ExecutorRequest) => ForkCyberHttpSequence.Reply) {
  const requests: ForkCyberHttpSequence.ExecutorRequest[] = []
  return {
    requests,
    run: (request: ForkCyberHttpSequence.ExecutorRequest) =>
      Effect.suspend(() => {
        requests.push(request)
        return Effect.succeed(reply(request))
      }),
  }
}

const bola = {
  origin,
  identities: [
    { role: "higher", label: "alice" },
    { role: "lower", label: "bob" },
  ],
  endpoints: [
    {
      id: "order-read",
      class: "bola",
      method: "GET",
      path: "/orders/{{object}}",
      objects: ["42"],
      marker: "protected-record-42",
      access: { higher: "allowed", lower: "denied", anonymous: "denied" },
    },
  ],
} satisfies ForkCyberAuthz.Matrix

const bfla = {
  ...bola,
  endpoints: [
    {
      id: "admin-read",
      class: "bfla",
      method: "GET",
      path: "/admin",
      marker: "admin-panel",
      access: { higher: "allowed", lower: "denied", anonymous: "denied" },
    },
  ],
} satisfies ForkCyberAuthz.Matrix

const r2 = {
  ...bola,
  endpoints: [{ ...bola.endpoints[0]!, method: "DELETE" }],
} satisfies ForkCyberAuthz.Matrix

const missing = {
  ...bola,
  identities: [{ role: "higher", label: "alice" }],
} satisfies ForkCyberAuthz.Matrix

test("a lower identity that receives the protected object is a BOLA candidate", async () => {
  await Effect.runPromise(
    Effect.gen(function* () {
      const session = sessions()
      const fake = executor((request) => {
        const value = request.headers.cookie ?? ""
        if (value.includes("sid=alice-secret"))
          return response(request, 200, JSON.stringify({ record: "protected-record-42" }), "ev-higher")
        if (value.includes("sid=bob-secret"))
          return response(request, 200, JSON.stringify({ record: "protected-record-42" }), "ev-lower")
        return response(request, 401, JSON.stringify({ error: "login" }), "ev-anonymous")
      })
      const planned = ForkCyberAuthz.plan(bola)
      const cell = planned.cells[0]!
      const result = yield* ForkCyberAuthz.run({
        matrix: bola,
        cell: cell.id,
        session: session.open,
        execute: fake.run,
      })
      expect(fake.requests).toHaveLength(3)
      expect(fake.requests[0]!.url).toBe(`${origin}/orders/42`)
      expect(fake.requests[0]!.headers.cookie).toBe("sid=alice-secret")
      expect(fake.requests[1]!.headers.cookie).toBe("sid=bob-secret")
      expect(fake.requests[2]!.headers.cookie).toBeUndefined()
      expect(result.state).toBe("assessed")
      expect(result.verdict).toBe("bola")
      expect(result.finding).toMatchObject({ class: "bola", cwe: "CWE-639", severity: "high" })
      expect(result.statuses).toEqual({ higher: 200, lower: 200, anonymous: 401 })
      expect(result.body_sha256.higher).toBe(result.body_sha256.lower)
      expect(result.body_sha256.higher).not.toBe(result.body_sha256.anonymous)
      expect(result.probes.map((probe) => probe.access)).toEqual(["granted", "granted", "denied"])
      expect(result.evidence).toEqual(["ev-higher", "ev-lower", "ev-anonymous"])
      expect(result.finding!.evidence).toEqual(result.evidence)
      expect(JSON.stringify(result)).not.toContain("alice-secret")
      expect(JSON.stringify(result)).not.toContain("bob-secret")
    }),
  )
})

test("a denied lower identity with an allowed higher identity is a healthy control", async () => {
  await Effect.runPromise(
    Effect.gen(function* () {
      const session = sessions()
      const fake = executor((request) => {
        const value = request.headers.cookie ?? ""
        if (value.includes("sid=alice-secret"))
          return response(request, 200, JSON.stringify({ panel: "admin-panel" }), "ev-higher")
        if (value.includes("sid=bob-secret"))
          return response(request, 403, JSON.stringify({ error: "forbidden" }), "ev-lower")
        return response(request, 401, JSON.stringify({ error: "login" }), "ev-anonymous")
      })
      const planned = ForkCyberAuthz.plan(bfla)
      const cell = planned.cells[0]!
      expect(cell.class).toBe("bfla")
      expect(cell.object).toBeNull()
      const result = yield* ForkCyberAuthz.run({
        matrix: bfla,
        cell: cell.id,
        session: session.open,
        execute: fake.run,
      })
      expect(result.state).toBe("assessed")
      expect(result.verdict).toBe("healthy")
      expect(result.finding).toBeNull()
      expect(result.probes.map((probe) => probe.access)).toEqual(["granted", "denied", "denied"])
      expect(result.statuses).toEqual({ higher: 200, lower: 403, anonymous: 401 })
    }),
  )
})

test("an anonymous success blocks a BOLA finding", async () => {
  await Effect.runPromise(
    Effect.gen(function* () {
      const session = sessions()
      const fake = executor((request) => {
        const value = request.headers.cookie ?? ""
        if (value.includes("sid=alice-secret"))
          return response(request, 200, JSON.stringify({ record: "protected-record-42" }), "ev-higher")
        if (value.includes("sid=bob-secret"))
          return response(request, 200, JSON.stringify({ record: "protected-record-42" }), "ev-lower")
        return response(request, 200, JSON.stringify({ record: "protected-record-42" }), "ev-anonymous")
      })
      const planned = ForkCyberAuthz.plan(bola)
      const cell = planned.cells[0]!
      const result = yield* ForkCyberAuthz.run({
        matrix: bola,
        cell: cell.id,
        session: session.open,
        execute: fake.run,
      })
      expect(result.state).toBe("inconclusive")
      expect(result.verdict).toBe("anonymous_access")
      expect(result.finding).toBeNull()
      expect(result.probes.map((probe) => probe.access)).toEqual(["granted", "granted", "granted"])
      expect(result.reason).toContain("anonymous control")
    }),
  )
})

test("a matrix without a lower identity does not send traffic", async () => {
  await Effect.runPromise(
    Effect.gen(function* () {
      const planned = ForkCyberAuthz.plan(missing)
      expect(planned.missing_roles).toEqual(["lower"])
      expect(planned.cells[0]!.state).toBe("missing_identity")
      const fake = executor((request) => response(request, 200, "unexpected", "unexpected"))
      const result = yield* ForkCyberAuthz.run({
        matrix: missing,
        cell: planned.cells[0]!.id,
        session: sessions().open,
        execute: fake.run,
      })
      expect(fake.requests).toHaveLength(0)
      expect(result.state).toBe("missing_identity")
      expect(result.verdict).toBe("missing_identity")
      expect(result.probes).toEqual([])
      expect(result.reason).toContain("lower")
    }),
  )
})

test("a state-changing cell is refused as R2 and routed to validation", async () => {
  await Effect.runPromise(
    Effect.gen(function* () {
      const planned = ForkCyberAuthz.plan(r2)
      const cell = planned.cells[0]!
      expect(cell.risk).toBe("R2")
      expect(cell.state).toBe("refused")
      expect(cell.validation).toMatchObject({
        tool: "cyber_web_test",
        action: "validate",
        risk: "R2",
        approval: "required",
      })
      const fake = executor((request) => response(request, 200, "unexpected", "unexpected"))
      const result = yield* ForkCyberAuthz.run({
        matrix: r2,
        cell: cell.id,
        session: sessions().open,
        execute: fake.run,
      })
      expect(fake.requests).toHaveLength(0)
      expect(result.state).toBe("refused")
      expect(result.verdict).toBe("refused")
      expect(result.finding).toBeNull()
      expect(result.reason).toContain("R2")
    }),
  )
})

test("a cell id outside the plan is refused before traffic", async () => {
  await Effect.runPromise(
    Effect.gen(function* () {
      const fake = executor((request) => response(request, 200, "unexpected", "unexpected"))
      const error = yield* ForkCyberAuthz.run({
        matrix: bola,
        cell: "cell-missing-0000000000",
        session: sessions().open,
        execute: fake.run,
      }).pipe(Effect.flip)
      expect(String(error)).toContain("was not found")
      expect(fake.requests).toHaveLength(0)
    }),
  )
})

test("an executor error that echoes a cookie is redacted through the lease", async () => {
  await Effect.runPromise(
    Effect.gen(function* () {
      const planned = ForkCyberAuthz.plan(bola)
      const result = yield* ForkCyberAuthz.run({
        matrix: bola,
        cell: planned.cells[0]!.id,
        session: sessions().open,
        execute: () => Effect.fail(new Error("upstream rejected sid=alice-secret")),
      })
      expect(result.state).toBe("inconclusive")
      expect(result.verdict).toBe("inconclusive")
      expect(result.finding).toBeNull()
      expect(JSON.stringify(result)).not.toContain("alice-secret")
      expect(JSON.stringify(result)).not.toContain("bob-secret")
    }),
  )
})

test("the action discriminator separates plan, run and list", () => {
  const cell = ForkCyberAuthz.plan(bola).cells[0]!.id
  expect(Schema.is(ForkCyberAuthzTools.Action)({ action: "plan", matrix: bola })).toBe(true)
  expect(Schema.is(ForkCyberAuthzTools.Action)({ action: "run", matrix: bola, cell })).toBe(true)
  expect(Schema.is(ForkCyberAuthzTools.Action)({ action: "list" })).toBe(true)
  expect(Schema.is(ForkCyberAuthzTools.Action)({ action: "fuzz", matrix: bola })).toBe(false)
  expect(Schema.is(ForkCyberAuthzTools.Action)({ action: "run", matrix: bola })).toBe(false)
})

test("the matrix refuses unsafe object identifiers, a double-slash path and a GET body", () => {
  expect(
    Schema.is(ForkCyberAuthz.Matrix)({
      ...bola,
      endpoints: [{ ...bola.endpoints[0]!, objects: ["../admin"] }],
    }),
  ).toBe(false)
  expect(
    Schema.is(ForkCyberAuthz.Matrix)({
      ...bola,
      endpoints: [{ ...bola.endpoints[0]!, path: "//evil.example/orders/{{object}}" }],
    }),
  ).toBe(false)
  expect(
    Schema.is(ForkCyberAuthz.Matrix)({
      ...bola,
      endpoints: [{ ...bola.endpoints[0]!, body: "x" }],
    }),
  ).toBe(false)
  expect(
    Schema.is(ForkCyberAuthz.Matrix)({
      ...bola,
      endpoints: [{ ...bola.endpoints[0]!, objects: [] }],
    }),
  ).toBe(false)
})
