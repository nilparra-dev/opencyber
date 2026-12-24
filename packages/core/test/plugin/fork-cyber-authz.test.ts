import { expect, test } from "bun:test"
import { Effect, Schema } from "effect"
import path from "node:path"
import { ForkCyberAuthz } from "@opencode/core/fork-cyber/authz"
import { ForkCyberDecision } from "@opencode/core/fork-cyber/decision"
import { ForkCyberHttp } from "@opencode/core/fork-cyber/http"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { ForkCyberAuthzTools } from "@opencode/core/fork-cyber/tools/authz"
import { ForkCyberObligationsTools } from "@opencode/core/fork-cyber/tools/obligations"
import { tmpdirScoped } from "../fixture/tmpdir"

type Actor = { owner: string; session: string; agent: string }

const owner = "owner"
const actor: Actor = { owner, session: owner, agent: "build" }
const manifest = {
  engagement: "authz-lab",
  authorized_by: "operator",
  authorization_ref: "fixture",
  scope: { domains: ["127.0.0.1"], cidrs: [], excluded: [] },
  rules_of_engagement: { no_dos: true, max_rps: 1000, window: "test", contact: "operator" },
}

const lab = () => {
  const hits: string[] = []
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const url = new URL(request.url)
      hits.push(`${request.method} ${url.pathname}`)
      const authorization = request.headers.get("authorization")
      const user = authorization?.replace("Bearer ", "") ?? ""
      const json = (status: number, body: unknown) =>
        new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } })
      if (url.pathname === "/items/alice") {
        if (!user) return json(401, { error: "login required" })
        return json(200, { owner: "alice", item: "laptop" })
      }
      if (url.pathname === "/items/alice/secure") {
        if (!user) return json(401, { error: "login required" })
        if (user !== "alice") return json(403, { error: "forbidden" })
        return json(200, { owner: "alice", item: "laptop" })
      }
      if (url.pathname === "/items/anonymous") {
        return json(200, { owner: "alice", item: "laptop" })
      }
      if (url.pathname === "/items/open-control") {
        if (!user) return json(401, { error: "login required" })
        return json(200, { owner: "alice", item: "laptop" })
      }
      if (url.pathname === "/admin") {
        if (!user) return json(401, { error: "login required" })
        return json(200, { role: "admin", function: "export" })
      }
      if (url.pathname === "/admin/secure") {
        if (!user) return json(401, { error: "login required" })
        if (user !== "admin") return json(403, { error: "forbidden" })
        return json(200, { role: "admin", function: "export" })
      }
      return json(404, { error: "not found" })
    },
  })
  return { server, hits }
}

const laboratory = Effect.gen(function* () {
  const tmp = yield* tmpdirScoped()
  const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
  const running = lab()
  yield* Effect.addFinalizer(() => Effect.promise(() => running.server.stop(true)))
  return { tmp, store, ...running }
})

const resolve =
  (agent = "build", session = owner) =>
  () =>
    Effect.succeed({
      owner,
      session,
      agent,
      manifest,
      permission: () => Effect.void,
    })

const matrix = (
  url: string,
  healthy: string,
  classValue: ForkCyberAuthz.AuthzClass,
  cases: unknown,
  marker: string,
) => ({
  action: "matrix" as const,
  url,
  class: classValue,
  marker,
  healthy_control: { url: healthy },
  cases: cases as ForkCyberAuthz.Matrix["cases"],
})

const headers = (user: string) => ({ Authorization: `Bearer ${user}` })

test("the matrix is R1 for every permission-checking phase", () => {
  expect(ForkCyberDecision.declaration("cyber_authz")).toEqual({ matrix: "R1" })
  expect(
    ForkCyberDecision.decide({
      mode: "assessment",
      agent: "cyber-validate",
      tool: "cyber_authz",
      input: { action: "matrix", url: "https://lab.test/items/1" },
    }),
  ).toEqual({ decision: "allow", reason: "allowed", risk: "R1" })
  expect(ForkCyberDecision.available("assessment", "cyber-code-review", "cyber_authz")).toBe(false)
  expect(ForkCyberDecision.available("assessment", "cyber-recon", "cyber_authz")).toBe(true)
  expect(ForkCyberDecision.approvalTarget({ url: "https://lab.test/items/1?token=SECRET" })).toBe(
    "https://lab.test/items/1",
  )
})

test("BOLA supported by a peer while the healthy control denies it", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store, server, hits } = yield* laboratory
        const base = server.url.href.replace(/\/$/, "")
        const result = yield* ForkCyberAuthzTools.run(
          store,
          resolve(),
          matrix(
            `${base}/items/alice`,
            `${base}/items/alice/secure`,
            "authz_object",
            [
              { role: "owner", headers: headers("alice") },
              { role: "peer", headers: headers("bob") },
              { role: "anonymous" },
            ],
            '"owner":"alice"',
          ),
        )
        expect(result).toMatchObject({
          format: "opencyber-authz-v1",
          class: "authz_object",
          method: "GET",
          oracle: "supported",
          observation: null,
          healthy_control: { passed: true },
        })
        expect(result.cases).toEqual([
          { role: "owner", target_status: 200, target_marker: true, control_status: 200, control_marker: true },
          { role: "peer", target_status: 200, target_marker: true, control_status: 403, control_marker: false },
          { role: "anonymous", target_status: 401, target_marker: false, control_status: 401, control_marker: false },
        ])
        expect(result.matrix_evidence).toHaveLength(6)
        const summary = yield* store.readArtifact(owner, result.evidence)
        const text = summary.bytes.toString("utf8")
        expect(JSON.parse(text)).toMatchObject({ format: "opencyber-authz-v1", oracle: "supported" })
        expect(text).not.toContain("Bearer")
        expect(text).not.toContain('"owner":"alice"')
        expect(text).not.toContain("laptop")
        const executions = yield* store.executionsPage(owner, {})
        expect(executions.items.find((item) => item.id === result.execution)).toMatchObject({
          tool: "cyber_authz",
          operation_class: "validation",
          status: "completed",
        })
        expect(hits).toHaveLength(6)
      }),
    ),
  )
}, 30000)

test("BOLA refuted when peer and control both deny, and BFLA detected on a broken function", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store, server } = yield* laboratory
        const base = server.url.href.replace(/\/$/, "")
        const refused = yield* ForkCyberAuthzTools.run(
          store,
          resolve(),
          matrix(
            `${base}/items/alice/secure`,
            `${base}/items/alice/secure`,
            "authz_object",
            [
              { role: "owner", headers: headers("alice") },
              { role: "peer", headers: headers("bob") },
              { role: "anonymous" },
            ],
            '"owner":"alice"',
          ),
        )
        expect(refused.oracle).toBe("refuted")
        expect(refused.cases.find((item) => item.role === "peer")).toMatchObject({
          target_marker: false,
          control_marker: false,
        })
        const broken = yield* ForkCyberAuthzTools.run(
          store,
          resolve(),
          matrix(
            `${base}/admin`,
            `${base}/admin/secure`,
            "authz_function",
            [
              { role: "higher", headers: headers("admin") },
              { role: "lower", headers: headers("reader") },
              { role: "anonymous" },
            ],
            '"role":"admin"',
          ),
        )
        expect(broken).toMatchObject({ oracle: "supported", class: "authz_function" })
        const secure = yield* ForkCyberAuthzTools.run(
          store,
          resolve(),
          matrix(
            `${base}/admin/secure`,
            `${base}/admin/secure`,
            "authz_function",
            [
              { role: "higher", headers: headers("admin") },
              { role: "lower", headers: headers("reader") },
              { role: "anonymous" },
            ],
            '"role":"admin"',
          ),
        )
        expect(secure.oracle).toBe("refuted")
        expect(secure.cases.find((item) => item.role === "lower")?.control_status).toBe(403)
      }),
    ),
  )
}, 30000)

test("anonymous access is an observation, never BOLA", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store, server } = yield* laboratory
        const base = server.url.href.replace(/\/$/, "")
        const result = yield* ForkCyberAuthzTools.run(
          store,
          resolve(),
          matrix(
            `${base}/items/anonymous`,
            `${base}/items/alice/secure`,
            "authz_object",
            [
              { role: "owner", headers: headers("alice") },
              { role: "peer", headers: headers("bob") },
              { role: "anonymous" },
            ],
            '"owner":"alice"',
          ),
        )
        expect(result).toMatchObject({
          oracle: "inconclusive",
          observation: "anonymous_access",
          healthy_control: { passed: true },
        })
        expect(result.reason).toContain("never reported as BOLA")
      }),
    ),
  )
}, 30000)

test("a failing healthy control is inconclusive and records a coverage unknown for the claimed obligation", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store, server } = yield* laboratory
        const base = server.url.href.replace(/\/$/, "")
        yield* store.asg.ingest({
          owner,
          execution: "asg",
          source: "openapi",
          artifact: null,
          sha256: "0".repeat(64),
          bytes: 0,
          graph: {
            assets: [
              {
                kind: "route",
                locator: `GET ${base}/items/alice`,
                label: "items",
                provenance: "spec",
                confidence: "confirmed",
                attributes: { auth: "bearerAuth" },
              },
            ],
            inputs: [
              {
                asset: { kind: "route", locator: `GET ${base}/items/alice` },
                location: "path",
                name: "id",
                type: "string",
                constraints: {},
                required: true,
                auth: "bearerAuth",
                ownership: "candidate_object",
                sink: "",
                provenance: "spec",
                confidence: "confirmed",
              },
            ],
            edges: [],
            gaps: [],
          },
        })
        yield* store.obligations.compile(owner)
        const list = yield* store.obligations.list(owner, { limit: 100 })
        const obligation = list.items.find((item) => item.class === "authz_object")!
        const detail = yield* store.obligations.get(owner, obligation.id)
        yield* ForkCyberObligationsTools.run(store, actor, {
          action: "claim",
          id: obligation.id,
          revision: detail.obligation.task.revision!,
        })
        const result = yield* ForkCyberAuthzTools.run(
          store,
          resolve(),
          matrix(
            `${base}/items/alice`,
            `${base}/items/open-control`,
            "authz_object",
            [
              { role: "owner", headers: headers("alice") },
              { role: "peer", headers: headers("bob") },
              { role: "anonymous" },
            ],
            '"owner":"alice"',
          ),
        )
        expect(result).toMatchObject({ oracle: "inconclusive", healthy_control: { passed: false } })
        const unknowns = yield* store.obligations.unknowns(owner, 0)
        expect(unknowns.items.find((item) => item.reason === "control_failure")).toMatchObject({
          obligation: obligation.id,
          asset: obligation.asset,
          class: "authz_object",
        })
        expect(unknowns.by_reason.control_failure).toBe(1)
      }),
    ),
  )
}, 30000)

test("source artifacts reuse recorded requests while keeping tokens out of the summary", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store, server } = yield* laboratory
        const base = server.url.href.replace(/\/$/, "")
        const captured = (yield* ForkCyberHttp.run(store, resolve(), {
          url: `${base}/items/alice`,
          headers: headers("alice"),
        }))[0]!
        const result = yield* ForkCyberAuthzTools.run(
          store,
          resolve(),
          matrix(
            `${base}/items/alice`,
            `${base}/items/alice/secure`,
            "authz_object",
            [
              { role: "owner", source: captured.output },
              { role: "peer", headers: headers("bob") },
              { role: "anonymous" },
            ],
            '"owner":"alice"',
          ),
        )
        expect(result.oracle).toBe("supported")
        expect(result.cases.find((item) => item.role === "owner")?.target_marker).toBe(true)
        const text = (yield* store.readArtifact(owner, result.evidence)).bytes.toString("utf8")
        expect(text).not.toContain("Bearer")
        expect(text).not.toContain(captured.capture.response_body)
      }),
    ),
  )
}, 30000)

test("scope, role, body and schema refusals send no target traffic", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store, server, hits } = yield* laboratory
        const base = server.url.href.replace(/\/$/, "")
        const outside = matrix(
          `${base.replace("127.0.0.1", "localhost")}/items/alice`,
          `${base.replace("127.0.0.1", "localhost")}/items/alice/secure`,
          "authz_object",
          [
            { role: "owner", headers: headers("alice") },
            { role: "peer", headers: headers("bob") },
            { role: "anonymous" },
          ],
          '"owner":"alice"',
        )
        const scopeFailure = yield* ForkCyberAuthzTools.run(store, resolve(), outside).pipe(Effect.flip)
        expect(String(scopeFailure)).toContain("scope")
        expect(hits).toHaveLength(0)
        expect((yield* store.executions(owner)).filter((item) => item.tool === "cyber_authz")).toHaveLength(0)
        const roleFailure = yield* ForkCyberAuthzTools.run(
          store,
          resolve("cyber-report"),
          matrix(
            `${base}/items/alice`,
            `${base}/items/alice/secure`,
            "authz_object",
            [
              { role: "owner", headers: headers("alice") },
              { role: "peer", headers: headers("bob") },
              { role: "anonymous" },
            ],
            '"owner":"alice"',
          ),
        ).pipe(Effect.flip)
        expect(String(roleFailure)).toContain("cyber-report")
        expect(hits).toHaveLength(0)
        const post = yield* ForkCyberHttp.run(store, resolve(), {
          url: `${base}/items/alice`,
          method: "POST",
          body: "x",
        })
        expect(post).toHaveLength(1)
        const before = hits.length
        const bodyFailure = yield* ForkCyberAuthzTools.run(
          store,
          resolve(),
          matrix(
            `${base}/items/alice`,
            `${base}/items/alice/secure`,
            "authz_object",
            [
              { role: "owner", source: post[0]!.output },
              { role: "peer", headers: headers("bob") },
              { role: "anonymous" },
            ],
            '"owner":"alice"',
          ),
        ).pipe(Effect.flip)
        expect(String(bodyFailure)).toContain("bodyless GET")
        expect(hits).toHaveLength(before)
        expect(
          Schema.is(ForkCyberAuthz.Matrix)({
            action: "matrix",
            url: `${base}/items/alice`,
            class: "authz_object",
            method: "POST",
            marker: '"owner":"alice"',
            healthy_control: { url: `${base}/items/alice/secure` },
            cases: [
              { role: "owner", headers: headers("alice") },
              { role: "peer", headers: headers("bob") },
              { role: "anonymous" },
            ],
          }),
        ).toBe(false)
        expect(
          Schema.is(ForkCyberAuthz.Matrix)({
            action: "matrix",
            url: `${base}/items/alice`,
            class: "authz_object",
            marker: '"owner":"alice"',
            healthy_control: { url: `${base}/items/alice/secure` },
            cases: [
              { role: "higher", headers: headers("admin") },
              { role: "lower", headers: headers("reader") },
              { role: "anonymous" },
            ],
          }),
        ).toBe(false)
        expect(
          Schema.is(ForkCyberAuthz.Matrix)({
            action: "matrix",
            url: `${base}/items/alice`,
            class: "authz_object",
            marker: '"owner":"alice"',
            healthy_control: { url: `${base}/items/alice/secure` },
            cases: [
              { role: "owner", source: "artifact", headers: headers("alice") },
              { role: "peer", headers: headers("bob") },
              { role: "anonymous" },
            ],
          }),
        ).toBe(false)
      }),
    ),
  )
}, 30000)

test("a worker needs an obligation claim before the matrix runs", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store, server, hits } = yield* laboratory
        const base = server.url.href.replace(/\/$/, "")
        const input = matrix(
          `${base}/items/alice`,
          `${base}/items/alice/secure`,
          "authz_object",
          [
            { role: "owner", headers: headers("alice") },
            { role: "peer", headers: headers("bob") },
            { role: "anonymous" },
          ],
          '"owner":"alice"',
        )
        const denied = yield* ForkCyberAuthzTools.run(store, resolve("cyber-validate", "validator"), input).pipe(
          Effect.flip,
        )
        expect(String(denied)).toContain("Claim a cyber_tasks task")
        expect(hits).toHaveLength(0)
        yield* store.asg.ingest({
          owner,
          execution: "asg",
          source: "openapi",
          artifact: null,
          sha256: "0".repeat(64),
          bytes: 0,
          graph: {
            assets: [
              {
                kind: "route",
                locator: `GET ${base}/items/alice`,
                label: "items",
                provenance: "spec",
                confidence: "confirmed",
                attributes: { auth: "bearerAuth" },
              },
            ],
            inputs: [
              {
                asset: { kind: "route", locator: `GET ${base}/items/alice` },
                location: "path",
                name: "id",
                type: "string",
                constraints: {},
                required: true,
                auth: "bearerAuth",
                ownership: "candidate_object",
                sink: "",
                provenance: "spec",
                confidence: "confirmed",
              },
            ],
            edges: [],
            gaps: [],
          },
        })
        yield* store.obligations.compile(owner)
        const list = yield* store.obligations.list(owner, { limit: 100 })
        const obligation = list.items.find((item) => item.class === "authz_object")!
        const detail = yield* store.obligations.get(owner, obligation.id)
        yield* ForkCyberObligationsTools.run(
          store,
          { owner, session: "validator", agent: "cyber-validate" },
          { action: "claim", id: obligation.id, revision: detail.obligation.task.revision! },
        )
        const result = yield* ForkCyberAuthzTools.run(store, resolve("cyber-validate", "validator"), input)
        expect(result.oracle).toBe("supported")
        expect((yield* store.coordination.get(owner, `obligation:${obligation.id}`)).executions.length).toBeGreaterThan(
          0,
        )
      }),
    ),
  )
}, 30000)
