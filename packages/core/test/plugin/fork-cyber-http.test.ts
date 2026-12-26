import { expect, test } from "bun:test"
import { Effect, Exit, Fiber } from "effect"
import path from "node:path"
import http from "node:http"
import { ForkCyberHttp } from "@opencode/core/fork-cyber/http"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { tmpdirScoped } from "../fixture/tmpdir"

const manifest = {
  engagement: "http-lab",
  authorized_by: "operator",
  authorization_ref: "fixture",
  scope: { domains: ["127.0.0.1", "localhost"], cidrs: [], excluded: [] },
  rules_of_engagement: { no_dos: true, max_rps: 100, window: "test", contact: "operator" },
}

const lab = (handler: http.RequestListener) =>
  Effect.acquireRelease(
    Effect.promise(
      () =>
        new Promise<{ server: http.Server; url: string }>((resolve) => {
          const server = http.createServer(handler)
          server.listen(0, "127.0.0.1", () => {
            const address = server.address()
            if (!address || typeof address === "string") throw new Error("Expected TCP listener")
            resolve({ server, url: `http://127.0.0.1:${address.port}` })
          })
        }),
    ),
    ({ server }) =>
      Effect.promise(
        () =>
          new Promise<void>((resolve) => {
            server.closeAllConnections()
            server.close(() => resolve())
          }),
      ),
  )

test("a primary claim never restricts HTTP methods while a recon worker stays observation-only", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "http.sqlite"))
        const requests: string[] = []
        const server = yield* lab((request, response) => {
          requests.push(request.method!)
          response.end("fixture")
        })
        const primary = { owner: "owner", session: "owner", agent: "build", manifest }
        const worker = { owner: "owner", session: "child", agent: "cyber-recon", manifest }
        let actor = primary
        const resolve = () => Effect.succeed(actor)
        yield* store.coordination.run(primary, {
          action: "create",
          key: "recon",
          asset: server.url,
          procedure: "Observe fixture",
          phase: "cyber-recon",
        })
        yield* store.coordination.run(primary, { action: "claim", key: "recon", revision: 1 })
        // The primary's claim is bookkeeping: a body request reaches the target immediately.
        const posted = (yield* ForkCyberHttp.run(store, resolve, {
          url: server.url,
          method: "POST",
          body: "<methodCall/>",
        }))[0]!
        expect(requests).toEqual(["POST"])
        expect((yield* store.coordination.get("owner", "recon")).executions).toMatchObject([
          { id: posted.capture.execution, agent: "build", session: "owner" },
        ])
        // A delegated recon worker keeps its observation-only lane and never reaches the target.
        actor = worker
        const denied = yield* ForkCyberHttp.run(store, resolve, {
          url: server.url,
          method: "POST",
          body: "x",
        }).pipe(Effect.flip)
        expect(String(denied)).toContain("observation requires GET, HEAD or OPTIONS without a body")
        expect(requests).toEqual(["POST"])
        actor = primary
        const observed = (yield* ForkCyberHttp.run(store, resolve, { url: server.url }))[0]!
        yield* store.coordination.run(primary, {
          action: "complete",
          key: "recon",
          revision: 2,
          outcome: "observed",
          rationale: "Fixture returned",
          evidence: [observed.output],
        })
        yield* store.coordination.run(primary, {
          action: "create",
          key: "validate",
          asset: server.url,
          procedure: "Send synthetic fixture body",
          phase: "cyber-validate",
          hypothesis: "The fixture accepts the synthetic request",
        })
        yield* store.coordination.run(primary, { action: "claim", key: "validate", revision: 1 })
        const validated = (yield* ForkCyberHttp.run(store, resolve, {
          url: server.url,
          method: "POST",
          body: "fixture",
        }))[0]!
        expect(requests).toEqual(["POST", "GET", "POST"])
        expect((yield* store.coordination.get("owner", "validate")).executions).toMatchObject([
          { id: validated.capture.execution, agent: "build", session: "owner" },
        ])
      }),
    ),
  )
})

test("public CORS header observations do not confirm a finding without a demonstrated impact record", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "http.sqlite"))
        const server = yield* lab((request, response) => {
          response.setHeader("Access-Control-Allow-Origin", request.headers.origin ?? "null")
          response.setHeader("Access-Control-Allow-Credentials", "true")
          response.end('{"public":"fixture"}')
        })
        const actor = { owner: "owner", session: "owner", agent: "build", manifest }
        yield* store.coordination.run(actor, {
          action: "create",
          key: "cors",
          asset: server.url,
          phase: "cyber-validate",
          procedure: "Observe public response CORS headers",
          hypothesis: "The public fixture reflects Origin with credentials",
        })
        yield* store.coordination.run(actor, { action: "claim", key: "cors", revision: 1 })
        const outputs = yield* Effect.forEach(["https://fixture-origin.test", "null"], (origin) =>
          ForkCyberHttp.run(store, () => Effect.succeed(actor), { url: server.url, headers: { Origin: origin } }),
        )
        const evidence = outputs.flatMap((hops) => hops.map((hop) => hop.output))
        yield* store.coordination.run(actor, {
          action: "complete",
          key: "cors",
          revision: 2,
          outcome: "supported",
          rationale: "Headers reflect Origin; protected authenticated access remains untested",
          evidence,
        })
        const candidate = {
          id: "cors",
          revision: 0,
          title: "Public resource CORS observation",
          status: "candidate" as const,
          rationale: "Impact remains unverified",
          evidence,
        }
        yield* store.finding("owner", candidate)
        const error = yield* store
          .finding("owner", {
            ...candidate,
            revision: 1,
            status: "confirmed",
            validation: {
              task: "cors",
              asset: server.url,
              method: "dynamic",
              identity: "anonymous",
              expected: "Origin reflected",
              observed: "Credentials header and reflected Origin on a public body",
              controls: "Literal null Origin",
              reproduction: "GET the public fixture with Origin",
              remediation: "Review protected endpoint behavior before proposing changes",
            },
          })
          .pipe(Effect.flip)
        expect(String(error)).toContain("demonstrated security impact")
        const report = yield* store.report("owner")
        expect(report.findings).toEqual([{ status: "candidate", count: 1 }])
        expect(report.validation_coverage).toMatchObject({ completed_tasks: 1, tasks_with_confirmation_evidence: 1 })
        expect(report.limitations.join(" ")).toContain("do not establish authenticated protected-data exposure")
      }),
    ),
  )
})

test("HTTP lab: two accounts expose the broken control but deny the healthy control and anonymous access", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "http.sqlite"))
        const server = yield* lab((request, response) => {
          const user = request.headers.authorization
          if (!user) {
            response.writeHead(401)
            response.end("login required")
            return
          }
          if (request.url === "/secure/alice" && user !== "Bearer alice") {
            response.writeHead(403)
            response.end("forbidden")
            return
          }
          response.setHeader("Set-Cookie", ["first=1", "second=2"])
          response.end(JSON.stringify({ owner: "alice", private_data: "fixture-only" }))
        })
        const resolve = () => Effect.succeed({ owner: "owner", session: "session", agent: "build", manifest })
        const alice = (yield* ForkCyberHttp.run(store, resolve, {
          url: `${server.url}/broken/alice`,
          headers: { Authorization: "Bearer alice" },
        }))[0]!
        const bob = (yield* ForkCyberHttp.replay(store, resolve, alice.output, {
          headers: { Authorization: "Bearer bob" },
        }))[0]!
        const anonymous = (yield* ForkCyberHttp.replay(store, resolve, alice.output, { headers: {} }))[0]!
        const healthy = (yield* ForkCyberHttp.replay(store, resolve, alice.output, {
          url: `${server.url}/secure/alice`,
          headers: { Authorization: "Bearer bob" },
        }))[0]!
        const broken = yield* ForkCyberHttp.compare(store, "owner", alice.output, bob.output)
        expect(broken.same_body).toBe(true)
        expect(broken.status).toEqual([200, 200])
        expect((yield* ForkCyberHttp.compare(store, "owner", alice.output, healthy.output)).same_body).toBe(false)
        expect(healthy.capture.status).toBe(403)
        expect(anonymous.capture.status).toBe(401)
        expect(alice.capture.headers.filter((value) => value.toLowerCase() === "set-cookie")).toHaveLength(2)
        expect((yield* store.readArtifact("owner", bob.capture.response_body)).bytes.toString()).toContain(
          '"owner":"alice"',
        )
        expect(
          Exit.isFailure(yield* ForkCyberHttp.compare(store, "other", alice.output, bob.output).pipe(Effect.exit)),
        ).toBe(true)
        yield* store.finding("owner", {
          id: "broken-control",
          revision: 0,
          title: "Bob reads Alice's object",
          status: "candidate",
          rationale: "Two known fixture identities; anonymous denied and secure endpoint denied Bob",
          evidence: [alice.output, bob.output, anonymous.output, healthy.output],
        })
      }),
    ),
  )
})

test("scope rejects excluded hosts, CIDRs and DNS answers, including IPv4-mapped IPv6", () => {
  expect(() => ForkCyberHttp.authorize(new URL("http://outside.test"), manifest)).toThrow("outside")
  expect(() =>
    ForkCyberHttp.authorize(new URL("http://outside.test"), {
      ...manifest,
      scope: { ...manifest.scope, excluded: ["outside.test"] },
    }),
  ).toThrow("HTTP destination is excluded")
  expect(() =>
    ForkCyberHttp.authorize(new URL("http://127.0.0.1"), {
      ...manifest,
      scope: { ...manifest.scope, excluded: ["127.0.0.0/8"] },
    }),
  ).toThrow("excluded")
  expect(() =>
    ForkCyberHttp.authorize(
      new URL("http://localhost"),
      { ...manifest, scope: { ...manifest.scope, excluded: ["127.0.0.0/8"] } },
      ["127.0.0.1"],
    ),
  ).toThrow("excluded")
  expect(() =>
    ForkCyberHttp.authorize(new URL("http://[::ffff:127.0.0.1]"), {
      ...manifest,
      scope: { domains: [], cidrs: ["::/0"], excluded: ["127.0.0.0/8"] },
    }),
  ).toThrow("excluded")
  expect(() =>
    ForkCyberHttp.authorize(new URL("http://[::1]"), {
      ...manifest,
      scope: { domains: [], cidrs: ["::1/128"], excluded: [] },
    }),
  ).not.toThrow()
  expect(() => ForkCyberHttp.authorize(new URL("http://127.0.0.1"), { ...manifest, derived: true })).toThrow("explicit")
})

test("redirects cannot reach excluded destinations and cross-origin redirects strip custom credentials", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "http.sqlite"))
        const received: http.IncomingHttpHeaders[] = []
        const destination = yield* lab((request, response) => {
          received.push(request.headers)
          response.end("destination")
        })
        const redirect = yield* lab((_request, response) => {
          response.writeHead(302, { Location: destination.url })
          response.end()
        })
        const resolve = () => Effect.succeed({ owner: "owner", session: "session", agent: "build", manifest })
        expect(
          yield* ForkCyberHttp.run(store, resolve, {
            url: redirect.url,
            headers: { Authorization: "secret", Cookie: "secret", "X-Api-Key": "secret" },
          }),
        ).toHaveLength(2)
        expect(received[0]?.authorization).toBeUndefined()
        expect(received[0]?.cookie).toBeUndefined()
        expect(received[0]?.["x-api-key"]).toBeUndefined()
        const denied = yield* lab((_request, response) => {
          response.writeHead(302, { Location: "http://127.0.0.2:1/" })
          response.end()
        })
        expect(Exit.isFailure(yield* ForkCyberHttp.run(store, resolve, { url: denied.url }).pipe(Effect.exit))).toBe(
          true,
        )
        expect(received).toHaveLength(1)
        expect((yield* store.executions("owner")).some((row) => row.status === "error")).toBe(true)
      }),
    ),
  )
})

test("bounded binary capture, deadlines, invalid headers and redirect budgets", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "http.sqlite"))
        const visited: string[] = []
        const server = yield* lab((request, response) => {
          visited.push(request.url!)
          if (request.url === "/slow") return
          if (request.url === "/loop") {
            response.writeHead(302, { Location: "/loop" })
            response.end()
            return
          }
          response.end(Buffer.from([0, 255, 13, 10, 128]))
        })
        const resolve = () => Effect.succeed({ owner: "owner", session: "session", agent: "build", manifest })
        const binary = (yield* ForkCyberHttp.run(store, resolve, { url: server.url }))[0]!
        expect([...(yield* store.readArtifact("owner", binary.capture.response_body)).bytes]).toEqual([
          0, 255, 13, 10, 128,
        ])
        const bounded = (yield* ForkCyberHttp.run(store, resolve, { url: server.url, max_bytes: 2 }))[0]!
        expect(bounded.capture.capture_truncated).toBe(true)
        expect([...(yield* store.readArtifact("owner", bounded.capture.response_body)).bytes]).toEqual([0, 255])
        expect(
          Exit.isFailure(
            yield* ForkCyberHttp.run(store, resolve, { url: `${server.url}/slow`, timeout_ms: 300 }).pipe(Effect.exit),
          ),
        ).toBe(true)
        // The timed-out request may arrive late; identify denied traffic by its own path.
        expect(
          Exit.isFailure(
            yield* ForkCyberHttp.run(store, resolve, {
              url: `${server.url}/invalid-headers`,
              headers: { Host: "outside.test" },
            }).pipe(Effect.exit),
          ),
        ).toBe(true)
        expect(visited).not.toContain("/invalid-headers")
        expect(yield* ForkCyberHttp.run(store, resolve, { url: `${server.url}/loop`, redirects: 2 })).toHaveLength(3)
      }),
    ),
  )
})

test("shared rate budget coordinates independent storage clients", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const first = yield* ForkCyberStore.open(path.join(tmp.path, "http.sqlite"))
        const second = yield* ForkCyberStore.open(path.join(tmp.path, "http.sqlite"))
        const times: number[] = []
        const server = yield* lab((_request, response) => {
          times.push(Date.now())
          response.end("ok")
        })
        const resolve = () =>
          Effect.succeed({
            owner: "owner",
            session: "session",
            agent: "build",
            manifest: { ...manifest, rules_of_engagement: { ...manifest.rules_of_engagement, max_rps: 10 } },
          })
        const hops = yield* Effect.all(
          [
            ForkCyberHttp.run(first, resolve, { url: server.url }),
            ForkCyberHttp.run(second, resolve, { url: server.url }),
          ],
          { concurrency: 2 },
        )
        expect(times).toHaveLength(2)
        const admitted = hops.map((chain) => chain[0]!.capture.admitted_at).sort((a, b) => a - b)
        expect(admitted[1]! - admitted[0]!).toBeGreaterThanOrEqual(100)
      }),
    ),
  )
})

test("HTTP rate admissions are shared by separate processes", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const file = path.join(tmp.path, "http.sqlite")
        const times: number[] = []
        const server = yield* lab((_request, response) => {
          times.push(Date.now())
          response.end("ok")
        })
        const outcomes = yield* Effect.promise(() =>
          Promise.all(
            [1, 2].map(async () => {
              const child = Bun.spawn(
                [
                  process.execPath,
                  path.join(import.meta.dir, "../fixture/fork-cyber-http-client.ts"),
                  file,
                  server.url,
                ],
                { stdout: "pipe", stderr: "pipe" },
              )
              const [exit, stderr, stdout] = await Promise.all([
                child.exited,
                new Response(child.stderr).text(),
                new Response(child.stdout).text(),
              ])
              return { exit, stderr, admitted: Number(stdout.trim()) }
            }),
          ),
        )
        expect(outcomes.map(({ exit, stderr }) => ({ exit, stderr }))).toEqual([
          { exit: 0, stderr: "" },
          { exit: 0, stderr: "" },
        ])
        expect(times).toHaveLength(2)
        const admitted = outcomes.map((outcome) => outcome.admitted).sort((a, b) => a - b)
        expect(admitted[1]! - admitted[0]!).toBeGreaterThanOrEqual(200)
      }),
    ),
  )
})

test("hostname pinning and redirect method/body semantics", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "http.sqlite"))
        const seen: { method: string; body: string }[] = []
        const server = yield* lab((request, response) => {
          const chunks: Buffer[] = []
          request.on("data", (chunk: Buffer) => chunks.push(chunk))
          request.on("end", () => {
            seen.push({ method: request.method!, body: Buffer.concat(chunks).toString() })
            if (request.url === "/303" || request.url === "/307")
              response.writeHead(Number(request.url.slice(1)), { Location: "/final" })
            response.end(request.url === "/binary" ? Buffer.concat(chunks) : "ok")
          })
        })
        const resolve = () => Effect.succeed({ owner: "owner", session: "session", agent: "build", manifest })
        expect(
          (yield* ForkCyberHttp.run(store, resolve, { url: server.url.replace("127.0.0.1", "localhost") }))[0]!.capture
            .address,
        ).toBe("127.0.0.1")
        yield* ForkCyberHttp.run(store, resolve, { url: `${server.url}/303`, method: "POST", body: "proof" })
        yield* ForkCyberHttp.run(store, resolve, { url: `${server.url}/307`, method: "POST", body: "proof" })
        expect(seen).toEqual([
          { method: "GET", body: "" },
          { method: "POST", body: "proof" },
          { method: "GET", body: "" },
          { method: "POST", body: "proof" },
          { method: "POST", body: "proof" },
        ])
        const binary = (yield* ForkCyberHttp.run(store, resolve, {
          url: `${server.url}/binary`,
          method: "POST",
          body: { base64: "AP8NCoA=" },
        }))[0]!
        expect([...(yield* store.readArtifact("owner", binary.capture.response_body)).bytes]).toEqual([
          0, 255, 13, 10, 128,
        ])
      }),
    ),
  )
})

test("interruption aborts the socket and never records a completed exchange", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "http.sqlite"))
        const arrived = Promise.withResolvers<void>()
        const closed = Promise.withResolvers<void>()
        const server = yield* lab((_request, response) => {
          response.on("close", () => closed.resolve())
          arrived.resolve()
        })
        const fiber = yield* ForkCyberHttp.run(
          store,
          () => Effect.succeed({ owner: "owner", session: "session", agent: "build", manifest }),
          { url: server.url },
        ).pipe(Effect.forkChild)
        yield* Effect.promise(() => arrived.promise)
        yield* Fiber.interrupt(fiber)
        yield* Effect.promise(() => closed.promise).pipe(Effect.timeout(2000))
        const execution = (yield* store.executions("owner"))[0]!
        expect(execution.status).toBe("error")
        const output = (yield* store.artifacts("owner", String(execution.id))).find(
          (artifact) => artifact.kind === "error",
        )!
        expect(JSON.parse((yield* store.readArtifact("owner", String(output.id))).bytes.toString())).toMatchObject({
          response_complete: false,
          termination: "interrupted",
          diagnostic: {
            category: "tool_failure",
            kind: "interruption",
            operation: "request",
            target_started: true,
            effects: "unknown",
            recovery: "Reconcile this execution before repeating a request.",
          },
        })
        expect((yield* store.executionsPage("owner")).items[0]?.termination).toBe("interrupted")
      }),
    ),
  )
})

test("request captures complete, truncated and timed-out records with full metadata", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "http.sqlite"))
        const server = yield* lab((request, response) => {
          if (request.url === "/slow") return
          response.setHeader("X-Fixture", "yes")
          response.end(request.url === "/big" ? "0123456789" : "ok")
        })
        const resolve = () =>
          Effect.succeed({ owner: "owner", session: "session", agent: "build", manifest })
        const full = (yield* ForkCyberHttp.run(store, resolve, { url: `${server.url}/full` }))[0]!
        expect(full.capture).toMatchObject({
          response_complete: true,
          capture_truncated: false,
          request_method: "GET",
          request_bytes: 0,
          http_version: "1.1",
          status: 200,
        })
        expect(full.capture.ttfb_ms).toBeNumber()
        expect(full.capture.elapsed_ms).toBeGreaterThanOrEqual(0)
        expect(full.capture.response_complete).toBe(true)

        const truncated = (yield* ForkCyberHttp.run(store, resolve, {
          url: `${server.url}/big`,
          max_bytes: 4,
        }))[0]!
        expect(truncated.capture).toMatchObject({
          response_complete: false,
          capture_truncated: true,
          bytes: 4,
        })

        const timedOut = yield* ForkCyberHttp.run(store, resolve, {
          url: `${server.url}/slow`,
          timeout_ms: 120,
        }).pipe(Effect.exit)
        expect(Exit.isFailure(timedOut)).toBe(true)
        const executions = (yield* store.executions("owner")).filter((row) => row.status === "error")
        expect(executions).toHaveLength(1)
        const errorArtifact = (yield* store.artifacts("owner", String(executions[0]!.id))).find(
          (artifact) => artifact.kind === "error",
        )!
        const errorRecord = JSON.parse((yield* store.readArtifact("owner", errorArtifact.id)).bytes.toString())
        expect(errorRecord).toMatchObject({
          response_complete: false,
          termination: "timeout",
          diagnostic: { kind: "transport", details: { response_complete: false, termination: "timeout" } },
        })
        expect((yield* store.executionsPage("owner")).items.find((row) => row.status === "error")?.termination).toBe(
          "timeout",
        )
      }),
    ),
  )
})

test("request input limits and GET bodies are refused before any target traffic", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "http.sqlite"))
        let hits = 0
        const server = yield* lab((_request, response) => {
          hits++
          response.end("should not be reached")
        })
        const resolve = () =>
          Effect.succeed({ owner: "owner", session: "session", agent: "build", manifest })
        const tooLarge = yield* ForkCyberHttp.run(store, resolve, {
          url: server.url,
          method: "POST",
          body: "x".repeat(1024 * 1024 + 1),
        }).pipe(Effect.exit)
        expect(Exit.isFailure(tooLarge)).toBe(true)
        const tooManyHeaders = Object.fromEntries(
          Array.from({ length: 65 }, (_, index) => [`x-header-${index}`, "1"]),
        )
        const headers = yield* ForkCyberHttp.run(store, resolve, {
          url: server.url,
          headers: tooManyHeaders,
        }).pipe(Effect.exit)
        expect(Exit.isFailure(headers)).toBe(true)
        const getBody = yield* ForkCyberHttp.run(store, resolve, {
          url: server.url,
          method: "GET",
          body: "not allowed",
        }).pipe(Effect.exit)
        expect(Exit.isFailure(getBody)).toBe(true)
        expect(hits).toBe(0)
      }),
    ),
  )
})

test("an excluded redirect destination receives zero requests", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "http.sqlite"))
        let excludedHits = 0
        const excluded = yield* lab((_request, response) => {
          excludedHits++
          response.end("excluded")
        })
        const excludedPort = new URL(excluded.url).port
        let redirectHits = 0
        const redirect = yield* lab((_request, response) => {
          redirectHits++
          response.writeHead(302, { Location: `http://localhost:${excludedPort}/secret` })
          response.end()
        })
        const scoped = {
          ...manifest,
          scope: { domains: ["127.0.0.1"], cidrs: [], excluded: ["localhost"] },
        }
        const result = yield* ForkCyberHttp.run(
          store,
          () => Effect.succeed({ owner: "owner", session: "session", agent: "build", manifest: scoped }),
          { url: redirect.url },
        ).pipe(Effect.exit)
        expect(Exit.isFailure(result)).toBe(true)
        expect(redirectHits).toBe(1)
        expect(excludedHits).toBe(0)
        expect((yield* store.executions("owner")).some((row) => row.status === "error")).toBe(true)
      }),
    ),
  )
})

test("compare separates byte equality from format differences and marks incomplete captures inconclusive", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "http.sqlite"))
        const server = yield* lab((request, response) => {
          response.sendDate = false
          response.setHeader("content-type", "application/json")
          if (request.url === "/json-a") {
            response.end('{"a":1,"b":2}')
            return
          }
          if (request.url === "/json-b") {
            response.end('{ "b": 2, "a": 1 }\n')
            return
          }
          if (request.url === "/json-c") {
            response.end('{"a":9,"b":2}')
            return
          }
          if (request.url === "/text-a") {
            response.setHeader("content-type", "text/plain")
            response.end("line one\r\nline two\r\n")
            return
          }
          if (request.url === "/text-b") {
            response.setHeader("content-type", "text/plain")
            response.end("line one\nline two\n")
            return
          }
          if (request.url === "/header-order-a") {
            response.setHeader("content-type", "text/plain")
            response.setHeader("x-one", "1")
            response.setHeader("x-two", "2")
            response.end("same")
            return
          }
          if (request.url === "/header-order-b") {
            response.setHeader("x-two", "2")
            response.setHeader("content-type", "text/plain")
            response.setHeader("x-one", "1")
            response.end("same")
            return
          }
          if (request.url === "/binary-a") {
            response.setHeader("content-type", "application/octet-stream")
            response.end(Buffer.from([0, 255, 1]))
            return
          }
          if (request.url === "/binary-b") {
            response.setHeader("content-type", "application/octet-stream")
            response.end(Buffer.from([0, 255, 2]))
            return
          }
          response.setHeader("content-type", "text/plain")
          response.end("0123456789")
        })
        const resolve = () =>
          Effect.succeed({ owner: "owner", session: "session", agent: "build", manifest })
        const artifact = (url: string, options: Partial<{ max_bytes: number }> = {}) =>
          ForkCyberHttp.run(store, resolve, { url: `${server.url}${url}`, ...options }).pipe(
            Effect.map((hops) => hops[0]!.output),
          )
        const jsonA = yield* artifact("/json-a")
        const jsonB = yield* artifact("/json-b")
        const jsonC = yield* artifact("/json-c")
        const jsonFormat = yield* ForkCyberHttp.compare(store, "owner", jsonA, jsonB)
        expect(jsonFormat).toMatchObject({
          same_body: false,
          same_status: true,
          same_headers_semantic: true,
          verdict: "format_only_difference",
          format_only_difference: true,
          complete: true,
          local: true,
          network_used: false,
        })
        expect(jsonFormat.body).toMatchObject({
          analysis: "json_format_only",
          byte_equal: false,
          semantic_equal: true,
          format_only_difference: true,
        })
        expect(jsonFormat.body.differences).toContain("json_key_order")
        expect(jsonFormat.ignored.join(" ")).toContain("JSON object key order")

        const jsonDifferent = yield* ForkCyberHttp.compare(store, "owner", jsonA, jsonC)
        expect(jsonDifferent).toMatchObject({
          verdict: "different",
          format_only_difference: false,
          same_body: false,
        })
        expect(jsonDifferent.body).toMatchObject({ analysis: "semantic_difference", semantic_equal: false })
        expect(jsonDifferent.body.json_difference_paths).toContain("$.a")

        const textA = yield* artifact("/text-a")
        const textB = yield* artifact("/text-b")
        const textFormat = yield* ForkCyberHttp.compare(store, "owner", textA, textB)
        expect(textFormat).toMatchObject({ verdict: "format_only_difference" })
        expect(textFormat.body).toMatchObject({ analysis: "text_format_only", differences: ["line_endings"] })

        const headerA = yield* artifact("/header-order-a")
        const headerB = yield* artifact("/header-order-b")
        const headerFormat = yield* ForkCyberHttp.compare(store, "owner", headerA, headerB)
        expect(headerFormat).toMatchObject({
          same_headers: false,
          same_headers_semantic: true,
          header_differences: [],
          verdict: "format_only_difference",
        })
        expect(headerFormat.ignored.join(" ")).toContain("Header order")

        const binaryA = yield* artifact("/binary-a")
        const binaryB = yield* artifact("/binary-b")
        const binary = yield* ForkCyberHttp.compare(store, "owner", binaryA, binaryB)
        expect(binary).toMatchObject({ verdict: "different", same_body: false })
        expect(binary.body).toMatchObject({ analysis: "binary_difference" })

        const truncated = yield* artifact("/prefix", { max_bytes: 4 })
        const truncatedCompare = yield* ForkCyberHttp.compare(store, "owner", jsonA, truncated)
        expect(truncatedCompare).toMatchObject({
          verdict: "inconclusive",
          complete: false,
          format_only_difference: false,
        })
        expect(truncatedCompare.incomplete_captures).toEqual([
          { side: "right", reasons: ["capture_truncated"] },
        ])
        expect(truncatedCompare.ignored.join(" ")).toContain("Missing or truncated capture bytes")
        expect(truncatedCompare.interpretation).toContain("not proof")

        const { Database } = yield* Effect.tryPromise(() => import("bun:sqlite"))
        using database = new Database(path.join(tmp.path, "http.sqlite"))
        const jsonBArtifact = (yield* ForkCyberHttp.readCapture(store, "owner", jsonB)).response_body
        database.run("DELETE FROM artifact WHERE owner = 'owner' AND id = ?", [jsonBArtifact])
        const missingBody = yield* ForkCyberHttp.compare(store, "owner", jsonA, jsonB)
        expect(missingBody).toMatchObject({
          verdict: "inconclusive",
          complete: false,
          same_body: false,
        })
        expect(missingBody.incomplete_captures).toEqual([
          { side: "right", reasons: ["body_artifact_unavailable"] },
        ])
        expect(missingBody.body.analysis).toBe("inconclusive")
      }),
    ),
  )
})

test("trusted HTTPS captures negotiated TLS and certificate metadata", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "http.sqlite"))
        const cert = yield* Effect.promise(() =>
          Bun.file(path.join(import.meta.dir, "../fixture/fork-cyber-tls-cert.pem")).text(),
        )
        const server = yield* Effect.acquireRelease(
          Effect.sync(() =>
            Bun.serve({
              hostname: "127.0.0.1",
              port: 0,
              tls: {
                key: Bun.file(path.join(import.meta.dir, "../fixture/fork-cyber-tls-key.pem")),
                cert: Bun.file(path.join(import.meta.dir, "../fixture/fork-cyber-tls-cert.pem")),
              },
              fetch: () => new Response("secure"),
            }),
          ),
          (server) => Effect.promise(() => server.stop(true)),
        )
        const port = new URL(server.url).port
        const hops = yield* ForkCyberHttp.run(
          store,
          () => Effect.succeed({ owner: "owner", session: "session", agent: "build", manifest }),
          { url: `https://localhost:${port}/tls` },
          undefined,
          { ca: cert },
        )
        const capture = hops[0]!.capture
        expect(capture).toMatchObject({
          status: 200,
          response_complete: true,
          request_method: "GET",
          tls: {
            authorized: true,
            authorization_error: null,
          },
        })
        expect(capture.tls?.protocol).toMatch(/^TLSv1\.[23]$/)
        expect(capture.tls?.cipher).toBeString()
        expect(capture.tls?.subject).toContain("CN")
        expect(capture.tls?.valid_to).toBeString()
        expect(capture.tls?.fingerprint256).toMatch(/^[A-F0-9:]+$/)
      }),
    ),
  )
})

test("HTTPS rejects an untrusted certificate before sending application data", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "http.sqlite"))
        const requests: string[] = []
        // Public, self-signed test credentials only; never used outside this loopback fixture.
        const server = yield* Effect.acquireRelease(
          Effect.sync(() =>
            Bun.serve({
              hostname: "127.0.0.1",
              port: 0,
              tls: {
                key: Bun.file(path.join(import.meta.dir, "../fixture/fork-cyber-tls-key.pem")),
                cert: Bun.file(path.join(import.meta.dir, "../fixture/fork-cyber-tls-cert.pem")),
              },
              fetch(request) {
                requests.push(request.url)
                return new Response("not reached")
              },
            }),
          ),
          (server) => Effect.promise(() => server.stop(true)),
        )
        const result = yield* ForkCyberHttp.run(
          store,
          () => Effect.succeed({ owner: "owner", session: "session", agent: "build", manifest }),
          { url: server.url.href },
        ).pipe(Effect.exit)
        expect(Exit.isFailure(result)).toBe(true)
        expect(requests).toEqual([])
        expect((yield* store.executions("owner"))[0]?.status).toBe("error")
      }),
    ),
  )
})
