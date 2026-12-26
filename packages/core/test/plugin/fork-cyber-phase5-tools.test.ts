import { expect, setDefaultTimeout } from "bun:test"
import { Effect, Fiber, Schema } from "effect"
import path from "node:path"
import { Agent } from "@opencode/core/agent"
import { Bus } from "@opencode/core/bus"
import { Database } from "@opencode/core/database/database"
import { AppNodeBuilder } from "@opencode/core/effect/app-node-builder"
import { Watcher } from "@opencode/core/filesystem/watcher"
import { LocationServiceMap } from "@opencode/core/location-service-map"
import { KV } from "@opencode/core/kv"
import { Job } from "@opencode/core/job"
import { Plugin } from "@opencode/core/plugin"
import { ForkCyberPlugin } from "@opencode/core/plugin/fork-cyber"
import { ForkCyberNotes } from "@opencode/core/fork-cyber/notes"
import { ForkCyberScope } from "@opencode/core/fork-cyber/scope"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { Permission } from "@opencode/core/permission"
import { AbsolutePath } from "@opencode/core/schema"
import { Session } from "@opencode/core/session"
import { SessionExecution } from "@opencode/core/session/execution"
import { SessionProjector } from "@opencode/core/session/projector"
import { Tool } from "@opencode/core/tool"
import { SessionMessage } from "@opencode/schema/session-message"
import { LayerNode } from "@opencode/util/effect/layer-node"
import { Global } from "@opencode/util/global"
import { tempGlobalLayer } from "../fixture/global"
import { offlineModels } from "../fixture/models"
import { tmpdirScoped } from "../fixture/tmpdir"
import { testEffect } from "../lib/effect"

setDefaultTimeout(20_000)

const it = testEffect(
  AppNodeBuilder.build(
    LayerNode.group([
      Global.node,
      Database.node,
      Bus.node,
      KV.node,
      Job.node,
      SessionProjector.node,
      Session.node,
      LocationServiceMap.node,
    ]),
    [
      Global.node.replace(tempGlobalLayer),
      offlineModels,
      Watcher.node.replace(Watcher.configured({ enabled: false })),
      SessionExecution.node.replace(SessionExecution.noopLayer),
    ],
  ),
)

const manifest = {
  engagement: "phase-five-lab",
  authorized_by: "operator",
  authorization_ref: "phase-five-fixture",
  scope: {
    domains: ["127.0.0.1", "app.example.test"],
    cidrs: [],
    excluded: ["excluded.example.test"],
  },
  rules_of_engagement: {
    no_dos: true,
    max_rps: 100,
    window: "test",
    contact: "operator",
  },
}

const project = Effect.gen(function* () {
  const tmp = yield* tmpdirScoped()
  const sessions = yield* Session.Service
  const root = yield* sessions.create({ location: { directory: AbsolutePath.make(tmp.path) } })
  const child = yield* sessions.create({ parentID: root.id })
  const locations = yield* LocationServiceMap.Service
  return { root, child, directory: tmp.path, provide: Effect.provide(locations.get(root.location)) }
})

const call = Effect.fn(function* (sessionID: Session.ID, name: string, input: unknown, agent = "build") {
  const plugins = yield* Plugin.Service
  yield* plugins.awaitActivation
  const tools = yield* Tool.Service
  const snapshot = yield* tools.snapshot()
  const result = yield* snapshot.execute({
    sessionID,
    agent: Agent.ID.make(agent),
    messageID: SessionMessage.ID.make("msg_phase_five"),
    call: { type: "tool-call", id: crypto.randomUUID(), name, input },
  })
  return result.content.flatMap((part) => (part.type === "text" ? [part.text] : [])).join("\n")
})

const evidenceRecords = Schema.decodeUnknownSync(
  Schema.fromJsonString(Schema.Array(Schema.Struct({ evidence: Schema.String, status: Schema.Number }))),
)

const withMode = <A, E, R>(mode: "assessment" | "free" = "assessment") =>
  Effect.acquireRelease(
    Effect.sync(() => {
      const previous = process.env.OPENCYBER_MODE
      process.env.OPENCYBER_MODE = mode
      return previous
    }),
    (previous) =>
      Effect.sync(() => {
        if (previous === undefined) delete process.env.OPENCYBER_MODE
        else process.env.OPENCYBER_MODE = previous
      }),
  )

it.live("engagement shows effective mode, approval, exclusions and pending proposals without changing authorized scope", () =>
  Effect.gen(function* () {
    yield* withMode("assessment")
    const env = yield* project
    const global = yield* Global.Service
    const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
    const scoped: ForkCyberScope.Manifest = { ...manifest, engagement: "assessment-proposal" }
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      yield* store.approveManifest(env.root.id, scoped, 0)
      const read = yield* call(env.root.id, "engagement", {})
      expect(read).toContain("Effective mode: assessment")
      expect(read).toContain("Approval: revision 1 by operator-cli")
      expect(read).toContain("Excluded (take precedence over inclusions): excluded.example.test")
      expect(read).toContain("assessment-proposal")

      const proposal = JSON.parse(
        yield* call(env.root.id, "engagement", { exclude: ["new.example.test"], contact: "soc@example.test" }),
      )
      expect(proposal).toMatchObject({
        applied: false,
        authorized_scope_unchanged: true,
        base_revision: 1,
        exclusions: ["excluded.example.test", "new.example.test"],
      })
      expect(proposal.changes.added_excluded).toEqual(["new.example.test"])
      expect(proposal.changes.changed["rules_of_engagement.contact"]).toEqual({
        from: "operator",
        to: "soc@example.test",
      })
      expect(proposal.proposal_sha256).toMatch(/^[a-f0-9]{64}$/)
      // A pending proposal never modifies the approved scope.
      expect((yield* store.approvedManifest(env.root.id))[0]).toMatchObject({ revision: 1 })
      expect(JSON.parse((yield* store.approvedManifest(env.root.id))[0]!.manifest).rules_of_engagement.contact).toBe(
        "operator",
      )
      const pending = yield* call(env.root.id, "engagement", {})
      expect(pending).toContain("Pending proposal (not applied")
      expect(pending).toContain("Authorized scope is unchanged")
      expect(pending).toContain("new.example.test")

      // The session-level capability response uses the same assessment mode and decision inputs.
      const capabilities = JSON.parse(yield* call(env.root.id, "capabilities", {}))
      expect(capabilities).toMatchObject({ mode: "assessment", effective_mode: "assessment", environment: { target_contacted: false } })
      const requestDecision = capabilities.decision_catalog.find((entry: { name: string }) => entry.name === "request")
      expect(requestDecision).toMatchObject({
        available: true,
        decisions: [{ decision: "allow", risk: "R1", reason: "allowed" }],
      })
      expect(capabilities.decision_catalog.every((entry: { available: boolean; restriction: string | null }) =>
        entry.available ? entry.restriction === null : typeof entry.restriction === "string",
      )).toBe(true)
    }).pipe(env.provide)
  }),
)

it.live("concurrent engagement patches serialize without losing either edit", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      yield* call(env.root.id, "engagement", { manifest })
      yield* Effect.all(
        [
          call(env.root.id, "engagement", { exclude: ["concurrent-one.example.test"] }),
          call(env.root.id, "engagement", { add_targets: ["concurrent-two.example.test"] }),
        ],
        { concurrency: 2 },
      )
      const read = yield* call(env.root.id, "engagement", {})
      expect(read).toContain("concurrent-one.example.test")
      expect(read).toContain("concurrent-two.example.test")
    }).pipe(env.provide)
  }),
)

it.live("notes pin pending blockers, validate references, paginate without gaps and keep one copy on retry", () =>
  Effect.gen(function* () {
    const env = yield* project
    const global = yield* Global.Service
    const file = path.join(global.data, "opencyber", "evidence.sqlite")
    const store = yield* ForkCyberStore.open(file)
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      yield* store.start({
        id: "note-reference-run",
        owner: env.root.id,
        session: env.root.id,
        agent: "build",
        tool: "request",
        input: {},
      })
      const output = (yield* store.finish(env.root.id, "note-reference-run", "completed", { ok: true }))[0]!.id
      const pending = JSON.parse(
        yield* call(env.root.id, "notes", {
          append: "Review admin route with the other identity",
          kind: "pending",
          references: [output],
          idempotency_key: "pending-admin",
        }),
      )
      expect(pending.appended).toEqual({ duplicate: false })
      expect(pending.items[0]).toMatchObject({
        content: "Review admin route with the other identity",
        kind: "pending",
        references: [output],
      })
      const retry = JSON.parse(
        yield* call(env.root.id, "notes", {
          append: "Review admin route with the other identity",
          kind: "pending",
          references: [output],
          idempotency_key: "pending-admin",
        }),
      )
      expect(retry.appended).toEqual({ duplicate: true })
      expect(retry.items.filter((item: { content: string }) => item.content === pending.items[0].content)).toHaveLength(1)

      const invalid = yield* call(env.root.id, "notes", {
        append: "Broken reference",
        kind: "blocker",
        references: ["missing-artifact"],
      }).pipe(Effect.flip)
      expect(String(invalid)).toContain("Unknown note references")
      expect(yield* store.notes(env.root.id)).toHaveLength(1)

      yield* call(env.root.id, "notes", {
        append: "Blocked on second identity enrollment",
        kind: "blocker",
        references: [output],
        idempotency_key: "blocker-enrollment",
      })
      for (let index = 0; index < 30; index++) yield* store.append(env.root.id, `observation ${index}`)

      const pageOne = JSON.parse(yield* call(env.root.id, "notes", {}))
      expect(pageOne.items).toHaveLength(25)
      expect(pageOne.has_more).toBe(true)
      // A write between pages must not duplicate or shift the older cursor.
      yield* store.append(env.root.id, "late observation")
      const pageTwo = JSON.parse(yield* call(env.root.id, "notes", { before: pageOne.next_before }))
      const combined = [...pageOne.items, ...pageTwo.items]
      expect(combined).toHaveLength(32)
      expect(new Set(combined.map((item: { seq: number }) => item.seq)).size).toBe(32)
      expect(combined.some((item: { content: string }) => item.content === "late observation")).toBe(false)
      const fresh = JSON.parse(yield* call(env.root.id, "notes", {}))
      expect(fresh.items.some((item: { content: string }) => item.content === "late observation")).toBe(true)

      // Reopening a fresh store client after many newer observations still exposes pinned open work.
      const reopened = yield* ForkCyberStore.open(file)
      const contextNotes = yield* reopened.notesForContext(env.root.id)
      const rendered = ForkCyberNotes.render(contextNotes.toReversed())!
      expect(rendered).toContain("Review admin route with the other identity")
      expect(rendered).toContain("Blocked on second identity enrollment")
      expect(rendered).toContain(output)
      expect(rendered).toContain('"kind":"pending"')
      expect(rendered.length).toBeLessThanOrEqual(1500)
    }).pipe(env.provide)
  }),
)

it.live("evidence distinguishes redacted previews from originals, flags incomplete captures and never leaks secrets", () =>
  Effect.gen(function* () {
    const env = yield* project
    const global = yield* Global.Service
    const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      yield* store.start({
        id: "incomplete-capture",
        owner: env.root.id,
        session: env.root.id,
        agent: "build",
        tool: "request",
        input: { url: "http://app.example.test/" },
      })
      const [capture] = yield* store.finish(env.root.id, "incomplete-capture", "completed", {
        format: "opencyber-http-v1",
        status: 200,
        bytes: 12,
        sha256: "a".repeat(64),
        capture_truncated: true,
        response_complete: false,
        headers: ["Set-Cookie", "sid=COOKIE_SECRET", "Authorization", "Bearer HEADER_SECRET"],
        body: '{"password":"PASSWORD_SECRET","session_id":"SESSION_SECRET"} ?token=QUERY_SECRET',
      })
      const preview = JSON.parse(yield* call(env.root.id, "evidence", { artifact: capture!.id }))
      expect(preview).toMatchObject({
        integrity: "verified",
        view: "redacted_preview",
        representation: "redacted_preview",
        redacted: true,
        preview_only: true,
        incomplete_capture: true,
        execution_status: "completed",
        original: {
          artifact: capture!.id,
          execution: "incomplete-capture",
          kind: "output",
          bytes: expect.any(Number),
          sha256: expect.any(String),
        },
      })
      expect(preview.incomplete_reasons).toEqual(
        expect.arrayContaining(["capture_truncated", "response_complete:false"]),
      )
      expect(preview.capture).toMatchObject({
        format: "opencyber-http-v1",
        http_status: 200,
        capture_truncated: true,
        response_complete: false,
      })
      for (const secret of ["COOKIE_SECRET", "HEADER_SECRET", "PASSWORD_SECRET", "SESSION_SECRET", "QUERY_SECRET"])
        expect(JSON.stringify(preview)).not.toContain(secret)

      yield* store.start({
        id: "error-record",
        owner: env.root.id,
        session: env.root.id,
        agent: "build",
        tool: "request",
        input: {},
      })
      const [errorRecord] = yield* store.finish(env.root.id, "error-record", "error", {
        message: "Authorization: Bearer ERROR_SECRET",
        diagnostic: { message: "password=ERROR_SECRET" },
      })
      const errorPreview = JSON.parse(yield* call(env.root.id, "evidence", { artifact: errorRecord!.id }))
      expect(errorPreview).toMatchObject({
        view: "redacted_preview",
        incomplete_capture: true,
        preview_only: true,
        execution_status: "error",
      })
      expect(errorPreview.incomplete_reasons).toEqual(
        expect.arrayContaining(["execution_status:error", "error_record"]),
      )
      expect(JSON.stringify(errorPreview)).not.toContain("ERROR_SECRET")

      // Altering stored bytes is detected before a preview can be returned.
      const { Database: SqliteDatabase } = yield* Effect.tryPromise(() => import("bun:sqlite"))
      using database = new SqliteDatabase(path.join(global.data, "opencyber", "evidence.sqlite"))
      database.run(
        `UPDATE artifact SET data = '${Buffer.from("tampered SYNTHETIC_SECRET").toString("base64")}' WHERE owner = ? AND id = ?`,
        [env.root.id, capture!.id],
      )
      const failure = yield* call(env.root.id, "evidence", { artifact: capture!.id }).pipe(Effect.flip)
      expect(String(failure)).toContain("Artifact integrity check failed")
      expect(String(failure)).not.toContain("SYNTHETIC_SECRET")
    }).pipe(env.provide)
  }),
)

it.live("findings report what blocks confirmation, evaluated reviews, duplicates, withdrawn evidence and concurrent writes", () =>
  Effect.gen(function* () {
    const env = yield* project
    const global = yield* Global.Service
    const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
    const sessions = yield* Session.Service
    const reviewer = yield* sessions.create({ parentID: env.root.id })
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      yield* store.start({
        id: "finding-run-a",
        owner: env.root.id,
        session: env.root.id,
        agent: "build",
        tool: "request",
        input: {},
      })
      const outputA = (yield* store.finish(env.root.id, "finding-run-a", "completed", { ok: true }))[0]!.id
      yield* store.start({
        id: "finding-run-b",
        owner: env.root.id,
        session: env.root.id,
        agent: "build",
        tool: "request",
        input: {},
      })
      const outputB = (yield* store.finish(env.root.id, "finding-run-b", "completed", { ok: true }))[0]!.id
      const candidate = {
        id: "finding-one",
        revision: 0,
        title: "IDOR on item 42",
        status: "candidate",
        rationale: "Fixture candidate",
        evidence: [outputA],
        metadata: { severity: "high", dedupe_key: "idor:item:42" },
      }
      yield* call(env.root.id, "findings", { write: candidate })
      const duplicate = JSON.parse(
        yield* call(env.root.id, "findings", { write: { ...candidate, id: "finding-two", title: "IDOR duplicate" } }),
      )
      expect(duplicate).toMatchObject({ id: "finding-two", revision: 1 })
      expect(duplicate.duplicates).toEqual([{ id: "finding-one", status: "candidate", dedupe_key: "idor:item:42" }])

      const read = (offset?: number) => call(env.root.id, "findings", offset === undefined ? {} : { offset })
      let list = JSON.parse(yield* read())
      expect(list.duplicates).toEqual([
        { basis: "dedupe_key", key: "idor:item:42", ids: ["finding-one", "finding-two"] },
      ])
      let one = list.items.find((item: { id: string }) => item.id === "finding-one")
      expect(one.duplicate_of).toEqual(["finding-two"])
      expect(one.evidence).toEqual([outputA])
      expect(one.confirmation).toMatchObject({ ready: false, state: "missing_requirements" })
      expect(one.confirmation.missing.map((item: { code: string }) => item.code)).toEqual(["validation"])

      const validation = {
        executions: ["finding-run-a"],
        asset: "app.example.test",
        method: "dynamic" as const,
        identity: "peer account",
        expected: "denied",
        observed: "owner item returned",
        impact: "peer reads another account item",
        controls: "healthy control denied",
        reproduction: "repeat the recorded request as the peer",
        remediation: "check ownership",
      }
      yield* call(env.root.id, "findings", {
        validate: { finding: "finding-one", revision: 1, validation },
      })
      list = JSON.parse(yield* read())
      one = list.items.find((item: { id: string }) => item.id === "finding-one")
      expect(one.confirmation.missing.map((item: { code: string }) => item.code)).toEqual(["independent_review"])
      expect(one.validation.record).toMatchObject({ revision: 1, result: "supported", author: { session: env.root.id } })

      yield* call(
        reviewer.id,
        "findings",
        {
          review: {
            finding: "finding-one",
            revision: 1,
            verdict: "inconclusive",
            reasons: "Control response could not be repeated in this fixture",
            control: "Owner route denied as well",
          },
        },
        "cyber-critic",
      )
      list = JSON.parse(yield* read())
      one = list.items.find((item: { id: string }) => item.id === "finding-one")
      expect(one.confirmation.ready).toBe(false)
      expect(one.confirmation.missing.map((item: { code: string }) => item.code)).toEqual(["independent_review"])
      expect(one.confirmation.missing[0].message).toContain("inconclusive")
      expect(one.reviews[0]).toMatchObject({
        verdict: "inconclusive",
        subject_matches_current: true,
        independent: true,
        counts_as_support: false,
      })
      expect(one.confirmation.review_subject).toBe(one.reviews[0].subject)

      yield* call(
        reviewer.id,
        "findings",
        {
          review: {
            finding: "finding-one",
            revision: 1,
            verdict: "support",
            reasons: "Reproduced the recorded read and checked the control",
            control: "Healthy control denied",
          },
        },
        "cyber-critic",
      )
      list = JSON.parse(yield* read())
      one = list.items.find((item: { id: string }) => item.id === "finding-one")
      expect(one.confirmation).toMatchObject({ ready: true, state: "ready", missing: [] })
      expect(one.reviews[0]).toMatchObject({ verdict: "support", counts_as_support: true })

      // Concurrent writes from the same revision: one wins, the other receives a revision error.
      const competing = yield* Effect.all(
        [
          call(env.root.id, "findings", {
            write: { ...candidate, revision: 1, rationale: "Concurrent edit one", evidence: [outputA] },
          }).pipe(Effect.result),
          call(env.root.id, "findings", {
            write: { ...candidate, revision: 1, rationale: "Concurrent edit two", evidence: [outputB] },
          }).pipe(Effect.result),
        ],
        { concurrency: 2 },
      )
      expect(competing.filter((result) => result._tag === "Success")).toHaveLength(1)
      expect(competing.filter((result) => result._tag === "Failure")).toHaveLength(1)
      list = JSON.parse(yield* read())
      one = list.items.find((item: { id: string }) => item.id === "finding-one")
      expect(one.revision).toBe(2)
      expect(one.reviews).toEqual([])
      expect(one.confirmation.missing.map((item: { code: string }) => item.code)).toContain("validation")

      // Withdrawing evidence deletes prior validation and review, making the gap explicit again.
      yield* call(env.root.id, "findings", {
        write: { ...candidate, revision: 2, rationale: "Evidence withdrawn", evidence: [] },
      })
      list = JSON.parse(yield* read())
      one = list.items.find((item: { id: string }) => item.id === "finding-one")
      expect(one.evidence).toEqual([])
      expect(one.validation).toBeNull()
      expect(one.reviews).toEqual([])
      expect(one.confirmation.missing.map((item: { code: string }) => item.code)).toEqual(
        expect.arrayContaining(["evidence", "validation"]),
      )
    }).pipe(env.provide)
  }),
)

it.live("capabilities matches the real registry and decisions without traffic and survives plugin reactivation", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const global = yield* Global.Service
      const permission = yield* Permission.Service
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const first = JSON.parse(yield* call(env.root.id, "capabilities", {}))
      expect(first.environment).toMatchObject({ target_contacted: false, no_network_contacted: true })
      expect(first.native_catalog.missing).toEqual([])
      expect(first.native_catalog.registered).toHaveLength(11)
      for (const name of first.native_catalog.expected)
        expect(first.decision_catalog.find((entry: { name: string }) => entry.name === name)).toMatchObject({
          native: true,
          registered: true,
          available: true,
        })
      const reportRole = JSON.parse(yield* call(env.root.id, "capabilities", { role: "cyber-report" }))
      expect(reportRole.current.tools.map((tool: { name: string }) => tool.name)).not.toContain("request")
      expect(
        reportRole.decision_catalog.find((entry: { name: string }) => entry.name === "request"),
      ).toMatchObject({
        available: false,
        restriction: "outside_role_or_mode",
        decisions: [{ decision: "deny", reason: "outside_role_or_mode", risk: "R1" }],
      })
      const denied = yield* call(env.root.id, "request", { url: "http://127.0.0.1:1/" }, "cyber-report").pipe(
        Effect.flip,
      )
      expect(String(denied)).toContain("Role cyber-report cannot execute request")

      yield* plugins.activate([
        {
          id: ForkCyberPlugin.Plugin.id,
          revision: "phase-five-reactivated",
          effect: (ctx) =>
            ForkCyberPlugin.Plugin.effect(ctx).pipe(
              Effect.provideService(Global.Service, global),
              Effect.provideService(Permission.Service, permission),
            ),
        },
      ])
      const afterReset = JSON.parse(yield* call(env.root.id, "capabilities", {}))
      const native = new Set<string>(first.native_catalog.expected)
      expect(afterReset.current.role).toBe(first.current.role)
      expect(afterReset.current.tools.filter((tool: { name: string }) => native.has(tool.name))).toEqual(
        first.current.tools.filter((tool: { name: string }) => native.has(tool.name)),
      )
      expect(
        afterReset.decision_catalog.filter((entry: { native: boolean }) => entry.native),
      ).toEqual(first.decision_catalog.filter((entry: { native: boolean }) => entry.native))
      expect(afterReset.native_catalog).toEqual(first.native_catalog)
      expect(afterReset.environment.target_contacted).toBe(false)
    }).pipe(env.provide)
  }),
)

it.live("sequence isolates identities, persists interrupted progress and never repeats steps on reopen", () =>
  Effect.gen(function* () {
    const env = yield* project
    const global = yield* Global.Service
    const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
    const slowArrived = Promise.withResolvers<void>()
    const hits: Record<string, number> = {}
    const cookies: Array<{ path: string; cookie: string | null }> = []
    const server = yield* Effect.acquireRelease(
      Effect.sync(() =>
        Bun.serve({
          hostname: "127.0.0.1",
          port: 0,
          fetch(request) {
            const url = new URL(request.url)
            hits[url.pathname] = (hits[url.pathname] ?? 0) + 1
            cookies.push({ path: url.pathname, cookie: request.headers.get("cookie") })
            if (url.pathname.startsWith("/login-"))
              return new Response(JSON.stringify({ ok: true }), {
                headers: {
                  "content-type": "application/json",
                  "Set-Cookie": `sid=secret-${url.pathname.slice("/login-".length)}; Path=/; HttpOnly`,
                },
              })
            if (url.pathname === "/slow") {
              slowArrived.resolve()
              return new Promise<Response>(() => {})
            }
            return Response.json({ ok: true })
          },
        }),
      ),
      (server) => Effect.promise(() => server.stop(true)),
    )
    const origin = new URL(server.url).origin
    const scoped: ForkCyberScope.Manifest = {
      ...manifest,
      scope: { domains: ["127.0.0.1"], cidrs: [], excluded: [] },
      rules_of_engagement: {
        ...manifest.rules_of_engagement,
        web_identities: [
          { label: "alice", origin },
          { label: "bob", origin },
        ],
      },
    }
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      yield* call(env.root.id, "engagement", { manifest: scoped })

      // Identity isolation within one audit and origin.
      yield* call(env.root.id, "sequence", {
        action: "run",
        label: "alice",
        origin,
        steps: [{ name: "login-alice", url: "/login-alice", method: "POST" }],
      })
      yield* call(env.root.id, "sequence", {
        action: "run",
        label: "bob",
        origin,
        steps: [{ name: "login-bob", url: "/login-bob", method: "POST" }],
      })
      yield* call(env.root.id, "sequence", {
        action: "run",
        label: "alice",
        origin,
        steps: [{ name: "who-alice", url: "/who" }],
      })
      expect(cookies.at(-1)).toEqual({ path: "/who", cookie: "sid=secret-alice" })
      yield* call(env.root.id, "sequence", {
        action: "run",
        label: "bob",
        origin,
        steps: [{ name: "who-bob", url: "/who" }],
      })
      expect(cookies.at(-1)).toEqual({ path: "/who", cookie: "sid=secret-bob" })

      const running = yield* call(env.root.id, "sequence", {
        action: "run",
        label: "alice",
        origin,
        steps: [
          { name: "login", url: "/login-alice", method: "POST" },
          { name: "slow", url: "/slow" },
          { name: "never", url: "/never" },
        ],
      }).pipe(Effect.forkChild)
      yield* Effect.promise(() => slowArrived.promise)
      yield* Fiber.interrupt(running)
      const sequences = (yield* store.executions(env.root.id)).filter((execution) => execution.tool === "sequence")
      const interrupted = sequences.at(-1)!
      expect(interrupted.status).toBe("error")
      expect((yield* store.executionsPage(env.root.id, { tool: "sequence" })).items.at(-1)?.termination).toBe(
        "interrupted",
      )
      const errorArtifact = (yield* store.artifacts(env.root.id, String(interrupted.id))).find(
        (artifact) => artifact.kind === "error",
      )!
      const partial = JSON.parse((yield* store.readArtifact(env.root.id, errorArtifact.id)).bytes.toString())
      expect(partial).toMatchObject({
        verdict: "error",
        completed_steps: 1,
        last_completed_step: {
          index: 0,
          name: "login",
          path: "/login-alice",
          outcome: "passed",
          status: 200,
        },
        last_executed_step: { index: 0, name: "login" },
      })
      expect(partial.steps[1]).toMatchObject({ name: "slow", outcome: "skipped" })
      expect(partial.steps[2]).toMatchObject({ name: "never", outcome: "skipped" })
      expect(JSON.stringify(partial)).not.toContain("secret-alice")
      expect(hits["/login-alice"]).toBe(2)
      expect(hits["/slow"]).toBe(1)
      expect(hits["/never"]).toBeUndefined()
      // Reading the persisted progress through evidence does not execute any step again or reveal the cookie.
      const preview = JSON.parse(yield* call(env.root.id, "evidence", { artifact: errorArtifact.id }))
      expect(preview.preview).toContain("last_completed_step")
      expect(preview.preview).toContain("login")
      expect(JSON.stringify(preview)).not.toContain("secret-alice")
      expect(hits["/login-alice"]).toBe(2)
      expect(hits["/slow"]).toBe(1)
      expect(hits["/never"]).toBeUndefined()
    }).pipe(env.provide)
  }),
)

it.live("request returns complete response metadata and a redacted body preview", () =>
  Effect.gen(function* () {
    const env = yield* project
    const server = yield* Effect.acquireRelease(
      Effect.sync(() =>
        Bun.serve({
          hostname: "127.0.0.1",
          port: 0,
          fetch() {
            return new Response('{"owner":"alice","token":"BODY_SECRET"}', {
              headers: {
                "content-type": "application/json",
                "set-cookie": "sid=COOKIE_SECRET; Path=/; HttpOnly",
                "x-fixture": "visible",
              },
            })
          },
        }),
      ),
      (server) => Effect.promise(() => server.stop(true)),
    )
    const base = new URL(server.url).toString().replace(/\/$/, "")
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      yield* call(env.root.id, "engagement", {
        manifest: {
          ...manifest,
          scope: { domains: ["127.0.0.1"], cidrs: [], excluded: [] },
        },
      })
      const summary = JSON.parse(
        yield* call(env.root.id, "request", { url: `${base}/metadata` }),
      )[0] as Record<string, unknown>
      expect(summary).toMatchObject({
        status: 200,
        http_version: "1.1",
        media_type: "application/json",
        response_complete: true,
        capture_truncated: false,
        request: { method: "GET", url: `${base}/metadata`, body_bytes: 0 },
        headers: {
          "content-type": ["application/json"],
          "set-cookie": ["[REDACTED]"],
          "x-fixture": ["visible"],
        },
        body_preview_available: true,
        body_preview_truncated: false,
        body_preview_binary: false,
      })
      expect(summary.elapsed_ms).toBeNumber()
      expect(summary.ttfb_ms).toBeNumber()
      expect(summary.tls).toBeNull()
      expect(summary.address).toBe("127.0.0.1")
      expect(summary.resolved_addresses).toEqual([{ address: "127.0.0.1", family: 4 }])
      expect(summary.body_preview).toContain("[REDACTED]")
      expect(JSON.stringify(summary)).not.toContain("BODY_SECRET")
      expect(JSON.stringify(summary)).not.toContain("COOKIE_SECRET")
      expect(summary.body_preview).not.toContain("COOKIE_SECRET")

      const truncated = JSON.parse(
        yield* call(env.root.id, "request", { url: `${base}/metadata`, max_bytes: 5 }),
      )[0] as Record<string, unknown>
      expect(truncated).toMatchObject({
        capture_truncated: true,
        response_complete: false,
        bytes: 5,
        body_preview: '{"own',
        body_preview_truncated: false,
      })
    }).pipe(env.provide)
  }),
)

it.live("capabilities in free mode reports allow decisions without contacting targets", () =>
  Effect.gen(function* () {
    yield* withMode("free")
    const env = yield* project
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const capabilities = JSON.parse(yield* call(env.root.id, "capabilities", {}))
      expect(capabilities).toMatchObject({
        mode: "free",
        effective_mode: "free",
        environment: { target_contacted: false, no_network_contacted: true },
        native_catalog: { missing: [] },
      })
      const native = capabilities.decision_catalog.filter((entry: { native: boolean }) => entry.native)
      expect(native).toHaveLength(11)
      expect(
        native.every(
          (entry: { available: boolean; decisions: Array<{ decision: string; reason: string }> }) =>
            entry.available &&
            entry.decisions.every((decision) => decision.decision === "allow" && decision.reason === "allowed"),
        ),
      ).toBe(true)
      expect(capabilities.restrictions).toContain("Free mode has no scope, role, risk, approval or rate gates")
      expect(capabilities.restriction_explanations.join(" ")).toContain("Effective mode: free")
    }).pipe(env.provide)
  }),
)

it.live("replay confirms effectful or uncertain sources, revalidates scope and leaves the source intact", () =>
  Effect.gen(function* () {
    const env = yield* project
    const global = yield* Global.Service
    const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
    const hits: Record<string, number> = {}
    const server = yield* Effect.acquireRelease(
      Effect.sync(() =>
        Bun.serve({
          hostname: "127.0.0.1",
          port: 0,
          fetch(request) {
            const url = new URL(request.url)
            hits[`${request.method} ${url.pathname}`] = (hits[`${request.method} ${url.pathname}`] ?? 0) + 1
            return new Response(`ok ${url.pathname}`)
          },
        }),
      ),
      (server) => Effect.promise(() => server.stop(true)),
    )
    const base = new URL(server.url).toString().replace(/\/$/, "")
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const scoped: ForkCyberScope.Manifest = {
        ...manifest,
        scope: { domains: ["127.0.0.1"], cidrs: [], excluded: [] },
      }
      yield* call(env.root.id, "engagement", { manifest: scoped })

      const get = evidenceRecords(yield* call(env.root.id, "request", { url: `${base}/get` }))[0]!
      const getReplay = evidenceRecords(yield* call(env.root.id, "replay", { source: get.evidence }))[0]!
      expect(getReplay.status).toBe(200)
      expect(hits["GET /get"]).toBe(2)

      const post = evidenceRecords(
        yield* call(env.root.id, "request", { url: `${base}/post`, method: "POST", body: "side-effect" }),
      )[0]!
      const pending = JSON.parse(yield* call(env.root.id, "replay", { source: post.evidence }))
      expect(typeof pending.source.execution).toBe("string")
      const pendingSourceExecution = String(pending.source.execution)
      expect(pending).toMatchObject({
        confirmation_required: true,
        applied: false,
        traffic_sent: false,
        source: {
          artifact: post.evidence,
          method: "POST",
          source_intact: true,
        },
        replay: {
          method: "POST",
          url: `${base}/post`,
          effects: "may_repeat_side_effects",
          source_result: "completed",
        },
      })
      expect(hits["POST /post"]).toBe(1)
      const before = yield* store.readArtifact(env.root.id, post.evidence)
      const confirmed = JSON.parse(
        yield* call(env.root.id, "replay", { source: post.evidence, confirm: true }),
      )[0] as { status: number; replay_source: Record<string, unknown> }
      expect(hits["POST /post"]).toBe(2)
      expect(confirmed.status).toBe(200)
      expect(confirmed.replay_source).toMatchObject({
        artifact: post.evidence,
        execution: pendingSourceExecution,
        confirmed: true,
        changed_fields: [],
        effects: "may_repeat_side_effects",
        source_intact: true,
      })
      const after = yield* store.readArtifact(env.root.id, post.evidence)
      expect(after.sha256).toBe(before.sha256)
      expect(after.bytes.equals(before.bytes)).toBe(true)
      const source = yield* store.readArtifact(env.root.id, post.evidence)
      expect(source.status).toBe("completed")
      expect(source.execution).toBe(pendingSourceExecution)

      // Current scope is revalidated before sending; excluding the target blocks even a confirmed replay.
      yield* call(env.root.id, "engagement", { exclude: ["127.0.0.1"] })
      const excluded = yield* call(env.root.id, "replay", { source: post.evidence, confirm: true }).pipe(Effect.flip)
      expect(String(excluded)).toContain("excluded")
      expect(hits["POST /post"]).toBe(2)
      yield* call(env.root.id, "engagement", { include: ["127.0.0.1"] })

      // A source execution whose result is uncertain requires explicit confirmation even for read-only methods.
      const capture = JSON.parse((yield* store.readArtifact(env.root.id, get.evidence)).bytes.toString())
      yield* store.start({
        id: "uncertain-source",
        owner: env.root.id,
        session: env.root.id,
        agent: "build",
        tool: "request",
        input: {},
      })
      const uncertainCapture = { ...capture, execution: "uncertain-source" }
      const [uncertain] = yield* store.artifact(
        env.root.id,
        "uncertain-source",
        "output",
        Buffer.from(JSON.stringify(uncertainCapture)),
        "application/json",
      )
      const uncertainPending = JSON.parse(yield* call(env.root.id, "replay", { source: uncertain!.id }))
      expect(uncertainPending).toMatchObject({
        confirmation_required: true,
        traffic_sent: false,
        source: { artifact: uncertain!.id, execution_status: "running", termination: null },
        replay: { effects: "read_only", source_result: "uncertain" },
      })
      expect(hits["GET /get"]).toBe(2)
    }).pipe(env.provide)
  }),
)
