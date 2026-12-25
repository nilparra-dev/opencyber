import { expect, setDefaultTimeout, test } from "bun:test"
import { Cause, Deferred, Effect, Exit, Fiber, Schema } from "effect"
import http from "node:http"
import { mkdir, rm, stat, symlink, writeFile } from "node:fs/promises"
import path from "path"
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
import { ForkCyberAsg } from "@opencode/core/fork-cyber/asg"
import { ForkCyberCoordination } from "@opencode/core/fork-cyber/coordination"
import { ForkCyberDecision } from "@opencode/core/fork-cyber/decision"
import { ForkCyberExport } from "@opencode/core/fork-cyber/export"
import { ForkCyberScope } from "@opencode/core/fork-cyber/scope"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { ForkCyberWorkspace } from "@opencode/core/fork-cyber/workspace"
import { PluginHooks } from "@opencode/core/plugin/hooks"
import { PluginHost } from "@opencode/core/plugin/host"
import { Permission } from "@opencode/core/permission"
import { AbsolutePath } from "@opencode/core/schema"
import { Session } from "@opencode/core/session"
import { SessionExecution } from "@opencode/core/session/execution"
import { SessionProjector } from "@opencode/core/session/projector"
import { Tool } from "@opencode/core/tool"
import { Model } from "@opencode/schema/model"
import { Provider } from "@opencode/schema/provider"
import { SessionMessage } from "@opencode/schema/session-message"
import { LayerNode } from "@opencode/util/effect/layer-node"
import { Global } from "@opencode/util/global"
import { tempGlobalLayer } from "../fixture/global"
import { offlineModels } from "../fixture/models"
import { tmpdirScoped } from "../fixture/tmpdir"
import { testEffect } from "../lib/effect"

setDefaultTimeout(15_000)

// Real Location boot, plugin registration, schemas, tool execution and SQLite storage.
// Only model fetching, filesystem watchers and model execution are disabled.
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
  engagement: "local-lab",
  authorized_by: "operator",
  authorization_ref: "local-lab-plan",
  scope: { domains: ["app.example.test"], cidrs: ["::1/128"], excluded: ["excluded.example.test"] },
  rules_of_engagement: { no_dos: true, max_rps: 2, window: "local test", contact: "operator" },
}

const project = Effect.gen(function* () {
  const tmp = yield* tmpdirScoped()
  const sessions = yield* Session.Service
  const root = yield* sessions.create({
    location: { directory: AbsolutePath.make(tmp.path) },
    metadata: { "opencyber.delegation": "automatic" },
  })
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
    messageID: SessionMessage.ID.make("msg_cyber_test"),
    call: { type: "tool-call", id: crypto.randomUUID(), name, input },
  })
  return result.content.flatMap((part) => (part.type === "text" ? [part.text] : [])).join("\n")
})

// Sends one absolute-form request through the local proxy listener.
const throughProxy = (proxy: string, target: string) =>
  new Promise<{ status: number; body: string }>((resolve, reject) => {
    const address = new URL(proxy)
    const url = new URL(target)
    const outgoing = http.request(
      {
        host: address.hostname,
        port: Number(address.port),
        method: "POST",
        path: target,
        headers: { Host: url.host, "x-smoke": "before", "content-length": "6" },
        agent: false,
      },
      (response) => {
        const chunks: Buffer[] = []
        response.on("data", (chunk: Buffer) => chunks.push(chunk))
        response.on("end", () => resolve({ status: response.statusCode ?? 0, body: Buffer.concat(chunks).toString() }))
      },
    )
    outgoing.on("error", reject)
    outgoing.end("before")
  })

const context = Effect.fn(function* (
  sessionID: Session.ID,
  kind: "context" | "compaction" | "generate" = "context",
  agent = "build",
) {
  const hooks = yield* PluginHooks.Service
  const event = yield* hooks.trigger("session", kind, {
    sessionID,
    agent: Agent.ID.make(agent),
    model: Model.Ref.make({ providerID: Provider.ID.make("test"), id: Model.ID.make("test") }),
    system: [],
    messages: [],
    tools: {},
    options: {},
  })
  return event.system.map((part) => part.text).join("\n")
})

it.live("cyber_credentials lists no credentials until an approved engagement declares some", () =>
  Effect.gen(function* () {
    const env = yield* project
    const listed = yield* call(env.root.id, "cyber_credentials", { action: "list" }).pipe(env.provide)
    expect(JSON.parse(listed)).toMatchObject({ declared: [] })
  }),
)

it.live("capabilities reports only web session storage availability and a block reason", () =>
  Effect.gen(function* () {
    const env = yield* project
    const global = yield* Global.Service
    const keyFile = path.join(global.state, "opencyber", "credential.key")
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const available = JSON.parse(yield* call(env.root.id, "cyber_capabilities", {}))
      expect(available.environment.web_session).toEqual({ status: "available" })
      yield* Effect.promise(() => mkdir(path.dirname(keyFile), { recursive: true }))
      yield* Effect.promise(() => writeFile(keyFile, Buffer.alloc(16)))
      const blocked = JSON.parse(yield* call(env.root.id, "cyber_capabilities", {}))
      expect(blocked.environment.web_session).toEqual({
        status: "blocked",
        reason: "The protected key file is invalid; it must contain 32 bytes.",
      })
      const text = JSON.stringify(blocked)
      expect(text).not.toContain(keyFile)
      expect(text).not.toContain("credential.key")
      expect(JSON.parse(yield* call(env.root.id, "cyber_credentials", { action: "list" })).declared).toEqual([])
    }).pipe(
      env.provide,
      Effect.ensuring(Effect.promise(() => rm(keyFile, { force: true }))),
    )
  }),
)

it.live("http_sequence keeps sealed web session state isolated per audit without cyber_credentials", () =>
  Effect.gen(function* () {
    const env = yield* project
    const sessions = yield* Session.Service
    const other = yield* sessions.create({ location: { directory: AbsolutePath.make(env.directory) } })
    const seen: Array<{ path: string; cookie: string | null }> = []
    const server = yield* Effect.acquireRelease(
      Effect.sync(() =>
        Bun.serve({
          hostname: "127.0.0.1",
          port: 0,
          fetch(request) {
            const url = new URL(request.url)
            seen.push({ path: url.pathname, cookie: request.headers.get("cookie") })
            if (url.pathname.startsWith("/login-"))
              return new Response("ok", {
                headers: { "Set-Cookie": `sid=secret-${url.pathname.slice("/login-".length)}; Path=/; HttpOnly` },
              })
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
        max_rps: 100,
        web_identities: [{ label: "alice", origin }],
      },
    }
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const sequence = (sessionID: Session.ID, steps: Array<Record<string, unknown>>) =>
        call(sessionID, "http_sequence", { action: "run", label: "alice", origin, steps }, "build")
      yield* call(env.root.id, "engagement", { manifest: scoped })
      yield* call(other.id, "engagement", { manifest: scoped })

      const first = yield* sequence(env.root.id, [
        { name: "login", url: "/login-a", method: "POST" },
        { name: "who", url: "/who" },
      ])
      expect(JSON.parse(first)).toMatchObject({
        verdict: "passed",
        lease: { label: "alice", origin, restored: false },
      })
      expect(first).not.toContain("secret-a")
      expect(seen.slice(-2)).toEqual([
        { path: "/login-a", cookie: null },
        { path: "/who", cookie: "sid=secret-a" },
      ])

      const isolated = yield* sequence(other.id, [{ name: "who-before", url: "/who" }])
      expect(JSON.parse(isolated)).toMatchObject({
        verdict: "passed",
        lease: { label: "alice", origin, restored: false, cookies: [] },
      })
      expect(seen.at(-1)).toEqual({ path: "/who", cookie: null })

      yield* sequence(other.id, [
        { name: "login", url: "/login-b", method: "POST" },
        { name: "who", url: "/who" },
      ])
      expect(seen.at(-1)).toEqual({ path: "/who", cookie: "sid=secret-b" })

      const returned = yield* sequence(env.root.id, [{ name: "who", url: "/who" }])
      expect(JSON.parse(returned)).toMatchObject({
        verdict: "passed",
        lease: { label: "alice", origin, restored: true, cookies: ["sid"] },
      })
      expect(seen.at(-1)).toEqual({ path: "/who", cookie: "sid=secret-a" })
      expect(JSON.parse(yield* call(env.root.id, "cyber_credentials", { action: "list" })).declared).toEqual([])
    }).pipe(env.provide)
  }),
)

it.live("stores the chosen delegation mode and applies it to context, compaction and generation", () =>
  Effect.gen(function* () {
    const env = yield* project
    const sessions = yield* Session.Service
    yield* sessions.setMetadata({ sessionID: env.root.id, metadata: { operator: "fixture" } })
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      for (const kind of ["context", "compaction", "generate"] as const) {
        expect(yield* context(env.root.id, kind)).toContain("Delegation is on demand")
      }
      yield* sessions.command({ sessionID: env.root.id, command: "subagents", text: "automatic" })
      expect((yield* sessions.get(env.root.id)).metadata).toEqual({
        operator: "fixture",
        "opencyber.delegation": "automatic",
      })
      const child = yield* sessions.create({ parentID: env.root.id })
      expect(child.metadata).toEqual((yield* sessions.get(env.root.id)).metadata)
      for (const kind of ["context", "compaction", "generate"] as const) {
        expect(yield* context(env.root.id, kind)).toContain("user enabled automatic delegation")
      }
      yield* sessions.command({ sessionID: env.root.id, command: "subagents", text: "manual" })
      expect(yield* context(env.root.id)).toContain("Delegation is on demand")
      expect((yield* sessions.get(env.root.id)).metadata?.operator).toBe("fixture")
    }).pipe(env.provide)
  }),
)

it.live("assessment assigns each audit a stable editable workspace and keeps originals in evidence.sqlite", () =>
  Effect.gen(function* () {
    const previous = process.env.OPENCYBER_MODE
    process.env.OPENCYBER_MODE = "assessment"
    yield* Effect.addFinalizer(() =>
      Effect.sync(() => {
        if (previous === undefined) delete process.env.OPENCYBER_MODE
        else process.env.OPENCYBER_MODE = previous
      }),
    )
    const env = yield* project
    const global = yield* Global.Service
    const sessions = yield* Session.Service
    const other = yield* sessions.create({ location: { directory: AbsolutePath.make(env.directory) } })
    const workspace = ForkCyberWorkspace.paths(global.data, env.root.id)
    const otherWorkspace = ForkCyberWorkspace.paths(global.data, other.id)
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      for (const kind of ["context", "compaction"] as const) {
        const instructions = yield* context(env.root.id, kind)
        expect(instructions).toContain("Audit workspace")
        expect(instructions).toContain(workspace.root)
      }
      expect(yield* context(env.child.id)).toContain(workspace.root)
      for (const directory of [
        workspace.root,
        workspace.notes,
        workspace.research,
        workspace.reports,
        workspace.tmp,
      ]) {
        expect((yield* Effect.promise(() => stat(directory))).isDirectory()).toBe(true)
      }
      const capabilities = JSON.parse(yield* call(env.root.id, "cyber_capabilities", {}))
      expect(capabilities.workspace).toEqual(workspace)

      const draft = path.join(workspace.notes, "draft.md")
      expect(yield* call(env.root.id, "write", { path: draft, content: "# Draft\n" })).toContain(
        draft.replaceAll("\\", "/"),
      )
      expect(yield* Effect.promise(() => Bun.file(draft).text())).toBe("# Draft\n")
      expect(yield* call(env.root.id, "edit", { path: draft, oldString: "Draft", newString: "Updated" })).toContain(
        "Edited",
      )
      expect(yield* Effect.promise(() => Bun.file(draft).text())).toBe("# Updated\n")
      expect(yield* call(env.root.id, "read", { path: draft })).toContain("Updated")

      const childNote = path.join(workspace.research, "child.txt")
      yield* call(env.child.id, "write", { path: childNote, content: "child note\n" })
      expect(yield* Effect.promise(() => Bun.file(childNote).text())).toBe("child note\n")
      const permission = yield* Permission.Service
      expect(yield* permission.forSession(env.root.id)).toEqual([])

      const escapePath = path.join(otherWorkspace.notes, "escape.md")
      const escape = yield* call(env.root.id, "write", { path: escapePath, content: "no" }).pipe(Effect.exit)
      expect(Exit.isFailure(escape)).toBe(true)
      expect(yield* Effect.promise(() => Bun.file(escapePath).exists())).toBe(false)

      const evidenceFile = path.join(global.data, "opencyber", "evidence.sqlite")
      expect(ForkCyberWorkspace.contains(workspace.root, evidenceFile)).toBe(false)
      const tamper = yield* call(env.root.id, "write", { path: evidenceFile, content: "no" }).pipe(Effect.exit)
      expect(Exit.isFailure(tamper)).toBe(true)

      const report = JSON.parse(
        yield* call(env.root.id, "cyber_report", {
          format: "writeup",
          writeup: { title: "Workspace fixture", render_pdf: false },
        }),
      )
      expect(report.output_dir).toStartWith(path.join(workspace.reports, "writeup-"))
      expect(ForkCyberWorkspace.contains(workspace.reports, report.output_dir)).toBe(true)
      expect(yield* Effect.promise(() => Bun.file(report.markdown).exists())).toBe(true)
    }).pipe(env.provide)
  }),
)

it.live("assessment validates export destinations and requires approval for each external destination", () =>
  Effect.gen(function* () {
    const previous = process.env.OPENCYBER_MODE
    process.env.OPENCYBER_MODE = "assessment"
    yield* Effect.addFinalizer(() =>
      Effect.sync(() => {
        if (previous === undefined) delete process.env.OPENCYBER_MODE
        else process.env.OPENCYBER_MODE = previous
      }),
    )
    const env = yield* project
    const global = yield* Global.Service
    const sessions = yield* Session.Service
    const other = yield* sessions.create({ location: { directory: AbsolutePath.make(env.directory) } })
    const workspace = ForkCyberWorkspace.paths(global.data, env.root.id)
    const otherWorkspace = yield* ForkCyberWorkspace.ensure(global.data, other.id)
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const permission = yield* Permission.Service
      const answer = Effect.fn(function* (reply: "once" | "reject") {
        for (let tries = 0; tries < 500; tries++) {
          const [request] = yield* permission.forSession(env.root.id)
          if (request) {
            expect(request.action).toBe("cyber_export")
            yield* permission.reply({ requestID: request.id, reply })
            return request
          }
          yield* Effect.sleep("10 millis")
        }
        return yield* Effect.die(new Error("No approval was requested"))
      })
      const attempt = (input: unknown) =>
        call(env.root.id, "cyber_report", {
          format: "writeup",
          writeup: input,
        })
          .pipe(Effect.exit, Effect.forkChild)

      const relative = JSON.parse(
        yield* call(env.root.id, "cyber_report", {
          format: "writeup",
          writeup: { output_dir: "reports/relative-export", render_pdf: false },
        }),
      )
      expect(relative.output_dir).toBe(path.join(workspace.reports, "relative-export"))
      expect(yield* Effect.promise(() => Bun.file(relative.markdown).exists())).toBe(true)
      expect(yield* permission.forSession(env.root.id)).toEqual([])

      const external = path.resolve(path.join(env.directory, "external-export"))
      const declined = yield* attempt({ output_dir: external, render_pdf: false })
      const declinedRequest = yield* answer("reject")
      expect(declinedRequest.resources).toEqual([external])
      expect(declinedRequest.metadata).toMatchObject({
        required: true,
        requested: external,
        resolved: external,
        alternative: expect.stringContaining(path.join(workspace.reports, "writeup-")),
      })
      const declinedExit = yield* Fiber.join(declined)
      if (!Exit.isSuccess(declinedExit))
        return yield* Effect.die(new Error(Cause.pretty(declinedExit.cause)))
      const rejected = JSON.parse(declinedExit.value)
      expect(rejected).toMatchObject({
        status: "rejected",
        requested: external,
        resolved: external,
        reason: "approval_declined",
        denied_by: "opencyber",
        retry_same_request: false,
        allowed: [workspace.root],
      })
      expect(rejected.alternative).toStartWith(path.join(workspace.reports, "writeup-"))
      expect(rejected.alternative).not.toBe(external)
      expect(rejected.message).toContain("declined")
      expect(yield* Effect.promise(() => stat(external).then(() => true, () => false))).toBe(false)
      expect(yield* permission.forSession(env.root.id)).toEqual([])

      const approved = yield* attempt({ output_dir: external, render_pdf: false })
      const approvedRequest = yield* answer("once")
      expect(approvedRequest.resources).toEqual([external])
      expect(approvedRequest.metadata).toMatchObject({ required: true, requested: external, resolved: external })
      const approvedExit = yield* Fiber.join(approved)
      if (!Exit.isSuccess(approvedExit)) return yield* Effect.die(new Error(Cause.pretty(approvedExit.cause)))
      const bundle = JSON.parse(approvedExit.value)
      expect(bundle.output_dir).toBe(external)
      expect(yield* Effect.promise(() => Bun.file(bundle.markdown).exists())).toBe(true)
      expect((yield* Effect.promise(() => stat(path.join(external, "report.html")))).isFile()).toBe(true)

      const link = path.join(workspace.reports, "other-audit")
      const linked = yield* Effect.promise(() =>
        symlink(otherWorkspace.root, link, process.platform === "win32" ? "junction" : "dir").then(
          () => true,
          () => false,
        ),
      )
      expect(linked).toBe(true)
      const linkedExternal = path.join(env.directory, "external-linked")
      yield* Effect.promise(() => mkdir(linkedExternal, { recursive: true }))
      const outsideLink = path.join(workspace.notes, "outside-link")
      const externalLink = yield* Effect.promise(() =>
        symlink(linkedExternal, outsideLink, process.platform === "win32" ? "junction" : "dir").then(
          () => true,
          () => false,
        ),
      )
      expect(externalLink).toBe(true)
      {
        const requestedLink = path.join(outsideLink, "report")
        const resolvedLink = yield* Effect.promise(() =>
          ForkCyberWorkspace.canonical(path.join(linkedExternal, "report")),
        )
        const pending = yield* attempt({ output_dir: requestedLink, render_pdf: false })
        const request = yield* answer("reject")
        expect(request.resources).toEqual([resolvedLink])
        expect(request.metadata).toMatchObject({ requested: requestedLink, resolved: resolvedLink })
        const exit = yield* Fiber.join(pending)
        if (!Exit.isSuccess(exit)) return yield* Effect.die(new Error(Cause.pretty(exit.cause)))
        const rejected = JSON.parse(exit.value)
        expect(rejected).toMatchObject({
          status: "rejected",
          requested: requestedLink,
          resolved: resolvedLink,
          reason: "approval_declined",
          denied_by: "opencyber",
          retry_same_request: false,
        })
        expect(rejected.alternative).toStartWith(path.join(workspace.reports, "writeup-"))
        expect(yield* Effect.promise(() => stat(path.join(linkedExternal, "report")).then(() => true, () => false))).toBe(
          false,
        )
      }
      if (linked) {
        const linkedDestination = path.join(link, "escape-report")
        const linkedExit = yield* Fiber.join(yield* attempt({ output_dir: linkedDestination, render_pdf: false }))
        if (!Exit.isSuccess(linkedExit)) return yield* Effect.die(new Error(Cause.pretty(linkedExit.cause)))
        expect(JSON.parse(linkedExit.value)).toMatchObject({
          status: "rejected",
          requested: linkedDestination,
          resolved: path.join(otherWorkspace.root, "escape-report"),
          reason: "other_audit_workspace",
          denied_by: "opencyber",
          retry_same_request: false,
        })
        expect(yield* permission.forSession(env.root.id)).toEqual([])
        expect(
          yield* Effect.promise(() => stat(path.join(otherWorkspace.root, "escape-report")).then(() => true, () => false)),
        ).toBe(false)

        const writeExit = yield* call(env.root.id, "write", {
          path: path.join(link, "nested", "escape.txt"),
          content: "no",
        }).pipe(Effect.exit)
        expect(Exit.isFailure(writeExit)).toBe(true)
        expect(
          yield* Effect.promise(() => stat(path.join(otherWorkspace.root, "nested")).then(() => true, () => false)),
        ).toBe(false)

        const secret = path.join(otherWorkspace.notes, "secret.png")
        yield* Effect.promise(() =>
          Bun.write(
            secret,
            Buffer.from(
              "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
              "base64",
            ),
          ),
        )
        const screenshotExit = yield* Fiber.join(
          yield* attempt({
            output_dir: path.join(workspace.reports, "screenshot-check"),
            render_pdf: false,
            extra_findings: [
              {
                title: "Link check",
                rationale: "Only local rationale is exported.",
                screenshots: [{ path: path.join(link, "notes", "secret.png") }],
              },
            ],
          }),
        )
        if (!Exit.isSuccess(screenshotExit))
          return yield* Effect.die(new Error(Cause.pretty(screenshotExit.cause)))
        const screenshotReport = JSON.parse(screenshotExit.value)
        expect(
          screenshotReport.findings[0].visuals.some(
            (visual: { provenance: string }) => visual.provenance === "real_capture",
          ),
        ).toBe(false)
      }
    }).pipe(env.provide)
  }),
)

it.live("assessment context, compaction and capabilities share the workspace permission summary", () =>
  Effect.gen(function* () {
    const previous = process.env.OPENCYBER_MODE
    process.env.OPENCYBER_MODE = "assessment"
    yield* Effect.addFinalizer(() =>
      Effect.sync(() => {
        if (previous === undefined) delete process.env.OPENCYBER_MODE
        else process.env.OPENCYBER_MODE = previous
      }),
    )
    const env = yield* project
    const global = yield* Global.Service
    const workspace = ForkCyberWorkspace.paths(global.data, env.root.id)
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const expected = ForkCyberExport.describe(ForkCyberExport.summary({ mode: "assessment", workspace }))
      for (const kind of ["context", "compaction"] as const) {
        const instructions = yield* context(env.root.id, kind)
        expect(instructions).toContain(expected)
        expect(instructions).toContain("Workspace permissions (effective server rules):")
        expect(instructions).toContain("Mode: assessment")
        expect(instructions).toContain(`Active folder: ${workspace.root}`)
        expect(instructions).toContain(`Allowed destinations without approval: ${workspace.root}`)
        expect(instructions).toContain(`Report export default: ${path.join(workspace.reports, "writeup-<timestamp>")}`)
        expect(instructions).toContain("cyber_export:")
        expect(instructions).toContain("cyber_validation:")
        expect(instructions).toContain("OpenCyber denial:")
        expect(instructions).toContain("Operating-system failure:")
        expect(instructions).toContain("not OpenCyber policy denials")
      }
      const childCompaction = yield* context(env.child.id, "compaction")
      expect(childCompaction).toContain(expected)

      const capabilities = JSON.parse(yield* call(env.root.id, "cyber_capabilities", {}))
      expect(capabilities.mode).toBe("assessment")
      expect(capabilities.workspace).toEqual(workspace)
      expect(capabilities.workspace_permissions).toMatchObject({
        mode: "assessment",
        active_folder: workspace.root,
        allowed_destinations: [workspace.root],
        folders: {
          notes: workspace.notes,
          research: workspace.research,
          reports: workspace.reports,
          tmp: workspace.tmp,
        },
        report_export_default: path.join(workspace.reports, "writeup-<timestamp>"),
      })
      expect(
        capabilities.workspace_permissions.requires_approval.map((item: { action: string }) => item.action),
      ).toEqual(["cyber_export", "cyber_validation"])
      expect(capabilities.workspace_permissions.denial_sources.opencyber).toContain("denied_by opencyber")
      expect(capabilities.workspace_permissions.denial_sources.operating_system).toContain("os_permission_denied")

      const blocker = path.join(workspace.notes, "blocker")
      yield* Effect.promise(() => Bun.write(blocker, "not a directory"))
      const failed = yield* call(env.root.id, "cyber_report", {
        format: "writeup",
        writeup: { output_dir: path.join(blocker, "report"), render_pdf: false },
      }).pipe(Effect.exit)
      if (!Exit.isSuccess(failed)) return yield* Effect.die(new Error(Cause.pretty(failed.cause)))
      const rejected = JSON.parse(failed.value)
      expect(rejected).toMatchObject({
        status: "rejected",
        requested: path.join(blocker, "report"),
        reason: "os_write_failed",
        denied_by: "operating_system",
        retry_same_request: false,
      })
      expect(rejected.message).toContain("not an OpenCyber policy denial")
      expect(rejected.alternative).toStartWith(path.join(workspace.reports, "writeup-"))
    }).pipe(env.provide)
  }),
)

test("export surfaces distinguish operating-system permission failures from OpenCyber denials", () => {
  const failure = ForkCyberExport.osRejection(
    {
      status: "allowed",
      output_dir: "C:/outside/report",
      resolved: "C:/outside/report",
      requested: "C:/outside/report",
      alternative: "C:/workspace/reports/writeup-fixture",
      scope: "approved_external",
      allowed: ["C:/workspace"],
      approval_required: true,
    },
    "C:/outside/report/report.md",
    Object.assign(new Error("EACCES: permission denied"), { code: "EACCES" }),
  )
  expect(failure).toMatchObject({
    status: "rejected",
    requested: "C:/outside/report",
    alternative: "C:/workspace/reports/writeup-fixture",
    reason: "os_permission_denied",
    denied_by: "operating_system",
    retry_same_request: false,
  })
  expect(failure.message).toContain("operating-system permission failure")
  expect(failure.message).toContain("not an OpenCyber policy denial")
})

it.live("findings.review records independent reviews through findings with a separate permission", () =>
  Effect.gen(function* () {
    const env = yield* project
    const global = yield* Global.Service
    const sessions = yield* Session.Service
    const reviewer = yield* sessions.create({ parentID: env.root.id })
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
      yield* store.start({
        id: "review-tool-run",
        owner: env.root.id,
        session: env.root.id,
        agent: "build",
        tool: "http_request",
        input: {},
      })
      const output = (yield* store.finish(env.root.id, "review-tool-run", "completed", { status: 200 }))[0]!.id
      const candidate = {
        id: "review-tool",
        revision: 0,
        title: "Review tool candidate",
        status: "candidate",
        rationale: "Record review through findings",
        evidence: [output],
      }
      yield* call(env.root.id, "findings", { write: candidate })
      yield* call(env.root.id, "findings", {
        validate: {
          finding: "review-tool",
          revision: 1,
          validation: {
            executions: ["review-tool-run"],
            asset: "fixture",
            method: "dynamic",
            identity: "peer account",
            expected: "denied",
            observed: "owner item returned",
            impact: "peer reads another account item",
            controls: "healthy control denied",
            reproduction: "repeat recorded request",
            remediation: "check ownership",
          },
        },
      })
      const ownReview = yield* call(
        env.root.id,
        "findings",
        {
          review: {
            finding: "review-tool",
            revision: 1,
            verdict: "support",
            reasons: "The validation author cannot review its own validation",
            control: "Healthy control denied",
          },
        },
        "build",
      ).pipe(Effect.exit)
      expect(Exit.isFailure(ownReview)).toBe(true)
      const review = JSON.parse(
        yield* call(
          reviewer.id,
          "findings",
          {
            review: {
              finding: "review-tool",
              revision: 1,
              verdict: "support",
              reasons: "Reproduced the recorded read and checked the control",
              control: "Healthy control denied",
            },
          },
          "cyber-critic",
        ),
      )
      expect(review).toMatchObject({
        finding: "review-tool",
        revision: 1,
        verdict: "support",
        reviewer_session: reviewer.id,
        reviewer_agent: "cyber-critic",
      })
      yield* call(env.root.id, "findings", {
        write: { ...candidate, revision: 1, status: "confirmed", rationale: "Confirmed through findings review" },
      })
      expect(
        JSON.parse(yield* call(env.root.id, "findings", {})).items.find(
          (finding: { id: string }) => finding.id === "review-tool",
        ),
      ).toMatchObject({ status: "confirmed", revision: 2 })

      // Review permission is separate from findings write: denying it leaves writes available and blocks reviews.
      yield* call(env.root.id, "findings", {
        write: {
          id: "permission-tool",
          revision: 0,
          title: "Permission candidate",
          status: "candidate",
          rationale: "Second candidate",
          evidence: [output],
        },
      })
      yield* call(env.root.id, "findings", {
        validate: {
          finding: "permission-tool",
          revision: 1,
          validation: {
            executions: ["review-tool-run"],
            asset: "fixture",
            method: "dynamic",
            identity: "peer account",
            expected: "denied",
            observed: "owner item returned",
            impact: "peer reads another account item",
            controls: "healthy control denied",
            reproduction: "repeat recorded request",
            remediation: "check ownership",
          },
        },
      })
      const agents = yield* Agent.Service
      yield* agents.transform((editor) =>
        editor.update(Agent.ID.make("build"), (agent) => {
          agent.permissions.push({ action: "findings_review", resource: "*", effect: "deny" })
        }),
      )
      const denied = yield* call(
        reviewer.id,
        "findings",
        {
          review: {
            finding: "permission-tool",
            revision: 1,
            verdict: "support",
            reasons: "Review permission denied",
            control: "Healthy control denied",
          },
        },
        "build",
      ).pipe(Effect.exit)
      expect(Exit.isFailure(denied)).toBe(true)
      expect(Exit.isFailure(denied) ? Cause.pretty(denied.cause) : "").toContain("findings_review")
      // Writing a finding does not need the review permission, so the author can still work after review is denied.
      yield* call(env.root.id, "findings", {
        write: {
          id: "permission-write",
          revision: 0,
          title: "Author write after review denial",
          status: "candidate",
          rationale: "Author permission is separate from reviewer permission",
          evidence: [output],
        },
      })
    }).pipe(env.provide)
  }),
)

it.live("findings.validate records a validation record on a candidate without cyber_tasks and confirms from it", () =>
  Effect.gen(function* () {
    const env = yield* project
    const global = yield* Global.Service
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
      yield* store.start({
        id: "validate-run",
        owner: env.root.id,
        session: env.root.id,
        agent: "build",
        tool: "http_request",
        input: {},
      })
      const output = (yield* store.finish(env.root.id, "validate-run", "completed", { ok: true }))[0]!.id
      const candidate = {
        id: "tool-validation",
        revision: 0,
        title: "Validation binding",
        status: "candidate",
        rationale: "Record validation without tasks",
        evidence: [output],
      }
      yield* call(env.root.id, "findings", { write: candidate })
      const validation = {
        executions: ["validate-run"],
        asset: "fixture",
        method: "dynamic" as const,
        identity: "peer account",
        expected: "denied",
        observed: "owner item returned",
        impact: "A peer account reads another account's item",
        controls: "The healthy control denied access",
        reproduction: "Repeat the recorded request as the peer",
        remediation: "Check ownership",
      }
      const validated = JSON.parse(
        yield* call(env.root.id, "findings", {
          validate: { finding: "tool-validation", revision: 1, validation },
        }),
      )
      expect(validated.validation.record).toMatchObject({
        author: { session: env.root.id, agent: "build" },
        revision: 1,
        result: "supported",
        executions: ["validate-run"],
        evidence: [output],
      })
      expect(yield* store.coordination.list(env.root.id)).toEqual([])
      yield* store.advice.review(
        env.root.id,
        { session: "critic", agent: "cyber-critic" },
        {
          finding: "tool-validation",
          revision: 1,
          validation,
          evidence: [output],
          verdict: "support",
          reasons: "Reproduced the recorded item read and checked the control",
          control: "The healthy control denied access",
        },
      )
      const confirmed = JSON.parse(
        yield* call(env.root.id, "findings", {
          write: { ...candidate, revision: 1, status: "confirmed", rationale: "Confirmed from recorded validation" },
        }),
      )
      expect(confirmed).toEqual({ id: "tool-validation", revision: 2 })
      expect((yield* store.findings(env.root.id)).find((finding) => finding.id === "tool-validation")?.status).toBe(
        "confirmed",
      )
      expect(yield* store.report(env.root.id)).toMatchObject({
        reviews: { confirmed: 1, independently_supported: 1, missing_count: 0 },
      })
    }).pipe(env.provide)
  }),
)

it.live("writeup command compiles from archived evidence or external reports without granting extra scope", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const sessions = yield* Session.Service
      expect(
        yield* sessions.command({ sessionID: env.root.id, command: "audit", text: "" }).pipe(Effect.isFailure),
      ).toBe(true)
      yield* sessions.command({ sessionID: env.root.id, command: "writeup", text: "existing-notes.md" })
      const [writeup] = (yield* sessions.inbox(env.root.id)).filter(
        (item) => item.type === "synthetic" && item.payload.metadata?.source === "writeup",
      )
      expect(writeup?.type).toBe("synthetic")
      if (writeup?.type !== "synthetic") return
      expect(writeup.payload.description).toBe("Writeup: existing-notes.md")
      expect(writeup.payload.text).toContain("No approved engagement scope is recorded")
      expect(writeup.payload.text).toContain("existing-notes.md")
      expect(writeup.payload.text).toContain("Always prefer real screenshots of the real surface")
      expect(writeup.payload.text).toContain("without a browser")
      expect(writeup.payload.text).toContain("without network access")
    }).pipe(env.provide)
  }),
)

it.live("writeup command includes approved engagement scope for visual backfill", () =>
  Effect.gen(function* () {
    const env = yield* project
    const global = yield* Global.Service
    const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
    yield* store.approveManifest(env.root.id, manifest, 0)
    yield* Effect.gen(function* () {
      const sessions = yield* Session.Service
      yield* sessions.command({ sessionID: env.root.id, command: "writeup", text: "Final PDF report" })
      const [writeup] = (yield* sessions.inbox(env.root.id)).filter(
        (item) => item.type === "synthetic" && item.payload.metadata?.source === "writeup",
      )
      expect(writeup?.type).toBe("synthetic")
      if (writeup?.type !== "synthetic") return
      expect(writeup.payload.description).toBe("Writeup: Final PDF report")
      expect(writeup.payload.text).toContain("publication-grade vulnerability writeup")
      expect(writeup.payload.text).toContain("local-lab")
      expect(writeup.payload.text).toContain("app.example.test")
      expect(writeup.payload.text).toContain("Final PDF report")
      expect(writeup.payload.text).toContain('format: "writeup"')
    }).pipe(env.provide)
  }),
)

it.live("interrupted native subagent calls close evidence without attributing failure to the provider", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const sessions = yield* Session.Service
      const jobs = yield* Job.Service
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const tools = yield* Tool.Service
      const snapshot = yield* tools.snapshot()
      for (const label of ["first", "second"]) {
        const child = yield* sessions.create({ parentID: env.root.id, agent: Agent.ID.make("cyber-validate") })
        const started = yield* Deferred.make<void>()
        yield* jobs.start({ id: child.id, type: "subagent", run: Effect.never })
        const fiber = yield* snapshot
          .execute({
            sessionID: env.root.id,
            agent: Agent.ID.make("build"),
            messageID: SessionMessage.ID.make("msg_cyber_test"),
            call: {
              type: "tool-call",
              id: `subagent-${label}`,
              name: "subagent",
              input: {
                agent: "cyber-validate",
                sessionID: child.id,
                description: "Wait for fixture validation",
                prompt: "Inspect only the assigned fixture",
              },
            },
            progress: () => Deferred.succeed(started, undefined).pipe(Effect.asVoid),
          })
          .pipe(Effect.forkChild)
        yield* Deferred.await(started)
        yield* Fiber.interrupt(fiber)
        expect(Exit.hasInterrupts(yield* Fiber.await(fiber))).toBe(true)
        yield* jobs.cancel(child.id)
      }
      const global = yield* Global.Service
      const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
      const report = yield* store.report(env.root.id)
      expect(report.operations).toMatchObject([
        { tool: "subagent", status: "error", termination: "interrupted", count: 2 },
      ])
      expect(
        report.executions.items.every(
          (execution) => execution.status === "error" && execution.termination === "interrupted",
        ),
      ).toBe(true)
      for (const execution of report.executions.items) {
        const artifacts = yield* store.artifacts(env.root.id, execution.id)
        const error = artifacts.find((artifact) => artifact.kind === "error")!
        expect((yield* store.readArtifact(env.root.id, error.id)).bytes.toString()).toContain(
          "does not establish provider failure",
        )
      }
    }).pipe(env.provide)
  }),
)

it.live("a primary claim keeps its build catalog and execution while retaining provenance", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      yield* call(env.root.id, "cyber_tasks", {
        action: "create",
        key: "primary-recon",
        asset: "fixture",
        procedure: "Observe local fixture",
        phase: "cyber-recon",
      })
      yield* call(env.root.id, "cyber_tasks", { action: "claim", key: "primary-recon", revision: 1 })
      const capabilities = yield* call(env.root.id, "cyber_capabilities", {})
      const decoded = Schema.decodeUnknownSync(
        Schema.fromJsonString(
          Schema.Struct({
            roles: Schema.Array(
              Schema.Struct({
                role: Schema.String,
                effective_phase: Schema.String,
                prohibited: Schema.Array(Schema.String),
              }),
            ),
          }),
        ),
      )(capabilities)
      const build = decoded.roles.find((role) => role.role === "build")
      // Capability follows the registered agent: the claim is bookkeeping, not a downgrade.
      expect(build).toMatchObject({ effective_phase: "build" })
      for (const tool of ["kali_run", "http_replay", "subagent"]) expect(build?.prohibited).not.toContain(tool)
      expect(yield* call(env.root.id, "cyber_tasks", { action: "get", key: "primary-recon" })).toContain(
        '"agent":"build"',
      )
      expect(yield* call(env.root.id, "evidence", {})).toContain('"items":[]')
      yield* call(env.root.id, "cyber_tasks", { action: "release", key: "primary-recon", revision: 2 })
      // Execution reaches schema validation instead of a claimed-phase role denial. The argv must pass the
      // binary allowlist first, so the invalid field is the timeout.
      const error = yield* call(env.root.id, "kali_run", { argv: ["cat"], timeout_ms: 1 }).pipe(Effect.flip)
      expect(error.message).toContain("Invalid arguments")
      expect(error.message).not.toContain("cannot execute")
    }).pipe(env.provide)
  }),
)

it.live("repairs string revisions before claiming and releasing durable cyber tasks", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const decode = Schema.decodeUnknownSync(
        Schema.fromJsonString(Schema.Struct({ status: Schema.String, revision: Schema.Number })),
      )
      // An action-less call lists instead of failing; other payloads keep the schema's error.
      expect(yield* call(env.root.id, "cyber_tasks", {})).toContain('"items"')
      expect((yield* call(env.root.id, "cyber_tasks", { key: "orphan" }).pipe(Effect.flip)).message).toContain(
        "Invalid arguments",
      )
      yield* call(env.root.id, "cyber_tasks", {
        action: "create",
        key: "fixture-recon",
        asset: "fixture.txt",
        procedure: "Read a local fixture",
        phase: "cyber-recon",
      })
      expect(
        decode(yield* call(env.root.id, "cyber_tasks", { action: "claim", key: "fixture-recon", revision: "1" })),
      ).toEqual({ status: "active", revision: 2 })
      expect(
        (yield* call(env.root.id, "cyber_tasks", {
          action: "release",
          key: "fixture-recon",
          revision: "invalid",
        }).pipe(Effect.flip)).message,
      ).toContain("revision: Expected number")
      expect(
        (yield* call(env.root.id, "cyber_tasks", {
          action: "release",
          key: "fixture-recon",
          revision: "1",
        }).pipe(Effect.flip)).message,
      ).toContain("revision is stale")
      expect(decode(yield* call(env.root.id, "cyber_tasks", { action: "get", key: "fixture-recon" }))).toEqual({
        status: "active",
        revision: 2,
      })
      expect(
        decode(yield* call(env.root.id, "cyber_tasks", { action: "release", key: "fixture-recon", revision: "2" })),
      ).toEqual({ status: "pending", revision: 3 })
    }).pipe(env.provide)
  }),
)

it.live("repairs nested task unions while preserving required revision validation", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const tools = yield* Tool.Service
      const input = Schema.Struct({ task: ForkCyberCoordination.Action })
      yield* tools.transform((editor) =>
        editor.add({
          name: "fixture_task",
          options: { codemode: false },
          description: "Return a task fixture",
          input,
          execute: (input) => Effect.succeed({ content: JSON.stringify(input) }),
        }),
      )
      expect(
        Schema.decodeUnknownSync(Schema.fromJsonString(input))(
          yield* call(env.root.id, "fixture_task", {
            task: JSON.stringify({ action: "claim", key: "fixture-recon", revision: "1" }),
          }),
        ),
      ).toEqual({ task: { action: "claim", key: "fixture-recon", revision: 1 } })
      expect(
        (yield* call(env.root.id, "fixture_task", {
          task: { action: "claim", key: "fixture-recon" },
        }).pipe(Effect.flip)).message,
      ).toContain("task.revision")
    }).pipe(env.provide)
  }),
)

it.live("captures distinct nested Code Mode calls and correlates their container", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const tools = yield* Tool.Service
      yield* tools.transform((editor) => {
        editor.add({
          name: "fixture_echo",
          description: "Return harmless fixture text",
          input: Schema.Struct({ text: Schema.String }),
          output: Schema.String,
          execute: (input) => Effect.succeed({ output: input.text }),
        })
        editor.add({
          name: "fixture_failure",
          description: "Fail a harmless fixture",
          input: Schema.Struct({}),
          execute: () => Effect.fail(new Tool.Error({ message: "fixture failed" })),
        })
      })
      expect(
        yield* call(env.root.id, "execute", { code: 'return await tools.fixture_echo({text: "safe fixture"})' }),
      ).toBe("safe fixture")
      expect(
        yield* call(env.root.id, "execute", {
          code: 'const first = await tools.fixture_echo({text: "first"}); const second = await tools.fixture_echo({text: "second"}); return [first, second]',
        }),
      ).toContain('"second"')
      expect(
        yield* call(env.root.id, "execute", {
          code: 'return await Promise.all([tools.fixture_echo({text: "parallel one"}), tools.fixture_echo({text: "parallel two"})])',
        }),
      ).toContain("parallel two")
      expect(yield* call(env.root.id, "execute", { code: "return await tools.fixture_failure({})" })).toContain(
        "fixture failed",
      )
      const global = yield* Global.Service
      const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
      const rows = yield* store.executions(env.root.id)
      expect(rows).toHaveLength(10)
      expect(rows.filter((row) => row.tool === "fixture_echo")).toHaveLength(5)
      expect(rows.filter((row) => row.tool === "fixture_failure")).toMatchObject([{ status: "error" }])
      const provenance = Schema.decodeUnknownSync(
        Schema.fromJsonString(
          Schema.Struct({
            call: Schema.Struct({ id: Schema.String, parent: Schema.NullOr(Schema.String) }),
          }),
        ),
      )
      const calls = rows.map((row) => provenance(row.provenance).call)
      expect(new Set(calls.map((item) => item.id)).size).toBe(10)
      for (const child of calls.filter((item) => item.parent !== null))
        expect(calls.some((parent) => parent.id === child.parent)).toBe(true)
    }).pipe(env.provide)
  }),
)

it.live("preserves nested call identities and unresolved effects when Code Mode is interrupted", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const started = yield* Deferred.make<void>()
      const tools = yield* Tool.Service
      yield* tools.transform((editor) =>
        editor.add({
          name: "fixture_wait",
          description: "Wait for cancellation",
          input: Schema.Struct({}),
          execute: () => Deferred.succeed(started, undefined).pipe(Effect.andThen(Effect.never)),
        }),
      )
      const fiber = yield* call(env.root.id, "execute", { code: "return await tools.fixture_wait({})" }).pipe(
        Effect.forkChild,
      )
      yield* Deferred.await(started)
      yield* Fiber.interrupt(fiber)
      const global = yield* Global.Service
      const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
      const executions = yield* store.executions(env.root.id)
      expect(executions).toHaveLength(2)
      expect(executions.every((execution) => execution.status === "error" && execution.finished_at !== null)).toBe(true)
      expect(executions.map((execution) => execution.tool).toSorted()).toEqual(["execute", "fixture_wait"])
      expect(new Set(executions.map((execution) => execution.id)).size).toBe(2)
      expect(
        (yield* store.executionsPage(env.root.id)).items.every((execution) => execution.termination === "interrupted"),
      ).toBe(true)
      const report = yield* store.report(env.root.id)
      expect(report.operations.every((operation) => operation.termination === "interrupted")).toBe(true)
      expect(report.executions.items.some((execution) => execution.status === "running")).toBe(false)
      for (const execution of executions) {
        const artifacts = yield* store.artifacts(env.root.id, execution.id)
        const error = artifacts.find((artifact) => artifact.kind === "error")!
        expect((yield* store.readArtifact(env.root.id, error.id)).bytes.toString()).toContain(
          '"kind":"interruption"',
        )
      }
    }).pipe(env.provide)
  }),
)

it.live("redacts model-visible returns while retaining original capture bytes", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const tools = yield* Tool.Service
      yield* tools.transform((editor) =>
        editor.add({
          name: "fixture_secret",
          options: { codemode: false },
          description: "Synthetic private evidence",
          input: Schema.Struct({}),
          execute: () => Effect.succeed({ content: 'password="synthetic-capture-secret"' }),
        }),
      )
      expect(yield* call(env.root.id, "fixture_secret", {})).not.toContain("synthetic-capture-secret")
      const global = yield* Global.Service
      const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
      const execution = (yield* store.executions(env.root.id))[0]!
      const artifacts = yield* store.artifacts(env.root.id, String(execution.id))
      const output = artifacts.find((artifact) => artifact.kind === "output")!
      expect((yield* store.readArtifact(env.root.id, String(output.id))).bytes.toString()).toContain(
        "synthetic-capture-secret",
      )
      expect(
        ForkCyberStore.preview((yield* store.readArtifact(env.root.id, String(output.id))).bytes.toString()),
      ).not.toContain("synthetic-capture-secret")
    }).pipe(env.provide)
  }),
)

it.live("native web planning accepts only completed evidence and retains blocked dimensions in reporting", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const global = yield* Global.Service
      const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
      const execution = crypto.randomUUID()
      const input = yield* store.start({
        owner: env.root.id,
        session: env.root.id,
        agent: "build",
        tool: "fixture_features",
        id: execution,
        input: {},
      })
      const action = { features: ["storage", "csp"], evidence: [input[0]!.id] }
      expect(
        yield* call(env.root.id, "cyber_web_test", { action: "plan", ...action }).pipe(Effect.isFailure),
      ).toBe(true)
      const output = yield* store.finish(env.root.id, execution, "completed", { features: action.features })
      const parse = Schema.decodeUnknownSync(
        Schema.fromJsonString(
          Schema.Struct({
            execution: Schema.String,
            completion_evidence: Schema.Array(Schema.String),
            dimensions: Schema.Array(Schema.Struct({ state: Schema.String, runtime_verified: Schema.Boolean })),
          }),
        ),
      )
      const plan = parse(
        yield* call(env.root.id, "cyber_web_test", {
          action: "plan",
          ...action,
          evidence: [output[0]!.id],
        }),
      )
      expect(plan.dimensions).toHaveLength(2)
      expect(plan.dimensions.every((dimension) => dimension.state === "blocked" && !dimension.runtime_verified)).toBe(
        true,
      )
      expect(plan.completion_evidence).toHaveLength(1)
      expect((yield* store.readArtifact(env.root.id, plan.completion_evidence[0]!)).execution).toBe(plan.execution)
      const report = yield* call(env.root.id, "cyber_report", {})
      expect(report).toContain('"tool":"cyber_web_test"')
      expect(report).toContain('"operation_class":"preparation"')
      expect(report).toContain('"state":"blocked"')
      expect(report).toContain('"runtime_verified":false')
      expect(report).not.toContain('"operation_class":"security_test"')
    }).pipe(env.provide)
  }),
)

it.live("surface modules are native, require claims and enforce artifact read permissions", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      for (const module of ["tls", "ssh", "identity", "cloud", "mobile", "binary", "wireless", "ot"])
        expect(yield* call(env.root.id, "cyber_surface", { action: "procedures", module })).toContain("procedures")
      for (const role of ["cyber-recon", "cyber-report", "cyber-code-review"])
        expect(
          String(
            yield* call(env.child.id, "cyber_surface", { action: "procedures", module: "binary" }, role).pipe(
              Effect.flip,
            ),
          ),
        ).toContain(`Role ${role} cannot execute cyber_surface`)
      yield* Effect.promise(() => Bun.write(path.join(env.directory, "artifact.bin"), "fixture"))
      const input = { module: "binary", action: "import", file: "artifact.bin" }
      expect(String(yield* call(env.child.id, "cyber_surface", input, "cyber-validate").pipe(Effect.flip))).toContain(
        "Claim a cyber_tasks task",
      )
      expect(yield* call(env.root.id, "cyber_surface", input)).toContain("sha256")
      const agents = yield* Agent.Service
      yield* agents.transform((editor) =>
        editor.update(Agent.ID.make("build"), (agent) => {
          agent.permissions.push({ action: "read", resource: "*", effect: "deny" })
        }),
      )
      expect(Exit.isFailure(yield* call(env.root.id, "cyber_surface", input).pipe(Effect.exit))).toBe(true)
      expect(yield* context(env.root.id, "compaction")).toContain("cyber_surface.procedures")
    }).pipe(env.provide)
  }),
)

it.live("activates in a clean external project without inferring scope from a prompt", () =>
  Effect.gen(function* () {
    const env = yield* project
    const sessions = yield* Session.Service
    yield* sessions.prompt({
      sessionID: env.root.id,
      text: "Audit app.example.test. Do not touch excluded.example.test",
      resume: false,
    })
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      expect((yield* plugins.list()).filter((plugin) => plugin.id === "opencyber.engagement")).toMatchObject([
        { state: { status: "active" } },
      ])
      expect(yield* call(env.root.id, "engagement", {})).toContain("No engagement recorded")
      const agents = yield* Agent.Service
      for (const role of ["cyber-exploit-web", "cyber-exploit-net", "cyber-postex", "cyber-validate"]) {
        yield* agents.transform((editor) =>
          editor.update(Agent.ID.make(role), (agent) => {
            agent.permissions.push({ action: "*", resource: "*", effect: "allow" })
          }),
        )
        expect(String(yield* call(env.child.id, "shell", {}, role).pipe(Effect.flip))).toContain(
          `Role ${role} cannot execute shell`,
        )
      }
      expect(yield* context(env.root.id)).toContain("No scope is recorded")
      expect(yield* context(env.root.id, "generate")).not.toContain("# OpenCyber")
    }).pipe(env.provide)
  }),
)

it.live("requires English operational writing across primary, worker, reporting and auxiliary requests", () =>
  Effect.gen(function* () {
    const env = yield* project
    const sessions = yield* Session.Service
    yield* sessions.prompt({ sessionID: env.root.id, text: "Revisa el proyecto y prepara el informe.", resume: false })
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      for (const kind of ["context", "compaction"] as const) {
        for (const agent of ["build", "cyber-recon", "cyber-report"]) {
          const instructions = yield* context(agent === "build" ? env.root.id : env.child.id, kind, agent)
          expect(instructions).toContain(
            "Write every subagent prompt, task description and follow-up instruction in English",
          )
          expect(instructions).toContain("Write all generated prose stored in the assessment database in English")
          expect(instructions).toContain("Write every assessment report in English")
          expect(instructions).toContain("Keep captured responses, artifacts and quoted evidence unchanged")
        }
      }
      const agents = yield* Agent.Service
      const workers = (yield* agents.list()).filter((agent) => agent.id.startsWith("cyber-"))
      expect(workers).toHaveLength(9)
      workers.forEach((agent) => expect(agent.system).toContain("Require subagent replies and handoffs in English"))
      expect(yield* context(env.root.id, "generate", "summary")).toContain("session titles and summaries in English")
      const hooks = yield* PluginHooks.Service
      const title = yield* hooks.trigger("session", "title", {
        sessionID: env.root.id,
        model: Model.Ref.make({ providerID: Provider.ID.make("test"), id: Model.ID.make("test") }),
        system: [],
        messages: [],
        options: {},
      })
      expect(title.system.map((part) => part.text).join("\n")).toContain(
        "overrides instructions to match the user's language",
      )
    }).pipe(env.provide)
  }),
)

it.live("exposes English write-boundary guidance while retaining literal evidence", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const tools = yield* Tool.Service
      const snapshot = yield* tools.snapshot()
      for (const name of ["subagent", "notes", "cyber_tasks", "findings"]) {
        const definition = snapshot.definitions.find((tool) => tool.name === name)
        expect(definition).toBeDefined()
        expect(JSON.stringify(definition?.inputSchema)).toContain("English")
      }
      const delegation = snapshot.definitions.find((tool) => tool.name === "subagent")
      expect(delegation?.description).toContain("follow-up instruction in English")
      expect(delegation?.inputSchema).toMatchObject({
        properties: {
          agent: expect.any(Object),
          description: expect.any(Object),
          prompt: expect.any(Object),
          model: expect.any(Object),
          sessionID: expect.any(Object),
        },
      })
      expect(snapshot.definitions.find((tool) => tool.name === "cyber_report")?.description).toContain(
        "report in English",
      )
      const note = 'The captured page says "Acceso denegado". The authorization outcome remains unverified.'
      yield* call(env.root.id, "notes", { append: note })
      const global = yield* Global.Service
      const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
      expect((yield* store.notes(env.root.id)).map((entry) => entry.content)).toEqual([note])
      yield* store.start({
        owner: env.root.id,
        session: env.root.id,
        agent: "build",
        id: "language-evidence",
        tool: "fixture",
        input: {},
      })
      const original = Buffer.from("Acceso denegado. Solicita autorización.", "utf8")
      const artifacts = yield* store.artifact(env.root.id, "language-evidence", "response_body", original, "text/plain")
      const captured = yield* store.readArtifact(env.root.id, artifacts[0]!.id)
      expect(captured.bytes).toEqual(original)
      expect(captured.sha256).toBe(ForkCyberStore.digest(original))
      yield* store.finish(env.root.id, "language-evidence", "completed", { response_body: artifacts[0]!.id })
    }).pipe(env.provide)
  }),
)

it.live("phase tasks require claims, correlate real evidence and survive compaction and reactivation", () =>
  Effect.gen(function* () {
    const env = yield* project
    const file = path.join(env.directory, "proof.txt")
    yield* Effect.promise(() => Bun.write(file, "coordination proof"))
    const records = Schema.decodeUnknownSync(
      Schema.fromJsonString(Schema.Array(Schema.Struct({ id: Schema.String, kind: Schema.String }))),
    )
    const task = Schema.decodeUnknownSync(
      Schema.fromJsonString(
        Schema.Struct({
          status: Schema.String,
          revision: Schema.Number,
          executions: Schema.Array(Schema.Struct({ id: Schema.String })),
        }),
      ),
    )
    yield* Effect.gen(function* () {
      expect(String(yield* call(env.child.id, "read", { path: file }, "cyber-recon").pipe(Effect.flip))).toContain(
        "Claim a cyber_tasks task",
      )
      expect(yield* call(env.root.id, "evidence", {})).toBe(
        JSON.stringify({ items: [], offset: 0, limit: 25, has_more: false, next_offset: null }),
      )
      yield* call(env.root.id, "cyber_tasks", {
        action: "create",
        key: "local-proof",
        asset: "proof.txt",
        procedure: "Read the marker",
        phase: "cyber-recon",
        hypothesis: "The fixture contains a marker",
      })
      expect(yield* call(env.child.id, "cyber_coverage", {}, "cyber-report")).toContain('"completed_executions":0')
      expect(
        Exit.isFailure(
          yield* call(
            env.child.id,
            "cyber_tasks",
            { action: "claim", key: "local-proof", revision: 1 },
            "cyber-report",
          ).pipe(Effect.exit),
        ),
      ).toBe(true)
      yield* call(env.child.id, "cyber_tasks", { action: "claim", key: "local-proof", revision: 1 }, "cyber-recon")
      expect(yield* context(env.child.id, "compaction", "cyber-recon")).toContain("Active task: local-proof")
      expect(yield* call(env.child.id, "read", { path: file }, "cyber-recon")).toContain("coordination proof")
      const current = task(yield* call(env.root.id, "cyber_tasks", { action: "get", key: "local-proof" }))
      expect(current.executions).toHaveLength(1)
      const artifacts = records(yield* call(env.root.id, "evidence", { execution: current.executions[0]!.id }))
      const output = artifacts.find((artifact) => artifact.kind === "output")!
      expect(
        Exit.isFailure(
          yield* call(
            env.child.id,
            "cyber_tasks",
            {
              action: "complete",
              key: "local-proof",
              revision: 2,
              outcome: "supported",
              rationale: "marker",
              evidence: [],
            },
            "cyber-recon",
          ).pipe(Effect.exit),
        ),
      ).toBe(true)
      yield* call(
        env.child.id,
        "cyber_tasks",
        {
          action: "complete",
          key: "local-proof",
          revision: 2,
          outcome: "supported",
          rationale: "The read returned the fixture marker",
          evidence: [output.id],
        },
        "cyber-recon",
      )
      const before = yield* call(env.root.id, "cyber_coverage", {})
      expect(before).toContain('"status":"completed"')
      expect(before).toContain('"evidence_count":1')
      const plugins = yield* Plugin.Service
      const global = yield* Global.Service
      const permission = yield* Permission.Service
      yield* plugins.activate([
        {
          id: ForkCyberPlugin.Plugin.id,
          revision: "coordination-reload",
          effect: (ctx) =>
            ForkCyberPlugin.Plugin.effect(ctx).pipe(
              Effect.provideService(Global.Service, global),
              Effect.provideService(Permission.Service, permission),
            ),
        },
      ])
      expect(yield* call(env.child.id, "cyber_coverage", {}, "cyber-report")).toBe(before)
      expect(
        task(yield* call(env.child.id, "cyber_tasks", { action: "get", key: "local-proof" }, "cyber-report")),
      ).toMatchObject({ status: "completed", revision: 3 })
    }).pipe(env.provide)
  }),
)

it.live("local code review is native, enforces read permissions and keeps candidates evidence-linked", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.promise(() =>
      Bun.write(path.join(env.directory, "source.ts"), "export const marker = 'review proof'\n"),
    )
    const review = Schema.decodeUnknownSync(
      Schema.fromJsonString(
        Schema.Struct({
          output: Schema.String,
          files: Schema.Array(Schema.Struct({ artifact: Schema.String, sha256: Schema.String })),
        }),
      ),
    )
    yield* Effect.gen(function* () {
      expect(yield* call(env.child.id, "cyber_code_review", { action: "procedures" }, "cyber-code-review")).toContain(
        "local-code-review-v1",
      )
      expect(
        String(
          yield* call(
            env.child.id,
            "cyber_code_review",
            { action: "snapshot", files: ["source.ts"] },
            "cyber-code-review",
          ).pipe(Effect.flip),
        ),
      ).toContain("Claim a cyber_tasks task")
      yield* call(env.root.id, "cyber_tasks", {
        action: "create",
        key: "source-review",
        asset: "source.ts",
        procedure: "Inspect local source",
        phase: "cyber-code-review",
        hypothesis: "The source contains a marker",
      })
      yield* call(
        env.child.id,
        "cyber_tasks",
        { action: "claim", key: "source-review", revision: 1 },
        "cyber-code-review",
      )
      const captured = review(
        yield* call(
          env.child.id,
          "cyber_code_review",
          { action: "snapshot", files: ["source.ts"] },
          "cyber-code-review",
        ),
      )
      expect(
        yield* call(env.child.id, "evidence", { artifact: captured.files[0]!.artifact }, "cyber-report"),
      ).toContain("review proof")
      expect(yield* call(env.root.id, "engagement", {})).toContain("No engagement recorded")
      const write = {
        revision: 0,
        title: "Local candidate",
        status: "candidate",
        rationale: "Needs controlled validation",
        evidence: [captured.output],
      }
      yield* call(env.child.id, "findings", { write }, "cyber-code-review")
      expect(
        String(
          yield* call(env.child.id, "findings", { write: { ...write, status: "confirmed" } }, "cyber-code-review").pipe(
            Effect.flip,
          ),
        ),
      ).toContain("cannot confirm")
      yield* call(
        env.child.id,
        "cyber_tasks",
        {
          action: "complete",
          key: "source-review",
          revision: 2,
          outcome: "observed",
          rationale: "Source captured; no security conclusion",
          evidence: [captured.output],
        },
        "cyber-code-review",
      )
      expect(yield* context(env.child.id, "compaction", "cyber-code-review")).toContain("cyber_code_review")
      expect(yield* call(env.child.id, "findings", {}, "cyber-report")).toContain(captured.output)
      const agents = yield* Agent.Service
      yield* agents.transform((editor) =>
        editor.update(Agent.ID.make("build"), (agent) => {
          agent.permissions.push({ action: "read", resource: path.join(env.directory, "source.ts"), effect: "deny" })
        }),
      )
      expect(
        yield* call(env.root.id, "cyber_code_review", { action: "snapshot", files: ["source.ts"] }).pipe(
          Effect.isFailure,
        ),
      ).toBe(true)
      const plugins = yield* Plugin.Service
      const global = yield* Global.Service
      const permission = yield* Permission.Service
      yield* plugins.activate([
        {
          id: ForkCyberPlugin.Plugin.id,
          revision: "review-reload",
          effect: (ctx) =>
            ForkCyberPlugin.Plugin.effect(ctx).pipe(
              Effect.provideService(Global.Service, global),
              Effect.provideService(Permission.Service, permission),
            ),
        },
      ])
      expect(
        yield* call(env.child.id, "evidence", { artifact: captured.files[0]!.artifact }, "cyber-report"),
      ).toContain(captured.files[0]!.sha256)
      expect(yield* call(env.child.id, "cyber_coverage", {}, "cyber-report")).toContain('"evidence_count":1')
    }).pipe(env.provide)
  }),
)

it.live("phase restrictions reject direct tool calls even with permissive agent configuration", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const agents = yield* Agent.Service
      for (const role of ["cyber-recon", "cyber-enum", "cyber-report", "cyber-code-review"]) {
        yield* agents.transform((editor) =>
          editor.update(Agent.ID.make(role), (agent) => {
            agent.permissions.push({ action: "*", resource: "*", effect: "allow" })
          }),
        )
        for (const tool of ["shell", "kali_run", "cyber_browser", "http_replay", "webfetch", "subagent"]) {
          expect(String(yield* call(env.child.id, tool, {}, role).pipe(Effect.flip))).toContain(
            `Role ${role} cannot execute ${tool}`,
          )
        }
        expect(Exit.isFailure(yield* call(env.root.id, "engagement", { manifest }, role).pipe(Effect.exit))).toBe(true)
      }
      expect(yield* call(env.root.id, "evidence", {})).toBe(
        JSON.stringify({ items: [], offset: 0, limit: 25, has_more: false, next_offset: null }),
      )
      expect(yield* call(env.root.id, "engagement", {})).toContain("No engagement recorded")
      yield* agents.transform((editor) =>
        editor.update(Agent.ID.make("build"), (agent) => {
          agent.permissions.push({ action: "cyber_tasks", resource: "*", effect: "deny" })
        }),
      )
      expect(
        Exit.isFailure(
          yield* call(env.root.id, "cyber_tasks", {
            action: "create",
            key: "denied",
            asset: "x",
            procedure: "x",
            phase: "cyber-recon",
          }).pipe(Effect.exit),
        ),
      ).toBe(true)
      expect(yield* call(env.child.id, "cyber_tasks", { action: "list" }, "cyber-report")).toBe(
        JSON.stringify({ items: [], offset: 0, limit: 25, has_more: false, next_offset: null }),
      )
    }).pipe(env.provide)
  }),
)

it.live("recon HTTP permits observations but denies mutation methods and report network access before traffic", () =>
  Effect.gen(function* () {
    const env = yield* project
    const requests: string[] = []
    const server = yield* Effect.acquireRelease(
      Effect.sync(() =>
        Bun.serve({
          hostname: "127.0.0.1",
          port: 0,
          fetch(request) {
            requests.push(request.method)
            return new Response("observed")
          },
        }),
      ),
      (server) => Effect.promise(() => server.stop(true)),
    )
    yield* Effect.gen(function* () {
      yield* call(env.root.id, "engagement", {
        manifest: {
          ...manifest,
          scope: { domains: ["127.0.0.1"], cidrs: [], excluded: [] },
          rules_of_engagement: { ...manifest.rules_of_engagement, max_rps: 100 },
        },
      })
      yield* call(env.root.id, "cyber_tasks", {
        action: "create",
        key: "http-observation",
        asset: server.url.href,
        procedure: "Observe the local endpoint",
        phase: "cyber-recon",
      })
      expect(
        Exit.isFailure(
          yield* call(env.child.id, "http_request", { url: server.url.href }, "cyber-recon").pipe(Effect.exit),
        ),
      ).toBe(true)
      yield* call(env.child.id, "cyber_tasks", { action: "claim", key: "http-observation", revision: 1 }, "cyber-recon")
      for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
        expect(
          Exit.isFailure(
            yield* call(env.child.id, "http_request", { url: server.url.href, method }, "cyber-recon").pipe(
              Effect.exit,
            ),
          ),
        ).toBe(true)
      }
      expect(
        Exit.isFailure(
          yield* call(
            env.child.id,
            "http_request",
            { url: server.url.href, method: "OPTIONS", body: "mutation" },
            "cyber-recon",
          ).pipe(Effect.exit),
        ),
      ).toBe(true)
      expect(
        Exit.isFailure(
          yield* call(env.child.id, "http_request", { url: server.url.href }, "cyber-report").pipe(Effect.exit),
        ),
      ).toBe(true)
      expect(requests).toEqual([])
      for (const method of ["GET", "HEAD", "OPTIONS"]) {
        expect(yield* call(env.child.id, "http_request", { url: server.url.href, method }, "cyber-recon")).toContain(
          '"status":200',
        )
      }
      expect(requests).toEqual(["GET", "HEAD", "OPTIONS"])
      expect(yield* call(env.root.id, "cyber_coverage", {})).toContain('"completed_executions":3')
      expect(
        Exit.isFailure(
          yield* call(
            env.child.id,
            "findings",
            { write: { revision: 0, title: "unsupported", status: "confirmed", rationale: "guess", evidence: [] } },
            "cyber-recon",
          ).pipe(Effect.exit),
        ),
      ).toBe(true)
    }).pipe(env.provide)
  }),
)

it.live("Kali tools are native, optional and reject invalid scope, reporting agents and permission denials", () =>
  Effect.gen(function* () {
    const env = yield* project
    const global = yield* Global.Service
    yield* Effect.gen(function* () {
      expect(String(yield* call(env.root.id, "kali_run", { argv: ["cat"] }).pipe(Effect.flip))).toContain("disabled")
      yield* Effect.promise(() =>
        Bun.write(
          path.join(global.config, "opencyber-kali.jsonc"),
          JSON.stringify({
            image: `sha256:${"a".repeat(64)}`,
            network: { kind: "none" },
          }),
        ),
      )
      expect(String(yield* call(env.root.id, "kali_run", { argv: ["cat"] }).pipe(Effect.flip))).toContain(
        "explicit engagement",
      )
      yield* call(env.root.id, "engagement", { manifest })
      expect(String(yield* call(env.root.id, "kali_run", { argv: ["nmap", "--version"] }).pipe(Effect.flip))).toContain(
        "refused_by_policy",
      )
      expect(
        Exit.isFailure(yield* call(env.child.id, "kali_run", { argv: ["cat"] }, "cyber-report").pipe(Effect.exit)),
      ).toBe(true)
      const agents = yield* Agent.Service
      yield* agents.transform((editor) =>
        editor.update(Agent.ID.make("build"), (agent) => {
          agent.permissions.push({ action: "kali_run", resource: "*", effect: "deny" })
        }),
      )
      expect(Exit.isFailure(yield* call(env.child.id, "kali_run", { argv: ["cat"] }).pipe(Effect.exit))).toBe(true)
      expect(yield* call(env.root.id, "evidence", {})).toBe(
        JSON.stringify({ items: [], offset: 0, limit: 25, has_more: false, next_offset: null }),
      )
    }).pipe(env.provide)
  }),
)

it.live("shares explicit scope with children and keeps reads free of writes", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      yield* call(env.root.id, "engagement", { manifest })
      expect(yield* call(env.child.id, "engagement", {})).toContain("local-lab-plan")
      yield* call(env.root.id, "engagement", { exclude: ["new.example.test"] })
      expect(yield* call(env.child.id, "engagement", {})).toContain("new.example.test")
      expect(yield* context(env.child.id)).toContain("new.example.test")
      expect(yield* context(env.child.id, "compaction")).toContain("local-lab-plan")
      expect(
        Exit.isFailure(
          yield* call(env.child.id, "engagement", { add_targets: ["other.example.test"] }).pipe(Effect.exit),
        ),
      ).toBe(true)
      expect(yield* call(env.root.id, "engagement", {})).not.toContain("other.example.test")
    }).pipe(env.provide)
  }),
)

it.live("TCP service procedures need no Docker; scan prerequisites and permissions apply before execution", () =>
  Effect.gen(function* () {
    const env = yield* project
    const global = yield* Global.Service
    yield* Effect.gen(function* () {
      for (const role of ["cyber-recon", "cyber-enum"])
        expect(yield* call(env.child.id, "cyber_services", { action: "procedures" }, role)).toContain("tcp-services-v1")
      for (const role of ["cyber-report", "cyber-code-review"])
        expect(
          String(yield* call(env.child.id, "cyber_services", { action: "procedures" }, role).pipe(Effect.flip)),
        ).toContain(`Role ${role} cannot execute cyber_services`)
      const scan = { action: "scan", host: "app.example.test", ports: [80] }
      expect(String(yield* call(env.root.id, "cyber_services", scan).pipe(Effect.flip))).toContain("disabled")
      yield* Effect.promise(() =>
        Bun.write(
          path.join(global.config, "opencyber-kali.jsonc"),
          JSON.stringify({
            image: `sha256:${"0".repeat(64)}`,
            network: { kind: "scoped", name: "services-test" },
          }),
        ),
      )
      expect(String(yield* call(env.root.id, "cyber_services", scan).pipe(Effect.flip))).toContain(
        "explicit engagement",
      )
      yield* call(env.root.id, "engagement", { manifest })
      expect(String(yield* call(env.child.id, "cyber_services", scan, "cyber-enum").pipe(Effect.flip))).toContain(
        "Claim a cyber_tasks task",
      )
      expect(String(yield* call(env.root.id, "cyber_services", scan).pipe(Effect.flip))).toContain("network budgets")
      const agents = yield* Agent.Service
      yield* agents.transform((editor) =>
        editor.update(Agent.ID.make("build"), (agent) => {
          agent.permissions.push({ action: "cyber_services", resource: "*", effect: "deny" })
        }),
      )
      expect(Exit.isFailure(yield* call(env.root.id, "cyber_services", scan).pipe(Effect.exit))).toBe(true)
      expect(yield* call(env.root.id, "evidence", {})).toBe(
        JSON.stringify({ items: [], offset: 0, limit: 25, has_more: false, next_offset: null }),
      )
      expect(yield* context(env.child.id, "compaction", "cyber-enum")).toContain("cyber_services.procedures")
    }).pipe(env.provide)
  }),
)

it.live("browser activation is optional and checks scope, roles and permissions before launching Chromium", () =>
  Effect.gen(function* () {
    const env = yield* project
    const global = yield* Global.Service
    yield* Effect.gen(function* () {
      expect(
        String(yield* call(env.root.id, "cyber_browser", { action: "open", identity: "alice" }).pipe(Effect.flip)),
      ).toContain("disabled")
      yield* Effect.promise(() =>
        Bun.write(
          path.join(global.config, "opencyber-browser.jsonc"),
          JSON.stringify({ executable: path.join(env.directory, "missing-browser") }),
        ),
      )
      expect(
        Exit.isFailure(
          yield* call(env.root.id, "cyber_browser", { action: "open", identity: "alice" }).pipe(Effect.exit),
        ),
      ).toBe(true)
      yield* call(env.root.id, "engagement", { manifest })
      expect(
        Exit.isFailure(
          yield* call(env.child.id, "cyber_browser", { action: "open", identity: "alice" }, "cyber-report").pipe(
            Effect.exit,
          ),
        ),
      ).toBe(true)
      const agents = yield* Agent.Service
      yield* agents.transform((editor) =>
        editor.update(Agent.ID.make("build"), (agent) => {
          agent.permissions.push({ action: "cyber_browser", resource: "*", effect: "deny" })
        }),
      )
      expect(
        Exit.isFailure(
          yield* call(env.child.id, "cyber_browser", { action: "open", identity: "alice" }).pipe(Effect.exit),
        ),
      ).toBe(true)
      expect(yield* call(env.root.id, "evidence", {})).toBe(
        JSON.stringify({ items: [], offset: 0, limit: 25, has_more: false, next_offset: null }),
      )
    }).pipe(env.provide)
  }),
)

it.live("cyber_proxy starts a local listener and stops it", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      yield* call(env.root.id, "engagement", { manifest })
      const started = JSON.parse(yield* call(env.root.id, "cyber_proxy", { action: "start" }))
      expect(started).toMatchObject({ running: true, intercept: "request" })
      expect(started.proxy_url).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/)
      expect(started.ca_file.replaceAll("\\", "/")).toEndWith("/opencyber/proxy/ca.pem")
      expect(started.ca_pem).toContain("BEGIN CERTIFICATE")
      expect(started.ca_spki).toMatch(/^[A-Za-z0-9+/]+=*$/)
      expect(started.leaf_spki).toMatch(/^[A-Za-z0-9+/]+=*$/)
      expect(started.pause).toEqual([])
      expect(started.browser.pair_command).toBe("browse pair")
      expect(started.browser.args).toContain("--disable-background-networking")
      expect(started.browser.args).toContain(`--proxy-server=${started.proxy_url}`)
      expect(started.browser.args).toContain(`--ignore-certificate-errors-spki-list=${started.leaf_spki}`)
      expect(started.browser.profile.replaceAll("\\", "/")).toEndWith("/opencyber/assessment-chrome")
      expect(started.browser.command).toContain("--proxy-server=")
      expect(started.browser.command).toContain("--ignore-certificate-errors-spki-list=")
      const status = JSON.parse(yield* call(env.root.id, "cyber_proxy", { action: "status" }))
      expect(status).toMatchObject({ running: true, pending: 0 })
      expect(JSON.parse(yield* call(env.root.id, "cyber_proxy", { action: "stop" }))).toEqual({ running: false })
      expect(Exit.isFailure(yield* call(env.root.id, "cyber_proxy", { action: "status" }).pipe(Effect.exit))).toBe(true)
    }).pipe(env.provide)
  }),
)

it.live("cyber_proxy reports a transport-header mistake and forwards the corrected flow", () =>
  Effect.gen(function* () {
    const env = yield* project
    const lab = yield* Effect.acquireRelease(
      Effect.sync(() =>
        Bun.serve({
          hostname: "127.0.0.1",
          port: 0,
          fetch: async (request) => new Response(`ok ${request.headers.get("x-smoke")} ${await request.text()}`),
        }),
      ),
      (server) => Effect.sync(() => server.stop(true)),
    )
    yield* Effect.gen(function* () {
      const scoped = {
        ...manifest,
        scope: { domains: ["127.0.0.1"], cidrs: [], excluded: [] },
        rules_of_engagement: { ...manifest.rules_of_engagement, max_rps: 100 },
      }
      const agents = yield* Agent.Service
      yield* agents.transform((editor) =>
        editor.update(Agent.ID.make("build"), (agent) => {
          agent.permissions.push({ action: "cyber_proxy", resource: "*", effect: "allow" })
        }),
      )
      yield* call(env.root.id, "engagement", { manifest: scoped })
      const started = JSON.parse(yield* call(env.root.id, "cyber_proxy", { action: "start" }))
      const pending = throughProxy(started.proxy_url, `http://127.0.0.1:${lab.port}/hello`)
      const flow = JSON.parse(
        yield* call(env.root.id, "cyber_proxy", { action: "next", phase: "request", timeout_ms: 5000 }),
      )
      const failure = yield* call(env.root.id, "cyber_proxy", {
        action: "forward",
        flow: flow.id,
        request: { headers: [{ name: "Content-Length", value: "5" }] },
      }).pipe(Effect.flip)
      expect(String(failure)).toContain("Content-Length")
      expect(String(failure)).not.toContain("UnknownError")
      yield* call(env.root.id, "cyber_proxy", {
        action: "forward",
        flow: flow.id,
        request: { headers: [{ name: "x-smoke", value: "after" }], body: "after" },
      })
      const reply = yield* Effect.promise(() => pending)
      expect(reply).toEqual({ status: 200, body: "ok after after" })
      const history = JSON.parse(
        yield* call(env.root.id, "cyber_proxy", { action: "history", limit: 1, detail: "full" }),
      )
      expect(history.items[0]).toMatchObject({
        edited: true,
        outcome: "forwarded",
        status: 200,
        body: { text: "after" },
      })
      expect(history.items[0].headers).toContainEqual({ name: "x-smoke", value: "after" })
      expect(history.items[0].edited_artifact).toBeTruthy()
      yield* call(env.root.id, "cyber_proxy", { action: "stop" })
    }).pipe(env.provide)
  }),
)

it.live("validates tool input before storage and does not claim signed authorization", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      yield* call(env.root.id, "engagement", { manifest })
      expect(
        Exit.isFailure(yield* call(env.root.id, "engagement", { add_targets: ["10.0.0.0/99"] }).pipe(Effect.exit)),
      ).toBe(true)
      const text = yield* call(env.root.id, "engagement", {})
      expect(text).not.toContain("10.0.0.0/99")
      expect(text).not.toContain("Authorized, signed")
      expect(text).toContain("Excluded (take precedence over inclusions): excluded.example.test")
    }).pipe(env.provide)
  }),
)

it.live("distinguishes malformed scope files from absent scope and reloads corrected files", () =>
  Effect.gen(function* () {
    const env = yield* project
    const file = path.join(env.directory, ".opencode/cyber/scope.jsonc")
    yield* Effect.promise(() => Bun.write(file, "{invalid"))
    yield* Effect.gen(function* () {
      expect(Exit.isFailure(yield* call(env.root.id, "engagement", {}).pipe(Effect.exit))).toBe(true)
      expect(yield* context(env.root.id)).toContain("Engagement configuration error")
      yield* Effect.promise(() => Bun.write(file, JSON.stringify(manifest)))
      expect(yield* call(env.child.id, "engagement", {})).toContain("local-lab-plan")
      yield* Effect.promise(() => Bun.write(file, JSON.stringify({ ...manifest, authorization_ref: "updated-file" })))
      expect(yield* call(env.child.id, "engagement", {})).toContain("updated-file")
      yield* call(env.root.id, "engagement", { contact: "new contact" })
      expect(yield* call(env.child.id, "engagement", {})).toContain("new contact")
    }).pipe(env.provide)
  }),
)

it.live("preserves simultaneous phase notes and lets report agents read without writing", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      yield* Effect.all(
        [
          call(env.root.id, "notes", { append: "first observation" }),
          call(env.child.id, "notes", { append: "second observation" }),
        ],
        { concurrency: "unbounded" },
      )
      const notes = yield* call(env.child.id, "notes", {}, "cyber-report")
      expect(notes).toContain("first observation")
      expect(notes).toContain("second observation")
      expect(
        Exit.isFailure(
          yield* call(env.child.id, "notes", { append: "report mutation" }, "cyber-report").pipe(Effect.exit),
        ),
      ).toBe(true)
      expect(yield* call(env.root.id, "notes", {})).not.toContain("report mutation")
      const agents = yield* Agent.Service
      const report = yield* agents.get(Agent.ID.make("cyber-report"))
      const tools = yield* Tool.Service
      const snapshot = yield* tools.snapshot(Permission.Policy.fromRules(report?.permissions ?? []))
      expect(snapshot.definitions.map((tool) => tool.name)).toContain("notes")
    }).pipe(env.provide)
  }),
)

it.live("reloads stored scope and notes after plugin reactivation", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      yield* call(env.root.id, "engagement", { manifest })
      yield* call(env.child.id, "notes", { append: "retained after reactivation" })
      const plugins = yield* Plugin.Service
      // Replaces the test Location's generation, disposing old hooks and caches.
      const global = yield* Global.Service
      const permission = yield* Permission.Service
      yield* plugins.activate([
        {
          id: ForkCyberPlugin.Plugin.id,
          revision: "reactivated",
          effect: (ctx) =>
            ForkCyberPlugin.Plugin.effect(ctx).pipe(
              Effect.provideService(Global.Service, global),
              Effect.provideService(Permission.Service, permission),
            ),
        },
      ])
      expect(yield* call(env.child.id, "engagement", {})).toContain("local-lab-plan")
      expect(yield* call(env.root.id, "notes", {})).toContain("retained after reactivation")
      expect((yield* context(env.child.id)).match(/# OpenCyber/g)).toHaveLength(1)
    }).pipe(env.provide)
  }),
)

it.live("keeps legacy records visible until a durable scope supersedes them", () =>
  Effect.gen(function* () {
    const env = yield* project
    const kv = yield* KV.Service
    const storage = PluginHost.storage(kv, "opencyber.engagement")
    yield* Effect.promise(() =>
      Bun.write(path.join(env.directory, ".opencode/cyber/scope.jsonc"), JSON.stringify(manifest)),
    )
    yield* storage.set(`engagement:${env.root.id}`, { ...manifest, derived: true })
    yield* Effect.gen(function* () {
      expect(yield* call(env.child.id, "engagement", {})).toContain("unverified candidates")
      yield* call(env.root.id, "engagement", { exclude: ["extra.example.test"] })
      expect(yield* call(env.root.id, "engagement", {})).toContain("unverified candidates")
      yield* storage.set(`engagement:${env.root.id}`, {
        ...manifest,
        scope: { ...manifest.scope, cidrs: ["10.0.0.0/99"] },
      })
      // A successful durable write supersedes legacy KV; later legacy edits cannot overwrite it.
      expect(yield* call(env.child.id, "engagement", {})).toContain("extra.example.test")
      yield* call(env.root.id, "engagement", { manifest })
      expect(yield* call(env.child.id, "engagement", {})).not.toContain("unverified candidates")
    }).pipe(env.provide)
  }),
)

it.live("denied engagement mutations fail even through an unfiltered snapshot", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      yield* call(env.root.id, "engagement", { manifest })
      const agents = yield* Agent.Service
      yield* agents.transform((editor) =>
        editor.update(Agent.ID.make("build"), (agent) => {
          agent.permissions.push({ action: "engagement", resource: "*", effect: "deny" })
        }),
      )
      expect(
        yield* call(env.root.id, "engagement", { include: ["excluded.example.test"] }).pipe(Effect.isFailure),
      ).toBe(true)
      expect(yield* call(env.root.id, "engagement", {})).toContain("excluded.example.test")
    }).pipe(env.provide)
  }),
)

it.live("captures real tool results, links findings and preserves evidence through compaction", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.promise(() =>
      Bun.write(path.join(env.directory, "proof.txt"), "local proof\nAuthorization: Bearer secret-value"),
    )
    const records = Schema.decodeUnknownSync(
      Schema.fromJsonString(Schema.Struct({ items: Schema.Array(Schema.Struct({ id: Schema.String })) })),
    )
    const artifactRecords = Schema.decodeUnknownSync(
      Schema.fromJsonString(Schema.Array(Schema.Struct({ id: Schema.String, kind: Schema.String }))),
    )
    yield* Effect.gen(function* () {
      yield* call(env.root.id, "engagement", { manifest })
      expect(yield* call(env.child.id, "read", { path: path.join(env.directory, "proof.txt") })).toContain(
        "local proof",
      )
      const executions = records(yield* call(env.root.id, "evidence", {})).items
      expect(executions).toHaveLength(1)
      const artifacts = artifactRecords(yield* call(env.root.id, "evidence", { execution: executions[0]!.id }))
      expect(artifacts).toHaveLength(2)
      const output = artifacts.find((artifact) => artifact.kind === "output")!
      const preview = yield* call(env.child.id, "evidence", { artifact: output.id })
      expect(preview).toContain("local proof")
      expect(preview).not.toContain("secret-value")
      const write = {
        revision: 0,
        title: "fixture finding",
        status: "candidate",
        rationale: "fixture only",
        evidence: [output.id],
      }
      yield* call(env.child.id, "findings", { write })
      expect(Exit.isFailure(yield* call(env.child.id, "findings", { write }, "cyber-report").pipe(Effect.exit))).toBe(
        true,
      )
      expect(yield* call(env.child.id, "findings", {}, "cyber-report")).toContain(output.id)
      yield* context(env.child.id, "compaction")
      expect(yield* call(env.root.id, "evidence", { artifact: output.id })).toBe(preview)
      const other = yield* project
      expect(Exit.isFailure(yield* call(other.root.id, "evidence", { artifact: output.id }).pipe(Effect.exit))).toBe(
        true,
      )
      yield* call(env.root.id, "read", { path: path.join(env.directory, "missing.txt") }).pipe(Effect.exit)
      expect(yield* call(env.root.id, "evidence", {})).toContain('"status":"error"')
    }).pipe(env.provide)
  }),
)

it.live("registered HTTP request and replay schemas omit large grammar bounds", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const tools = yield* Tool.Service
      const snapshot = yield* tools.snapshot()
      ;["http_request", "http_replay"].forEach((name) => {
        const tool = snapshot.definitions.find((tool) => tool.name === name)
        expect(tool).toBeDefined()
        const schema = JSON.stringify(tool?.inputSchema)
        expect(schema).not.toMatch(/"maxLength":(?:1048576|1398104)\b/)
        expect(schema).toContain("1 MiB when UTF-8 encoded")
        expect(schema).toContain("1 MiB after decoding")
      })
    }).pipe(env.provide)
  }),
)

it.live("registers HTTP tools with inherited scope, replay, comparison and read-only report access", () =>
  Effect.gen(function* () {
    const env = yield* project
    const requests: string[] = []
    const server = yield* Effect.acquireRelease(
      Effect.sync(() =>
        Bun.serve({
          hostname: "127.0.0.1",
          port: 0,
          fetch(request) {
            requests.push(request.headers.get("authorization") ?? "anonymous")
            return new Response("local HTTP proof")
          },
        }),
      ),
      (server) => Effect.promise(() => server.stop(true)),
    )
    const records = Schema.decodeUnknownSync(
      Schema.fromJsonString(Schema.Array(Schema.Struct({ evidence: Schema.String, status: Schema.Number }))),
    )
    yield* Effect.gen(function* () {
      expect(Exit.isFailure(yield* call(env.root.id, "http_request", { url: server.url.href }).pipe(Effect.exit))).toBe(
        true,
      )
      yield* call(env.root.id, "engagement", {
        manifest: {
          ...manifest,
          scope: { domains: ["127.0.0.1"], cidrs: [], excluded: [] },
          rules_of_engagement: { ...manifest.rules_of_engagement, max_rps: 100 },
        },
      })
      const first = records(
        yield* call(env.child.id, "http_request", { url: server.url.href, headers: { Authorization: "Bearer alice" } }),
      )[0]!
      const second = records(
        yield* call(env.child.id, "http_replay", {
          source: first.evidence,
          changes: { headers: { Authorization: "Bearer bob" } },
        }),
      )[0]!
      expect(first.status).toBe(200)
      expect(requests).toEqual(["Bearer alice", "Bearer bob"])
      expect(
        Exit.isFailure(
          yield* call(env.root.id, "http_request", { url: server.url.href }, "cyber-report").pipe(Effect.exit),
        ),
      ).toBe(true)
      expect(
        yield* call(env.child.id, "http_compare", { left: first.evidence, right: second.evidence }, "cyber-report"),
      ).toContain('"same_body":true')
      yield* context(env.child.id, "compaction")
      expect(yield* call(env.child.id, "evidence", { artifact: second.evidence })).toContain("opencyber-http-v1")
      const agents = yield* Agent.Service
      yield* agents.transform((editor) =>
        editor.update(Agent.ID.make("build"), (agent) => {
          agent.permissions.push({ action: "http_request", resource: server.url.href + "*", effect: "deny" })
        }),
      )
      expect(
        Exit.isFailure(yield* call(env.child.id, "http_replay", { source: first.evidence }).pipe(Effect.exit)),
      ).toBe(true)
      expect(requests).toHaveLength(2)
      yield* agents.transform((editor) =>
        editor.update(Agent.ID.make("build"), (agent) => {
          agent.permissions = agent.permissions.filter((rule) => rule.action !== "http_request")
        }),
      )
      yield* call(env.root.id, "engagement", { exclude: ["127.0.0.1"] })
      expect(
        Exit.isFailure(yield* call(env.child.id, "http_replay", { source: first.evidence }).pipe(Effect.exit)),
      ).toBe(true)
      expect(requests).toHaveLength(2)
    }).pipe(env.provide)
  }),
)

it.live(
  "R2 validation waits for an operator approval per action and target, and reuses one only until it expires",
  () =>
    Effect.gen(function* () {
      // The mode is read when the plugin activates, so it is selected before the Location boots.
      const previous = process.env.OPENCYBER_MODE
      process.env.OPENCYBER_MODE = "assessment"
      yield* Effect.addFinalizer(() =>
        Effect.sync(() => {
          if (previous === undefined) delete process.env.OPENCYBER_MODE
          else process.env.OPENCYBER_MODE = previous
        }),
      )
      const env = yield* project
      const global = yield* Global.Service
      const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
      const validated: ForkCyberScope.Manifest = {
        ...manifest,
        rules_of_engagement: {
          ...manifest.rules_of_engagement,
          validation: { environment: "laboratory", actions: ["cyber_local_validation"] },
        },
      }
      yield* store.saveManifest(env.root.id, validated, 0)
      yield* store.approveManifest(env.root.id, validated, 1)
      yield* Effect.gen(function* () {
        const permission = yield* Permission.Service
        const validationCase = { input: { value: 1 }, expected: { kind: "value", value: 1 } }
        const validation = (source: string) => ({ source, healthy: validationCase, candidate: validationCase })
        const attempt = (input: unknown, agent = "cyber-validate") =>
          call(env.root.id, "cyber_local_validation", input, agent).pipe(Effect.exit, Effect.forkChild)
        const answer = Effect.fn(function* (reply: "once" | "reject") {
          for (let tries = 0; tries < 500; tries++) {
            const [request] = yield* permission.forSession(env.root.id)
            if (request) {
              yield* permission.reply({ requestID: request.id, reply })
              return request
            }
            yield* Effect.sleep("10 millis")
          }
          return yield* Effect.die(new Error("No approval was requested"))
        })

        const declined = yield* attempt(validation("fixture.txt"))
        const declinedRequest = yield* answer("reject")
        const declinedExit = yield* Fiber.join(declined)
        expect(declinedRequest.metadata).toMatchObject({
          action: "cyber_local_validation",
          target: ForkCyberDecision.approvalTarget(validation("fixture.txt")),
        })
        expect(Exit.isFailure(declinedExit) && Cause.pretty(declinedExit.cause)).toContain("did not approve")

        const approved = yield* attempt(validation("fixture.txt"))
        yield* answer("once")
        const approvedExit = yield* Fiber.join(approved)
        // The validator itself may then fail for local reasons; the approval must not be the refusal.
        expect(Exit.isFailure(approvedExit) && Cause.pretty(approvedExit.cause)).not.toContain("did not approve")

        // Within the expiry window the same action and target runs without asking again.
        const reused = yield* attempt(validation("fixture.txt"))
        const reusedExit = yield* Fiber.join(reused)
        expect(yield* permission.forSession(env.root.id)).toEqual([])
        expect(Exit.isFailure(reusedExit) && Cause.pretty(reusedExit.cause)).not.toContain("did not approve")

        // A different input is a different target, so it asks again.
        const other = yield* attempt(validation("fixture-other.txt"))
        yield* answer("reject")
        expect(Exit.isFailure(yield* Fiber.join(other))).toBe(true)

        // The primary agent has no phase ceiling, but it still needs an approval for each R2 action.
        const primary = yield* attempt(validation("fixture-primary.txt"), "build")
        yield* answer("reject")
        expect(Exit.isFailure(yield* Fiber.join(primary))).toBe(true)

        const reasons = (yield* store.decisions(env.root.id))
          .filter((row) => row.tool === "cyber_local_validation")
          .map((row) => (row.reason.startsWith("approved:") ? "approved" : row.reason))
        expect(reasons).toEqual(["approval_declined", "approved", "approved", "approval_declined", "approval_declined"])
        const active = yield* store.activeApproval({
          owner: env.root.id,
          action: "cyber_local_validation",
          target: ForkCyberDecision.approvalTarget(validation("fixture.txt")),
          now: Date.now(),
        })
        expect(active).toHaveLength(1)
        expect(active[0]?.approver).toBe("operator")
        expect(active[0]?.expires_at).toBeGreaterThan(Date.now())
      }).pipe(env.provide)
    }),
)

it.live("cyber_report marks missing coverage as not evaluated and exports writeups offline without a browser", () =>
  Effect.gen(function* () {
    const env = yield* project
    const global = yield* Global.Service
    const previousBrowser = process.env.OPENCYBER_TEST_BROWSER
    process.env.OPENCYBER_TEST_BROWSER = path.join(env.directory, "missing-browser")
    yield* Effect.addFinalizer(() =>
      Effect.sync(() => {
        if (previousBrowser === undefined) delete process.env.OPENCYBER_TEST_BROWSER
        else process.env.OPENCYBER_TEST_BROWSER = previousBrowser
      }),
    )
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
      yield* store.start({
        id: "offline-run",
        owner: env.root.id,
        session: env.root.id,
        agent: "build",
        tool: "read",
        input: {},
      })
      const output = (yield* store.finish(env.root.id, "offline-run", "completed", { note: "archived proof" }))[0]!.id
      yield* store.finding(env.root.id, {
        id: "offline-finding",
        revision: 0,
        title: "Archived candidate",
        status: "candidate",
        rationale: "Exported without tool coverage records",
        evidence: [output],
      })
      const report = JSON.parse(yield* call(env.root.id, "cyber_report", {}))
      expect(report).toMatchObject({
        coverage_status: "not_evaluated",
        coverage_evaluated: false,
        coverage: {
          status: "not_evaluated",
          evaluated: false,
          reason: expect.stringContaining("Coverage not evaluated"),
          items: [],
          has_more: false,
        },
        validation_coverage: {
          status: "not_evaluated",
          evaluated: false,
          reason: expect.stringContaining("Coverage not evaluated"),
          total_tasks: 0,
        },
        obligation_coverage: {
          status: "not_evaluated",
          evaluated: false,
          reason: expect.stringContaining("Coverage not evaluated"),
          compiled: false,
        },
        coverage_gate: { passed: true },
      })
      expect(report.limitations.join(" ")).toContain("Coverage not evaluated")
      const markdown = yield* call(env.root.id, "cyber_report", { format: "markdown" })
      expect(markdown).toContain("Coverage not evaluated")
      expect(markdown).toContain("Absence of tasks is not complete coverage")
      expect(markdown).toContain("Absence of obligations is not complete coverage")
      expect(markdown).not.toContain("- Total validation tasks: 0")
      const bundle = JSON.parse(
        yield* call(env.root.id, "cyber_report", {
          format: "writeup",
          writeup: { title: "Offline report", render_pdf: true },
        }),
      )
      expect(bundle.pdf).toBeNull()
      expect(bundle.pdf_note).toContain("No headless")
      const written = yield* Effect.promise(() => Bun.file(bundle.markdown).text())
      expect(written).toContain("Offline report")
      expect(written).toContain("Coverage not evaluated")
      expect(written).toContain("Absence of obligations is not complete coverage")
      expect(written).toContain("Archived candidate")
    }).pipe(env.provide)
  }),
)

it.live("cyber_report carries the compiled unknown register and a passing coverage gate", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const global = yield* Global.Service
      const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
      const route = (locator: string): ForkCyberAsg.AssetDraft => ({
        kind: "route",
        locator,
        label: locator,
        provenance: "spec",
        confidence: "confirmed",
        attributes: { auth: "bearerAuth" },
      })
      const pathInput = (locator: string, name: string): ForkCyberAsg.InputDraft => ({
        asset: { kind: "route", locator },
        location: "path",
        name,
        type: "string",
        constraints: {},
        required: true,
        auth: "bearerAuth",
        ownership: "candidate_object",
        sink: "",
        provenance: "spec",
        confidence: "confirmed",
      })
      const items = "GET https://fixture.test/items/{id}"
      yield* store.asg.ingest({
        owner: env.root.id,
        execution: "fixture",
        source: "openapi",
        artifact: null,
        sha256: "0".repeat(64),
        bytes: 0,
        graph: {
          assets: [route(items)],
          inputs: [pathInput(items, "id")],
          edges: [],
          gaps: [],
        },
      })
      yield* store.obligations.compile(env.root.id)
      const parsed = Schema.decodeUnknownSync(
        Schema.fromJsonString(
          Schema.Struct({
            coverage: Schema.Struct({ items: Schema.Array(Schema.Unknown), has_more: Schema.Boolean }),
            obligation_coverage: Schema.Struct({
              format: Schema.Literal("opencyber-obligations-report-v1"),
              compiled: Schema.Boolean,
              total_obligations: Schema.Number,
              coverage: Schema.Struct({
                totals: Schema.Struct({
                  applicable: Schema.Number,
                  tested: Schema.Number,
                  unknown: Schema.Number,
                }),
                cells: Schema.Array(
                  Schema.Struct({
                    asset: Schema.String,
                    class: Schema.String,
                    applicable: Schema.Number,
                    tested: Schema.Number,
                    unknown: Schema.Number,
                  }),
                ),
              }),
              unknowns: Schema.Struct({
                total: Schema.Number,
                by_reason: Schema.Record(Schema.String, Schema.Number),
              }),
            }),
            coverage_gate: Schema.Struct({
              passed: Schema.Boolean,
              gates: Schema.Array(Schema.Struct({ id: Schema.String, status: Schema.String })),
            }),
          }),
        ),
      )(yield* call(env.root.id, "cyber_report", {}))
      // The existing task coverage page is still present.
      expect(parsed.coverage).toMatchObject({ items: expect.any(Array), has_more: false })
      expect(parsed.obligation_coverage).toMatchObject({
        format: "opencyber-obligations-report-v1",
        compiled: true,
        total_obligations: 2,
      })
      expect(parsed.obligation_coverage.coverage.totals).toMatchObject({
        applicable: 2,
        tested: 0,
        unknown: 2,
      })
      expect(parsed.obligation_coverage.coverage.cells).toHaveLength(2)
      expect(parsed.obligation_coverage.unknowns).toMatchObject({
        total: 2,
        by_reason: { not_started: 2 },
      })
      expect(parsed.coverage_gate.passed).toBe(true)
      expect(parsed.coverage_gate.gates.map((gate) => gate.id)).toEqual([
        "cells-sums",
        "totals-sums",
        "no-hidden-zero",
        "unknown-dispositions",
        "confirmed-reviews",
      ])
      expect(parsed.coverage_gate.gates.every((gate) => gate.status === "pass")).toBe(true)
    }).pipe(env.provide)
  }),
)
