import { expect, setDefaultTimeout, test } from "bun:test"
import { DateTime, Effect, Schema } from "effect"
import path from "node:path"
import { Agent } from "@opencode/core/agent"
import { Bus } from "@opencode/core/bus"
import { Database } from "@opencode/core/database/database"
import { AppNodeBuilder } from "@opencode/core/effect/app-node-builder"
import { Watcher } from "@opencode/core/filesystem/watcher"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { ForkCyberToolNames } from "@opencode/core/fork-cyber/tool-names"
import { Job } from "@opencode/core/job"
import { KV } from "@opencode/core/kv"
import { LocationServiceMap } from "@opencode/core/location-service-map"
import { Permission } from "@opencode/core/permission"
import { PermissionPolicy } from "@opencode/core/permission/policy"
import { Plugin } from "@opencode/core/plugin"
import { AbsolutePath } from "@opencode/core/schema"
import { Session } from "@opencode/core/session"
import { SessionEvent } from "@opencode/core/session/event"
import { SessionExecution } from "@opencode/core/session/execution"
import { SessionMessageTable } from "@opencode/core/session/sql"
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

const final = new Set([
  "capabilities",
  "compare",
  "engagement",
  "evidence",
  "findings",
  "notes",
  "proxy",
  "replay",
  "report",
  "request",
  "sequence",
])

test("historical names resolve only when the replacement is registered and show both names", () => {
  expect(ForkCyberToolNames.canonical("http_request", new Set(["http_request"]))).toBe("http_request")
  expect(ForkCyberToolNames.canonical("http_request", final)).toBe("request")
  expect(ForkCyberToolNames.canonical("unrelated", final)).toBe("unrelated")
  expect(ForkCyberToolNames.present("http_request", final)).toEqual({ tool: "request", legacy_tool: "http_request" })
  expect(ForkCyberToolNames.present("request", final)).toEqual({ tool: "request" })
  expect(ForkCyberToolNames.storedNames("request", final)).toEqual(["request", "http_request"])
  expect(ForkCyberToolNames.storedNames("http_request", final)).toEqual(["request", "http_request"])
  expect(ForkCyberToolNames.storedNames("http_request", new Set(["http_request"]))).toEqual(["http_request"])
  expect(ForkCyberToolNames.equivalent("http_request")).toBe("request")
  expect(ForkCyberToolNames.equivalent("cyber_proxy.probe")).toBe("cyber_proxy.probe")
})

test("stored manifests resolve historical action names on read", () => {
  const manifest = {
    engagement: "legacy-manifest",
    rules_of_engagement: {
      max_rps: 2,
      validation: { environment: "laboratory", actions: ["http_request", "cyber_proxy.forward"] },
      credentials: [{ label: "reader", actions: ["http_request"] }],
    },
  }
  expect(ForkCyberToolNames.manifest(manifest, final)).toEqual({
    engagement: "legacy-manifest",
    rules_of_engagement: {
      max_rps: 2,
      validation: { environment: "laboratory", actions: ["request", "proxy.forward"] },
      credentials: [{ label: "reader", actions: ["request"] }],
    },
  })
  expect(ForkCyberToolNames.manifest(manifest, new Set(["http_request", "cyber_proxy"]))).toEqual(manifest)
  expect(ForkCyberToolNames.action("cyber_proxy.forward", final)).toBe("proxy.forward")
  expect(ForkCyberToolNames.action("http_request", final)).toBe("request")
  expect(ForkCyberToolNames.action("cyber_local_validation", final)).toBe("cyber_local_validation")
})

test("legacy permission rules keep restrictions attached and never widen access", () => {
  const allowAll = { action: "*", resource: "*", effect: "allow" as const }
  const legacyDeny = { action: "http_request", resource: "https://app.example.test/*", effect: "deny" as const }
  const exact = ForkCyberToolNames.permissionRules([allowAll, legacyDeny])
  expect(exact.warnings).toEqual([])
  expect(exact.rules).toContainEqual({ ...legacyDeny, action: "request" })
  const policy = PermissionPolicy.fromRules(exact.rules)
  expect(PermissionPolicy.evaluate(policy, "request", "https://app.example.test/api").effect).toBe("deny")
  expect(PermissionPolicy.evaluate(policy, "request", "https://other.example.test/").effect).toBe("allow")

  const wildcard = ForkCyberToolNames.permissionRules([
    allowAll,
    { action: "http_*", resource: "https://app.example.test/*", effect: "deny" },
  ])
  expect(wildcard.warnings).toEqual([expect.stringContaining('"http_*"')])
  for (const name of ["request", "replay", "compare", "sequence"]) {
    expect(
      PermissionPolicy.evaluate(PermissionPolicy.fromRules(wildcard.rules), name, "https://app.example.test/api")
        .effect,
    ).toBe("deny")
    expect(
      PermissionPolicy.evaluate(PermissionPolicy.fromRules(wildcard.rules), name, "https://other.example.test/").effect,
    ).toBe("allow")
  }

  const cyberWildcard = ForkCyberToolNames.permissionRules([
    allowAll,
    { action: "cyber_*", resource: "https://app.example.test/*", effect: "deny" },
  ])
  for (const name of ["report", "capabilities", "proxy"]) {
    expect(
      PermissionPolicy.evaluate(
        PermissionPolicy.fromRules(cyberWildcard.rules),
        name,
        "https://app.example.test/api",
      ).effect,
    ).toBe("deny")
  }

  const conflict = ForkCyberToolNames.permissionRules([
    { action: "http_request", resource: "*", effect: "allow" },
    { action: "request", resource: "*", effect: "deny" },
  ])
  expect(conflict.warnings).toEqual([expect.stringContaining("http_request")])
  expect(
    PermissionPolicy.evaluate(PermissionPolicy.fromRules(conflict.rules), "request", "https://app.example.test/").effect,
  ).toBe("deny")
})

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

const project = Effect.gen(function* () {
  const tmp = yield* tmpdirScoped()
  const sessions = yield* Session.Service
  const root = yield* sessions.create({ location: { directory: AbsolutePath.make(tmp.path) } })
  const locations = yield* LocationServiceMap.Service
  return { root, directory: tmp.path, provide: Effect.provide(locations.get(root.location)) }
})

const call = Effect.fn(function* (sessionID: Session.ID, name: string, input: unknown, agent = "build") {
  const plugins = yield* Plugin.Service
  yield* plugins.awaitActivation
  const tools = yield* Tool.Service
  const snapshot = yield* tools.snapshot()
  const result = yield* snapshot.execute({
    sessionID,
    agent: Agent.ID.make(agent),
    messageID: SessionMessage.ID.make("msg_tool_names"),
    call: { type: "tool-call", id: crypto.randomUUID(), name, input },
  })
  return result.content.flatMap((part) => (part.type === "text" ? [part.text] : [])).join("\n")
})

it.live("capabilities reports ambiguous legacy permission rules", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const sessions = yield* Session.Service
      yield* sessions.setPermissions({
        sessionID: env.root.id,
        permissions: [{ action: "http_*", resource: "*", effect: "deny" }],
      })
      const capabilities = JSON.parse(yield* call(env.root.id, "capabilities", {}))
      expect(capabilities.permission_warnings).toEqual([
        expect.stringContaining('Permission rule "http_*" matched historical tool names'),
      ])
    }).pipe(env.provide)
  }),
)

it.live("stored rows and persisted rules resolve activated report and capability names", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const global = yield* Global.Service
      const sessions = yield* Session.Service
      const permission = yield* Permission.Service
      const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
      yield* store.start({
        owner: env.root.id,
        session: env.root.id,
        agent: "build",
        id: "legacy-report-run",
        tool: "cyber_report",
        input: {},
      })
      yield* store.finish(env.root.id, "legacy-report-run", "completed", { status: 200 })
      yield* store.decision({
        owner: env.root.id,
        session: env.root.id,
        agent: "build",
        tool: "cyber_report",
        mode: "assessment",
        decision: "allow",
        reason: "legacy",
      })
      const executions = yield* store.executions(env.root.id)
      expect(executions).toEqual([
        expect.objectContaining({ id: "legacy-report-run", tool: "report", legacy_tool: "cyber_report" }),
      ])
      for (const tool of ["report", "cyber_report"]) {
        const page = yield* store.executionsPage(env.root.id, { tool })
        expect(page.items).toEqual([
          expect.objectContaining({ id: "legacy-report-run", tool: "report", legacy_tool: "cyber_report" }),
        ])
      }
      expect(yield* store.decisions(env.root.id)).toEqual([
        expect.objectContaining({ tool: "report", legacy_tool: "cyber_report" }),
      ])
      const report = yield* store.report(env.root.id)
      expect(report.operations).toContainEqual(
        expect.objectContaining({
          tool: "report",
          legacy_tools: ["cyber_report"],
          status: "completed",
          count: 1,
        }),
      )
      expect(report.observations.items[0]).toMatchObject({ tool: "report", legacy_tool: "cyber_report" })
      expect(report.unattached_executions).toMatchObject({
        by_tool: { report: 1 },
        legacy_tools: { report: ["cyber_report"] },
      })

      const reportRequest = { action: "report", resources: ["*"], sessionID: env.root.id }
      expect(yield* permission.allows(reportRequest)).toBe(true)
      yield* sessions.setPermissions({
        sessionID: env.root.id,
        permissions: [{ action: "cyber_report", resource: "*", effect: "deny" }],
      })
      expect(yield* permission.allows(reportRequest)).toBe(false)
    }).pipe(env.provide)
  }),
)

it.live("stored rows and persisted rules resolve activated HTTP names and merge counts", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const global = yield* Global.Service
      const sessions = yield* Session.Service
      const permission = yield* Permission.Service
      const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
      for (const [id, tool] of [
        ["legacy-request", "http_request"],
        ["current-request", "request"],
      ] as const) {
        yield* store.start({ owner: env.root.id, session: env.root.id, agent: "build", id, tool, input: {} })
        yield* store.finish(env.root.id, id, "completed", { status: 200 })
      }
      yield* store.decision({
        owner: env.root.id,
        session: env.root.id,
        agent: "build",
        tool: "http_replay",
        mode: "assessment",
        decision: "allow",
        reason: "legacy",
      })
      const executions = yield* store.executions(env.root.id)
      expect(executions).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ id: "legacy-request", tool: "request", legacy_tool: "http_request" }),
          expect.objectContaining({ id: "current-request", tool: "request" }),
        ]),
      )
      for (const tool of ["request", "http_request"]) {
        const page = yield* store.executionsPage(env.root.id, { tool })
        expect(page.items).toHaveLength(2)
      }
      expect(yield* store.decisions(env.root.id)).toEqual([
        expect.objectContaining({ tool: "replay", legacy_tool: "http_replay" }),
      ])
      const report = yield* store.report(env.root.id)
      expect(report.operations).toContainEqual(
        expect.objectContaining({
          tool: "request",
          legacy_tools: ["http_request"],
          status: "completed",
          operation_class: "unknown",
          count: 2,
        }),
      )
      expect(report.unattached_executions).toMatchObject({
        by_tool: { request: 2 },
        legacy_tools: { request: ["http_request"] },
      })

      yield* sessions.setPermissions({
        sessionID: env.root.id,
        permissions: [{ action: "http_*", resource: "*", effect: "deny" }],
      })
      for (const action of ["request", "replay", "compare", "sequence"]) {
        expect(
          yield* permission.allows({ action, resources: ["*"], sessionID: env.root.id }),
        ).toBe(false)
      }
      expect(
        yield* permission.allows({ action: "http_request", resources: ["*"], sessionID: env.root.id }),
      ).toBe(false)
    }).pipe(env.provide)
  }),
)

it.live("stored rows and persisted rules resolve the activated proxy name", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const global = yield* Global.Service
      const sessions = yield* Session.Service
      const permission = yield* Permission.Service
      const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
      yield* store.start({
        owner: env.root.id,
        session: env.root.id,
        agent: "build",
        id: "legacy-proxy-run",
        tool: "cyber_proxy",
        input: {},
      })
      yield* store.finish(env.root.id, "legacy-proxy-run", "completed", {})
      const proxyRequest = { action: "proxy", resources: ["*"], sessionID: env.root.id }
      expect(yield* permission.allows(proxyRequest)).toBe(true)
      for (const tool of ["proxy", "cyber_proxy"]) {
        const page = yield* store.executionsPage(env.root.id, { tool })
        expect(page.items).toEqual([
          expect.objectContaining({ id: "legacy-proxy-run", tool: "proxy", legacy_tool: "cyber_proxy" }),
        ])
      }
      const capabilities = JSON.parse(yield* call(env.root.id, "capabilities", {}))
      expect(capabilities.current.tools).toContainEqual({
        name: "proxy",
        invocation: "direct",
        path: "proxy",
        availability: "available",
      })
      yield* sessions.setPermissions({
        sessionID: env.root.id,
        permissions: [{ action: "cyber_proxy", resource: "*", effect: "deny" }],
      })
      expect(yield* permission.allows(proxyRequest)).toBe(false)
    }).pipe(env.provide)
  }),
)

it.live("reopening a session with an old tool call keeps the call without executing it again", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const db = (yield* Database.Service).db
      const bus = yield* Bus.Service
      const sessions = yield* Session.Service
      const global = yield* Global.Service
      const messageID = SessionMessage.ID.make("msg_old_call")
      const created = DateTime.makeUnsafe(0)
      const encoded = Schema.encodeSync(SessionMessage.Info)(
        SessionMessage.Assistant.make({
          id: messageID,
          type: "assistant",
          agent: Agent.ID.make("build"),
          model: Model.Ref.make({ providerID: Provider.ID.make("test"), id: Model.ID.make("test") }),
          content: [],
          snapshot: {},
          time: { created },
        }),
      )
      const { id: _, type, ...data } = encoded
      yield* db
        .insert(SessionMessageTable)
        .values({ id: messageID, session_id: env.root.id, type, seq: 0, time_created: 0, data })
        .run()
        .pipe(Effect.orDie)
      yield* bus.publish(SessionEvent.Tool.Input.Started, {
        sessionID: env.root.id,
        assistantMessageID: messageID,
        id: "old-call",
        name: "http_request",
      })
      yield* bus.publish(SessionEvent.Tool.Called, {
        sessionID: env.root.id,
        assistantMessageID: messageID,
        id: "old-call",
        input: { url: "https://app.example.test/" },
        executed: true,
      })
      yield* bus.publish(SessionEvent.Tool.Success, {
        sessionID: env.root.id,
        assistantMessageID: messageID,
        id: "old-call",
        content: [{ type: "text", text: "archived result" }],
        executed: true,
      })
      const messages = yield* sessions.messages({ sessionID: env.root.id })
      expect(messages).toMatchObject([
        {
          type: "assistant",
          content: [
            {
              type: "tool",
              name: "http_request",
              state: { status: "completed", content: [{ type: "text", text: "archived result" }] },
            },
          ],
        },
      ])
      const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
      expect(yield* store.executions(env.root.id)).toEqual([])
      expect(yield* store.decisions(env.root.id)).toEqual([])
    }).pipe(env.provide)
  }),
)
