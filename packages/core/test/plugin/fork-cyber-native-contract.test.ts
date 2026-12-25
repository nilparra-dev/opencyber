import { expect, setDefaultTimeout } from "bun:test"
import { Effect, Exit, Logger, Schema } from "effect"
import path from "node:path"
import { Agent } from "@opencode/core/agent"
import { Bus } from "@opencode/core/bus"
import { Database } from "@opencode/core/database/database"
import { AppNodeBuilder } from "@opencode/core/effect/app-node-builder"
import { Watcher } from "@opencode/core/filesystem/watcher"
import { ForkCyberDecision } from "@opencode/core/fork-cyber/decision"
import { ForkCyberNativeTools } from "@opencode/core/fork-cyber/native-tools"
import { ForkCyberPolicy } from "@opencode/core/fork-cyber/policy"
import { ForkCyberRoles } from "@opencode/core/fork-cyber/roles"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { Job } from "@opencode/core/job"
import { KV } from "@opencode/core/kv"
import { LocationServiceMap } from "@opencode/core/location-service-map"
import { Plugin } from "@opencode/core/plugin"
import { ForkToolInputRepair } from "@opencode/core/plugin/fork-tool-input-repair"
import { PluginHooks } from "@opencode/core/plugin/hooks"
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

// Real Location boot with plugin registration, tool registry and SQLite storage. Model fetching, watchers and model
// execution stay disabled, as in the integration suite.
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
    messageID: SessionMessage.ID.make("msg_native_contract"),
    call: { type: "tool-call", id: crypto.randomUUID(), name, input },
  })
  return result.content.flatMap((part) => (part.type === "text" ? [part.text] : [])).join("\n")
})

// Explicit versioned list during the transition to the eleven-tool catalog. Update this constant and its version
// together when a native tool name or action risk changes on purpose.
const contract = {
  version: 1,
  tools: [
    "cyber_artifacts",
    "cyber_authz",
    "cyber_binary",
    "cyber_browser",
    "cyber_capabilities",
    "cyber_chain",
    "cyber_cloud",
    "cyber_code_review",
    "cyber_container",
    "cyber_coverage",
    "cyber_credentials",
    "cyber_critic",
    "cyber_database",
    "cyber_directory",
    "cyber_discover",
    "cyber_fuzz",
    "cyber_host",
    "cyber_interact",
    "cyber_local_validation",
    "cyber_obligations",
    "cyber_proxy",
    "cyber_report",
    "cyber_services",
    "cyber_supply_chain",
    "cyber_surface",
    "cyber_surface_map",
    "cyber_tasks",
    "cyber_variants",
    "cyber_web_test",
    "engagement",
    "evidence",
    "finding_retest",
    "findings",
    "http_compare",
    "http_discover",
    "http_replay",
    "http_request",
    "http_sequence",
    "kali_environment",
    "kali_run",
    "notes",
  ],
  risks: {
    cyber_artifacts: "R0",
    cyber_binary: { pe: "R0", firmware: "R0" },
    cyber_authz: { matrix: "R1" },
    cyber_interact: { issue: "R0", list: "R0", poll: "R0" },
    http_sequence: "R1",
    cyber_supply_chain: { osv: "R0", sbom: "R0", vex: "R0", image: "R0" },
    cyber_fuzz: { profile: "R1", import: "R0", sequence: "R1" },
    cyber_browser: "R1",
    cyber_proxy: {
      start: "R1",
      status: "R0",
      next: "R0",
      forward: "R1",
      drop: "R0",
      respond: "R0",
      intercept: "R0",
      rules: "R0",
      history: "R0",
      stop: "R0",
    },
    cyber_capabilities: "R0",
    cyber_chain: "R0",
    cyber_code_review: "R0",
    cyber_coverage: "R0",
    cyber_credentials: "R0",
    cyber_critic: "R0",
    cyber_discover: { passive_dns: "R0", certificates: "R0", host_sweep: "R1", fingerprint: "R1" },
    cyber_host: { procedures: "R0", audit: "R1", privesc_config: "R1" },
    cyber_directory: {
      procedures: "R0",
      ldap_enum: "R1",
      password_policy: "R1",
      collect: "R1",
      kerberos_config: "R0",
      adcs_templates: "R0",
      auth_test: "R2",
      crack: "R2",
    },
    cyber_local_validation: "R2",
    cyber_obligations: "R0",
    cyber_report: "R0",
    cyber_services: { procedures: "R0", scan: "R1", version: "R1", udp_top: "R1", probe: "R1" },
    cyber_surface_map: { ingest: "R0", list: "R0", get: "R0", gaps: "R0", report: "R0" },
    cyber_surface: {
      procedures: "R0",
      import: "R0",
      "tls.probe": "R1",
      "ssh.probe": "R1",
      "identity.matrix": "R1",
      "cloud.s3": "R1",
      "cloud.policy": "R0",
      "mobile.apk": "R0",
      "wireless.pcap": "R0",
      "binary.elf": "R0",
      "binary.execute": "R2",
      "ot.modbus": "R1",
    },
    cyber_tasks: "R0",
    cyber_variants: "R0",
    cyber_cloud: { iam_analyze: "R0", iac_scan: "R0", inventory: "R1", config_audit: "R1", k8s_rbac: "R1" },
    cyber_database: { unauth_check: "R1", config_review: "R0", auth_test: "R2" },
    cyber_container: { dockerfile_lint: "R0", runtime_review: "R0", image_scan: "R0", pull: "R1" },
    finding_retest: "R1",
    cyber_web_test: { openapi: "R0", jwt: "R0", plan: "R0", graphql: "R1", validate: "R2" },
    engagement: "R0",
    evidence: "R0",
    findings: "R0",
    http_compare: "R0",
    http_discover: "R1",
    http_replay: "R1",
    http_request: "R1",
    kali_environment: "R0",
    kali_run: "R1",
    notes: "R0",
  } as const,
} as const

const nativeSet: ReadonlySet<string> = new Set(contract.tools)
const readNative = [
  "cyber_capabilities",
  "cyber_coverage",
  "cyber_credentials",
  "cyber_interact",
  "cyber_obligations",
  "cyber_report",
  "cyber_supply_chain",
  "cyber_surface_map",
  "cyber_tasks",
  "engagement",
  "evidence",
  "findings",
  "http_compare",
  "notes",
].sort()

function actionInput(key: string) {
  if (!key.includes(".")) return { action: key }
  const dot = key.indexOf(".")
  return { module: key.slice(0, dot), action: key.slice(dot + 1) }
}

it.live("the versioned native tool contract matches registration, policy, roles, permissions, risk and repair", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const tools = yield* Tool.Service
      const inventory = yield* tools.list()
      const byId = new Map(inventory.map((tool) => [tool.id, tool]))

      expect(contract.version).toBe(1)
      expect([...ForkCyberNativeTools.names].sort()).toEqual([...contract.tools].sort())
      const actualNative = inventory
        .filter((tool) => ForkCyberDecision.declaration(tool.id) !== undefined)
        .map((tool) => tool.id)
        .sort()
      expect(actualNative).toEqual([...contract.tools].sort())

      for (const name of contract.tools) {
        const tool = byId.get(name)
        expect(tool).toBeDefined()
        expect(tool?.options?.codemode).toBe(false)
        expect(tool?.options?.namespace).toBeUndefined()
        expect(ForkCyberDecision.declaration(name)).toEqual(contract.risks[name as keyof typeof contract.risks])
      }

      const assessment = new Set(ForkCyberPolicy.modeTools("assessment") ?? [])
      expect(contract.tools.filter((name) => !assessment.has(name))).toEqual([])
      expect(ForkCyberPolicy.modeTools("development")).toBeUndefined()
      expect(ForkCyberPolicy.modeTools("free")).toBeUndefined()

      const roles = [...ForkCyberRoles.Phase.literals, "cyber-report", "cyber-critic"]
      for (const role of roles) {
        const expectedActions = [
          "*",
          ...(ForkCyberRoles.tools(role) ?? []),
          ...(role === "cyber-critic" ? [ForkCyberRoles.reviewPermission] : []),
          ...(ForkCyberRoles.ceiling(role) === "R2" ? [ForkCyberRoles.validationPermission] : []),
        ]
        const permissions = ForkCyberRoles.permissions(role)
        expect(permissions.map((permission) => permission.action)).toEqual(expectedActions)
        for (const permission of permissions) {
          if (permission.action === "*") expect(permission.effect).toBe("deny")
          else if (permission.action === ForkCyberRoles.validationPermission) expect(permission.effect).toBe("ask")
          else expect(permission.effect).toBe("allow")
        }
        for (const name of contract.tools)
          expect(ForkCyberPolicy.allowed("assessment", role, name)).toBe(ForkCyberRoles.allowed(role, name))
      }
      const covered = new Set(roles.flatMap((role) => ForkCyberRoles.tools(role) ?? []))
      expect(contract.tools.filter((name) => !covered.has(name))).toEqual([])

      const risks: string[] = []
      for (const [tool, declared] of Object.entries(contract.risks)) {
        const actions: ReadonlyArray<readonly [string, string, unknown]> =
          typeof declared === "string"
            ? [["", declared, {}]]
            : Object.entries(declared).map(([key, risk]) => [key, risk, actionInput(key)] as const)
        for (const [, risk, rawInput] of actions) {
          const input = tool === "kali_run" ? { argv: ["cat"] } : rawInput
          risks.push(risk)
          const action = ForkCyberDecision.actionID(tool, input)
          const declaredActions = risk === "R2" ? [action] : []
          const assessed = ForkCyberDecision.decide({
            mode: "assessment",
            agent: "build",
            tool,
            input,
            declared: declaredActions,
          })
          const development = ForkCyberDecision.decide({ mode: "development", agent: "build", tool, input, declared: [] })
          const free = ForkCyberDecision.decide({ mode: "free", agent: "build", tool, input })
          expect(free).toMatchObject({ decision: "allow", reason: "allowed" })
          if (risk === "R2") {
            expect(assessed).toMatchObject({ decision: "ask", reason: "approval_required", risk: "R2" })
            expect(development).toMatchObject({ decision: "deny", reason: "above_ceiling", risk: "R2" })
          } else {
            expect(assessed).toMatchObject({ decision: "allow", reason: "allowed", risk })
            expect(development).toMatchObject({ decision: "allow", reason: "allowed", risk })
          }
        }
      }
      expect(risks).not.toContain("R3")

      expect(ForkToolInputRepair.normalize("cyber_tasks", {})).toEqual({ action: "list" })
      expect(ForkToolInputRepair.normalize("cyber_tasks", { offset: 2 })).toEqual({ action: "list", offset: 2 })
      expect(ForkToolInputRepair.normalize("kali_environment", {})).toEqual({ action: "status" })
      expect(ForkToolInputRepair.normalize("cyber_surface_map", {})).toEqual({})
      expect(JSON.parse(yield* call(env.root.id, "cyber_tasks", { offset: "0" })).items).toEqual([])
      const rejected = yield* call(env.root.id, "cyber_tasks", { offset: "not-a-number" }).pipe(Effect.flip)
      expect(String(rejected)).toContain("offset")
    }).pipe(env.provide)
  }),
)

it.live("native tools use direct Code Mode routes and keep filtered tools after compaction", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const tools = yield* Tool.Service
      const snapshot = yield* tools.snapshot()
      const nativeDefinitions = Object.fromEntries(
        snapshot.definitions
          .filter((tool) => nativeSet.has(tool.name))
          .map((tool) => [tool.name, { description: tool.description, input: tool.inputSchema }]),
      )
      expect(Object.keys(nativeDefinitions).sort()).toEqual([...contract.tools].sort())
      const codemodePaths = new Set(
        (snapshot.codeModeCatalog?.tools ?? []).flatMap((tool) => ("path" in tool ? [tool.path] : [])),
      )
      expect(contract.tools.filter((name) => codemodePaths.has(name))).toEqual([])

      const hooks = yield* PluginHooks.Service
      const compact = Effect.fnUntraced(function* (agent: string) {
        const event = yield* hooks.trigger("session", "compaction", {
          sessionID: env.child.id,
          agent: Agent.ID.make(agent),
          model: Model.Ref.make({ providerID: Provider.ID.make("test"), id: Model.ID.make("test") }),
          system: [],
          messages: [],
          tools: { ...nativeDefinitions },
          options: {},
        })
        return Object.keys(event.tools ?? {}).sort()
      })
      expect(yield* compact("build")).toEqual(
        contract.tools.filter((name) => name !== "cyber_local_validation").sort(),
      )
      expect(yield* compact("cyber-report")).toEqual(readNative)
      expect(yield* compact("cyber-critic")).toEqual([...readNative, "cyber_critic"].sort())
      expect(yield* compact("cyber-postex")).toEqual([])
    }).pipe(env.provide)
  }),
)

it.live("native tool hooks record decisions and executions for offline tools", () =>
  Effect.gen(function* () {
    const env = yield* project
    const global = yield* Global.Service
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const hooks = yield* PluginHooks.Service
      expect(yield* hooks.has("tool", "execute.before")).toBe(true)
      expect(yield* hooks.has("tool", "execute.after")).toBe(true)
      const result = JSON.parse(yield* call(env.root.id, "cyber_interact", { action: "list" }))
      expect(result).toHaveProperty("execution")
      const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
      const executions = yield* store.executions(env.root.id)
      expect(executions.some((row) => row.tool === "cyber_interact" && row.status === "completed")).toBe(true)
      const decisions = yield* store.decisions(env.root.id)
      expect(decisions.some((row) => row.tool === "cyber_interact" && row.decision === "allow")).toBe(true)
    }).pipe(env.provide)
  }),
)

it.live("the decoupled audit flow resumes, reviews and exports the report with other entries disabled", () =>
  Effect.gen(function* () {
    const env = yield* project
    const global = yield* Global.Service
    const manifest = {
      engagement: "contract-audit",
      authorized_by: "operator",
      authorization_ref: "native-contract",
      scope: { domains: ["app.example.test"], cidrs: [], excluded: [] },
      rules_of_engagement: { no_dos: true, max_rps: 2, window: "test", contact: "operator" },
    }
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const tools = yield* Tool.Service
      const store = yield* ForkCyberStore.open(path.join(global.data, "opencyber", "evidence.sqlite"))
      yield* store.start({
        id: "resume-run",
        owner: env.root.id,
        session: env.root.id,
        agent: "build",
        tool: "http_request",
        input: {},
      })
      const output = (yield* store.finish(env.root.id, "resume-run", "completed", { status: 200 }))[0]!.id

      yield* call(env.root.id, "engagement", { manifest })
      yield* call(env.root.id, "notes", { append: "Baseline observed; resume validation." })
      const keep = new Set(["engagement", "notes", "evidence", "findings", "cyber_report"])
      yield* tools.transform((editor) => {
        for (const name of contract.tools) if (!keep.has(name)) editor.remove(name)
      })
      const activeNative = (yield* tools.list())
        .filter((tool) => nativeSet.has(tool.id))
        .map((tool) => tool.id)
        .sort()
      expect(activeNative).toEqual([...keep].sort())
      expect(Exit.isFailure(yield* call(env.root.id, "cyber_tasks", { action: "list" }).pipe(Effect.exit))).toBe(true)

      expect(yield* call(env.root.id, "engagement", {})).toContain("contract-audit")
      expect(yield* call(env.root.id, "notes", {})).toContain("Baseline observed; resume validation.")
      expect(yield* call(env.root.id, "evidence", {})).toContain("resume-run")

      const candidate = {
        id: "contract-candidate",
        revision: 0,
        title: "Resumed finding",
        status: "candidate",
        rationale: "Recorded from archived evidence while other catalog entries are disabled",
        evidence: [output],
      }
      expect(JSON.parse(yield* call(env.root.id, "findings", { write: candidate }))).toEqual({
        id: "contract-candidate",
        revision: 1,
      })
      const validation = {
        executions: ["resume-run"],
        asset: "app.example.test",
        method: "dynamic" as const,
        identity: "peer account",
        expected: "denied",
        observed: "owner item returned",
        impact: "peer reads another account item",
        controls: "healthy control denied",
        reproduction: "repeat recorded request",
        remediation: "check ownership",
      }
      const validated = JSON.parse(
        yield* call(env.root.id, "findings", {
          validate: { finding: "contract-candidate", revision: 1, validation },
        }),
      )
      expect(validated.validation.record).toMatchObject({
        author: { session: env.root.id, agent: "build" },
        revision: 1,
        result: "supported",
        executions: ["resume-run"],
        evidence: [output],
      })
      const premature = yield* call(env.root.id, "findings", {
        write: { ...candidate, revision: 1, status: "confirmed", rationale: "Confirm before review" },
      }).pipe(Effect.exit)
      expect(Exit.isFailure(premature)).toBe(true)
      expect(
        JSON.parse(
          yield* call(
            env.child.id,
            "findings",
            {
              review: {
                finding: "contract-candidate",
                revision: 1,
                verdict: "support",
                reasons: "Reviewed the recorded validation and control",
                control: "Healthy control denied access",
              },
            },
            "cyber-critic",
          ),
        ),
      ).toMatchObject({
        finding: "contract-candidate",
        revision: 1,
        verdict: "support",
        reviewer_session: env.child.id,
        reviewer_agent: "cyber-critic",
      })
      expect(
        JSON.parse(
          yield* call(env.root.id, "findings", {
            write: { ...candidate, revision: 1, status: "confirmed", rationale: "Confirmed after independent review" },
          }),
        ),
      ).toEqual({ id: "contract-candidate", revision: 2 })

      const report = JSON.parse(yield* call(env.root.id, "cyber_report", {}))
      expect(report).toMatchObject({
        findings: expect.arrayContaining([{ status: "confirmed", count: 1 }]),
        reviews: { confirmed: 1, independently_supported: 1, missing_count: 0 },
        coverage_gate: { passed: true },
        coverage_status: "not_evaluated",
        obligation_coverage: { status: "not_evaluated", evaluated: false },
      })
      const markdown = yield* call(env.root.id, "cyber_report", { format: "markdown" })
      expect(markdown).toContain("Confirmed")
      expect(markdown).toContain("Coverage not evaluated")
      const bundle = JSON.parse(
        yield* call(env.root.id, "cyber_report", {
          format: "writeup",
          writeup: { title: "Disabled entries report", render_pdf: false },
        }),
      )
      expect(bundle.findings_count).toBe(1)
      const written = yield* Effect.promise(() => Bun.file(bundle.markdown).text())
      expect(written).toContain("Resumed finding")
      expect(written).toContain("Coverage not evaluated")
      expect(written).toContain("Confirmed")
    }).pipe(env.provide)
  }),
)

it.live("a plugin tool collision with a native name is rejected with a clear diagnostic", () =>
  Effect.gen(function* () {
    const env = yield* project
    yield* Effect.gen(function* () {
      const plugins = yield* Plugin.Service
      yield* plugins.awaitActivation
      const tools = yield* Tool.Service
      const original = (yield* tools.list()).find((tool) => tool.id === "cyber_tasks")
      expect(original).toBeDefined()
      const logs: unknown[] = []
      const logger = Logger.map(Logger.formatStructured, (entry) => {
        logs.push(entry.message)
      })
      yield* Effect.scoped(
        Effect.gen(function* () {
          yield* tools.transform((editor) => {
            editor.add({
              name: "cyber_tasks",
              description: "Plugin shadow tool",
              options: { codemode: false },
              input: Schema.Struct({}),
              execute: () => Effect.succeed({ content: "shadow" }),
            })
          })
        }).pipe(Effect.provide(Logger.layer([logger]))),
      )
      const after = (yield* tools.list()).find((tool) => tool.id === "cyber_tasks")
      expect(after?.description).toBe(original?.description)
      const diagnostic = JSON.stringify(logs)
      expect(diagnostic).toContain("Tool name collision")
      expect(diagnostic).toContain("cyber_tasks")
      expect(diagnostic).toContain("reserved for the native OpenCyber tool")
      expect(yield* call(env.root.id, "cyber_tasks", { action: "list" })).toContain('"items":[]')
    }).pipe(env.provide)
  }),
)
