export * as ForkCyberDecision from "./decision.js"

import { createHash } from "node:crypto"
import { Option, Schema } from "effect"
import { ForkCyberKaliAllowlist } from "./kali-allowlist.js"
import { ForkCyberPolicy } from "./policy.js"
import { ForkCyberRoles } from "./roles.js"
import { ForkCyberScope } from "./scope.js"

// Risk classes from docs/cyber/toolset.md (R-2). No tool declares R3, but free mode allows every class. R2 is
// reachable only in assessment mode, and only for actions the engagement declares; each use then waits for an
// operator approval (OC-401). Free mode skips the declaration and approval gates.
export const Risk = Schema.Literals(["R0", "R1", "R2", "R3"])
export type Risk = typeof Risk.Type

type Declaration = Risk | Readonly<Record<string, Risk>>

// A cyber tool declares one class, or one class per action when its variants differ. Tools missing here
// are not governed by risk; the role and mode rules still apply to them.
const declared: Readonly<Record<string, Declaration>> = {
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
  cyber_leads: "R0",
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
  cyber_exec: "R1",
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
}

const ceilings: Record<ForkCyberPolicy.Mode, readonly Risk[]> = {
  development: ["R0", "R1"],
  review: ["R0"],
  assessment: ["R0", "R1", "R2"],
  free: ["R0", "R1", "R2", "R3"],
}

const Discriminator = Schema.Struct({
  action: Schema.String,
  module: Schema.optional(Schema.String),
  class: Schema.optional(Schema.String),
})

export function ceiling(mode: ForkCyberPolicy.Mode) {
  return ceilings[mode]
}

const order: Record<Risk, number> = { R0: 0, R1: 1, R2: 2, R3: 3 }

// A risk class is permitted when the mode allows it and the phase's own ceiling reaches it (R-4).
export function permits(mode: ForkCyberPolicy.Mode, agent: string, risk: Risk) {
  if (mode === "free") return true
  if (!ceilings[mode].includes(risk)) return false
  const limit = ForkCyberRoles.ceiling(agent)
  if (limit === undefined) return true
  return limit !== "none" && order[risk] <= order[limit]
}

export function declaration(tool: string) {
  return Object.hasOwn(declared, tool) ? declared[tool] : undefined
}

// Tool-level check for catalogs: a tool is offered when at least one of its actions may run in this mode.
export function available(mode: ForkCyberPolicy.Mode, agent: string, tool: string) {
  if (!ForkCyberPolicy.allowed(mode, agent, tool)) return false
  const governed = declaration(tool)
  if (governed === undefined) return true
  const risks = typeof governed === "string" ? [governed] : Object.values(governed)
  return risks.some((risk) => permits(mode, agent, risk))
}

export const Reason = Schema.Literals([
  "allowed",
  "outside_role_or_mode",
  "undeclared_action",
  "above_ceiling",
  "not_declared",
  "approval_required",
  "binary_not_allowlisted",
])
// `ask` means the action may run only after an operator approves this action on this target.
export type Verdict = { decision: "allow" | "deny" | "ask"; reason: typeof Reason.Type; risk?: Risk; action?: string }

// Action-level check for each execution. An undeclared variant of a governed tool is denied. `declared` lists the
// R2 actions the engagement declares; it is empty when no engagement validation is recorded.
export function decide(request: {
  mode: ForkCyberPolicy.Mode
  agent: string
  tool: string
  input: unknown
  declared?: readonly string[]
}): Verdict {
  if (request.mode === "free") return { decision: "allow", reason: "allowed" }
  if (!ForkCyberPolicy.allowed(request.mode, request.agent, request.tool))
    return { decision: "deny", reason: "outside_role_or_mode" }
  const governed = declaration(request.tool)
  if (governed === undefined) return { decision: "allow", reason: "allowed" }
  const risk = riskOf(governed, request.input)
  if (risk === undefined) return { decision: "deny", reason: "undeclared_action" }
  if (!permits(request.mode, request.agent, risk)) return { decision: "deny", reason: "above_ceiling", risk }
  // kali_run takes free-form argv, so its binary is checked after the risk class.
  if (request.tool === "kali_run" && !ForkCyberKaliAllowlist.allows(request.input))
    return { decision: "deny", reason: "binary_not_allowlisted", risk }
  if (risk !== "R2") return { decision: "allow", reason: "allowed", risk }
  const action = actionID(request.tool, request.input)
  if (!request.declared?.includes(action)) return { decision: "deny", reason: "not_declared", risk, action }
  return { decision: "ask", reason: "approval_required", risk, action }
}

// Stable identifier of an action, used by engagement declarations and approvals: `tool` or `tool.action`.
export function actionID(tool: string, input: unknown) {
  const key = Option.getOrUndefined(Schema.decodeUnknownOption(Discriminator)(input))
  if (key === undefined) return tool
  const shared = key.action === "procedures" || key.action === "import"
  const name = key.module !== undefined && !shared ? `${key.module}.${key.action}` : key.action
  // Validation classes are separate actions: approving one class never approves another.
  return key.class === undefined ? `${tool}.${name}` : `${tool}.${name}.${key.class}`
}

// An approval covers one endpoint: origin and path. A query string carries payloads, so it is not part of the
// target. Inputs without a URL or host are approved only as the exact input they were approved with.
export function approvalTarget(input: unknown) {
  const host = target(input)
  const value = Option.getOrUndefined(Schema.decodeUnknownOption(Target)(input))
  if (value?.url !== undefined && host !== undefined) return `${host}${new URL(value.url).pathname}`
  if (host !== undefined) return host
  return `input:${createHash("sha256").update(JSON.stringify(input)).digest("hex")}`
}

// Only scope vocabulary is recorded: a valid host, or the origin of a URL. Paths, query strings and
// credentials can carry secrets, and the scope rules never match on them, so they are not recorded.
const Target = Schema.Struct({ host: Schema.optional(ForkCyberScope.Host), url: Schema.optional(Schema.String) })

export function target(input: unknown) {
  const value = Option.getOrUndefined(Schema.decodeUnknownOption(Target)(input))
  if (value === undefined) return undefined
  if (value.url === undefined) return value.host
  if (!URL.canParse(value.url)) return undefined
  const origin = new URL(value.url).origin
  return origin === "null" ? undefined : origin
}

function riskOf(governed: Declaration, input: unknown): Risk | undefined {
  if (typeof governed === "string") return governed
  const key = actionOf(input)
  return key !== undefined && Object.hasOwn(governed, key) ? governed[key] : undefined
}

// cyber_surface routes by module, but `procedures` and `import` are shared by every module.
function actionOf(input: unknown) {
  const value = Option.getOrUndefined(Schema.decodeUnknownOption(Discriminator)(input))
  if (value === undefined) return undefined
  const shared = value.action === "procedures" || value.action === "import"
  return value.module !== undefined && !shared ? `${value.module}.${value.action}` : value.action
}
