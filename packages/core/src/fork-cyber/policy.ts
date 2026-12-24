export * as ForkCyberPolicy from "./policy.js"

import { Context, Layer, Schema } from "effect"
import { makeLocationNode } from "@opencode/util/effect/app-node"
import { ForkCyberRoles } from "./roles.js"

// OpenCyber exposes only assessment and free. `development` remains the internal ordinary-OpenCode mode for
// upstream channels and source builds; it is never selectable through OpenCyber's CLI, profiles or service env.
export const Mode = Schema.Literals(["development", "assessment", "free"])
export type Mode = typeof Mode.Type

// Free mode is the operator's explicit opt-out of scope, role, permission and instruction policy. Development keeps
// the ordinary OpenCode behavior without the cyber catalogs.
export function unrestricted(mode: Mode) {
  return mode === "development" || mode === "free"
}

// Explicit mode catalog keeps the policy independent of role narrowing: `assessment` keeps `cyber_directory`
// and `cyber_local_validation` even if the `cyber-validate` role stops listing them.
const assessmentTools = [
  "subagent",
  "execute",
  "read",
  "glob",
  "grep",
  "write",
  "edit",
  "patch",
  "engagement",
  "notes",
  "evidence",
  "findings",
  "http_compare",
  "cyber_tasks",
  "cyber_coverage",
  "cyber_capabilities",
  "cyber_credentials",
  "cyber_report",
  "http_request",
  "http_discover",
  "cyber_services",
  "cyber_artifacts",
  "cyber_binary",
  "cyber_discover",
  "cyber_directory",
  "cyber_web_test",
  "cyber_cloud",
  "cyber_container",
  "cyber_database",
  "http_replay",
  "cyber_authz",
  "cyber_fuzz",
  "http_sequence",
  "cyber_interact",
  "cyber_supply_chain",
  "finding_retest",
  "cyber_browser",
  "cyber_proxy",
  "kali_run",
  "kali_environment",
  "cyber_code_review",
  "cyber_surface",
  "cyber_surface_map",
  "cyber_obligations",
  "cyber_critic",
  "cyber_variants",
  "cyber_chain",
  "cyber_host",
  "cyber_local_validation",
] as const

// Development and free leave the catalog unrestricted; assessment uses its explicit catalog.
export function modeTools(mode: Mode): readonly string[] | undefined {
  if (unrestricted(mode)) return undefined
  return assessmentTools
}

// `undefined` keeps the internal ordinary-OpenCode mode for foreign channels and source builds.
export function parse(value: string | undefined): Mode {
  if (value === undefined) return "development"
  if (value === "assessment" || value === "free") return value
  throw new Error(
    `Unsupported OpenCyber mode "${value}". OpenCyber supports only assessment and free; choose --assessment, --free, or OPENCYBER_MODE=assessment|free. Retired modes and profiles are not upgraded automatically. For ordinary OpenCode behavior use the official opencode build.`,
  )
}

export function selected() {
  return parse(process.env.OPENCYBER_MODE)
}

export class Service extends Context.Service<Service, Mode>()("@opencyber/Policy") {}

export const configured = (mode: Mode) => Layer.succeed(Service, mode)

export const node = makeLocationNode({
  service: Service,
  layer: Layer.sync(Service, selected),
  deps: [],
})

export function allowed(mode: Mode, agent: string, tool: string) {
  if (mode === "free") return true
  if (!ForkCyberRoles.allowed(agent, tool)) return false
  const tools = modeTools(mode)
  return tools === undefined || tools.includes(tool)
}
