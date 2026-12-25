export * as ForkCyberRoles from "./roles.js"

import { Schema } from "effect"

export const Phase = Schema.Literals([
  "cyber-recon",
  "cyber-enum",
  "cyber-exploit-web",
  "cyber-exploit-net",
  "cyber-postex",
  "cyber-validate",
  "cyber-code-review",
])
export type Phase = typeof Phase.Type
export const worker = Schema.is(Phase)

export function canClaim(actor: { owner: string; session: string; agent: string }, phase: string) {
  if (worker(actor.agent)) return actor.agent === phase
  return actor.session === actor.owner && tools(actor.agent) === undefined
}

const read = [
  "execute",
  "read",
  "glob",
  "grep",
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
  "cyber_surface_map",
  "cyber_obligations",
  "cyber_interact",
  "cyber_supply_chain",
]
const observe = [
  ...read,
  "http_request",
  "http_discover",
  "cyber_authz",
  "cyber_fuzz",
  "cyber_services",
  "cyber_artifacts",
  "cyber_binary",
  "cyber_discover",
  "cyber_directory",
  "cyber_web_test",
  "cyber_cloud",
  "cyber_container",
  "cyber_database",
]
// Host audits use brokered read-only logins (OC-302), so only enumeration and validation reach them.
const enumerate = [...observe, "cyber_host"]
const assess = [
  ...observe,
  "cyber_variants",
  "cyber_chain",
  "http_replay",
  "finding_retest",
  "cyber_browser",
  "cyber_proxy",
  "http_sequence",
  "kali_run",
  "kali_environment",
  "cyber_code_review",
  "cyber_surface",
  "cyber_host",
]

// Exploitation phases split the assessment tools by surface, so each phase gets only its own surface.
const web = ["http_replay", "cyber_browser", "cyber_proxy", "http_sequence", "finding_retest"]
const network = ["kali_run", "kali_environment", "cyber_surface", "cyber_directory"]

export function tools(agent: string) {
  if (agent === "cyber-validate") return [...assess, "cyber_local_validation"]
  // The critic reads the engagement and records verdicts. It never confirms findings or touches a target.
  if (agent === "cyber-critic") return [...read, "cyber_critic"]
  if (agent === "cyber-report") return read
  if (agent === "cyber-code-review")
    return [...read, "cyber_code_review", "cyber_artifacts", "cyber_binary", "cyber_directory", "cyber_supply_chain"]
  if (agent === "cyber-enum") return enumerate
  if (agent === "cyber-recon") return observe
  if (agent === "cyber-exploit-web") return [...observe, ...web]
  if (agent === "cyber-exploit-net") return [...observe, ...network]
  // No tools until a laboratory VM tier with per-action approval exists (docs/cyber/toolset.md, R-4).
  if (agent === "cyber-postex") return []
  if (worker(agent)) return assess
  return undefined
}

// The highest risk class a phase may use (docs/cyber/toolset.md, R-4). "none" means the phase has no actions.
// Exploitation phases keep R2 as their ceiling. The decision function permits R2 only in assessment mode, only
// for actions the engagement declares, and each use then waits for operator approval (OC-401).
const ceilings: Readonly<Record<string, "none" | "R0" | "R1" | "R2">> = {
  "cyber-recon": "R1",
  "cyber-enum": "R1",
  "cyber-exploit-web": "R2",
  "cyber-exploit-net": "R2",
  "cyber-postex": "none",
  "cyber-validate": "R2",
  "cyber-code-review": "R0",
  "cyber-report": "R0",
  "cyber-critic": "R0",
}

export function ceiling(agent: string) {
  return Object.hasOwn(ceilings, agent) ? ceilings[agent] : undefined
}

export function allowed(agent: string, tool: string) {
  return tools(agent)?.includes(tool) ?? true
}

// Upstream permission action for operator approval of one R2 action on one target (OC-401).
export const validationPermission = "cyber_validation"
// Recording a review from findings requires a permission separate from writing findings as the author.
export const reviewPermission = "findings_review"

export function permissions(agent: string) {
  return [
    { action: "*", resource: "*", effect: "deny" as const },
    ...(tools(agent) ?? []).map((action) => ({ action, resource: "*", effect: "allow" as const })),
    ...(agent === "cyber-critic"
      ? [{ action: reviewPermission, resource: "*", effect: "allow" as const }]
      : []),
    // The phase's `*: deny` would otherwise refuse the approval prompt itself; asking is the only permitted outcome.
    ...(ceiling(agent) === "R2" ? [{ action: validationPermission, resource: "*", effect: "ask" as const }] : []),
  ]
}

export function observeOnly(agent: string) {
  return (
    agent === "cyber-recon" || agent === "cyber-enum" || agent === "cyber-code-review" || agent === "cyber-critic"
  )
}
