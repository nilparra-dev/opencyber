export * as ForkCyberObligations from "./obligations.js"

import { createHash } from "node:crypto"
import { ForkCyberAsg } from "./asg.js"
import { ForkCyberRoles } from "./roles.js"
import { ForkCyberRulePacks } from "./rule-packs.js"

// The obligation compiler is deterministic (coverage-runtime.md sections 4.2 and 4.5). It reads the recorded
// attack surface graph and the reviewed rule packs, emits one obligation per applicable asset and class, and
// groups inputs only conservatively: inputs on the same route that share the authorization and ownership signal.
// It never enumerates a Cartesian product of payloads, and it never writes a state column: state is derived from
// the task and its evidence by the store.

export type Asset = {
  id: string
  kind: string
  locator: string
  label: string
  provenance: string
  confidence: string
  attributes: Record<string, unknown>
}

export type Input = {
  id: string
  asset: string
  location: ForkCyberAsg.InputLocation
  name: string
  type: string
  ownership: string
}

export type Draft = {
  id: string
  asset: string
  asset_locator: string
  rule_id: string
  rule_version: number
  rule: string
  class: ForkCyberRulePacks.Class
  oracle: ForkCyberRulePacks.Oracle
  risk: "R0" | "R1" | "R2"
  phase: ForkCyberRoles.Phase
  priority: number
  equivalence_key: string
  hypothesis: string
  procedure: string
  inputs: ReadonlyArray<string>
}

export type CompileInput = {
  owner: string
  assets: ReadonlyArray<Asset>
  inputs: ReadonlyArray<Input>
  packs?: ReadonlyArray<ForkCyberRulePacks.Pack>
}

type Candidate = {
  pack: ForkCyberRulePacks.Pack
  rule: ForkCyberRulePacks.Rule
  requirement: ForkCyberRulePacks.Requirement
  specificity: number
}

const BODYLESS = new Set(["GET", "HEAD", "OPTIONS"])

function methodOf(locator: string) {
  return locator.split(" ")[0]?.toUpperCase() ?? "GET"
}

function targetOf(locator: string) {
  return locator.slice(locator.indexOf(" ") + 1)
}

function authOf(asset: Asset) {
  const auth = asset.attributes.auth
  return typeof auth === "string" ? auth : ""
}

function authRequired(asset: Asset) {
  const auth = authOf(asset)
  return auth.length > 0 && auth !== "anonymous"
}

function applicable(when: ForkCyberRulePacks.When, asset: Asset, inputs: ReadonlyArray<Input>) {
  if (when.asset !== asset.kind) return false
  const method = methodOf(asset.locator)
  if (when.method !== undefined && !when.method.some((item) => item === method)) return false
  const required = authRequired(asset)
  if (when.auth === "required" && !required) return false
  if (when.auth === "anonymous" && required) return false
  const hasBody = inputs.some((input) => input.location === "body")
  const hasForm = inputs.some((input) => input.location === "form")
  if (when.body === "json" && !hasBody) return false
  if (when.body === "form" && !hasForm) return false
  if (when.body === "none" && (hasBody || hasForm)) return false
  if (when.location !== undefined && !inputs.some((input) => when.location!.some((item) => item === input.location)))
    return false
  if (when.ownership === "candidate_object" && !inputs.some((input) => input.ownership === "candidate_object"))
    return false
  return true
}

function score(asset: Asset, requirement: ForkCyberRulePacks.Requirement) {
  const exposure = authRequired(asset) ? 60 : 40
  const impact = requirement.class === "authz_function" ? 80 : requirement.class === "authz_object" ? 75 : 65
  const reachability = asset.confidence === "confirmed" ? 100 : asset.confidence === "likely" ? 70 : 40
  const novelty =
    asset.provenance === "spec" ? 100 : asset.provenance === "har" ? 90 : asset.provenance === "crawl" ? 70 : 50
  const cost = requirement.risk === "R1" ? 100 : requirement.risk === "R2" ? 60 : 80
  return Math.max(1, Math.min(100, Math.round((exposure * impact * reachability * novelty * cost) / 50_000_000)))
}

function relevantInputs(requirement: ForkCyberRulePacks.Requirement, inputs: ReadonlyArray<Input>) {
  if (requirement.class === "authz_object") return inputs.filter((input) => input.ownership === "candidate_object")
  if (requirement.class === "mass_assignment")
    return inputs.filter((input) => input.location === "body" || input.location === "form")
  return []
}

function equivalenceKey(requirement: ForkCyberRulePacks.Requirement, asset: Asset, inputs: ReadonlyArray<Input>) {
  const names = relevantInputs(requirement, inputs)
    .map((input) => `${input.location}:${input.name}`)
    .sort()
    .join(",")
  const raw =
    requirement.equivalence === "ownership"
      ? `ownership|${asset.locator}|${names}`
      : requirement.equivalence === "body"
        ? `body|${asset.locator}|${names}`
        : requirement.equivalence === "role"
          ? `role|${asset.locator}|${authOf(asset)}`
          : `route|${asset.locator}`
  return raw.length <= 300 ? raw : `sha256:${createHash("sha256").update(raw).digest("hex")}`
}

function hypothesis(requirement: ForkCyberRulePacks.Requirement, asset: Asset) {
  const target = targetOf(asset.locator)
  const method = methodOf(asset.locator)
  if (requirement.class === "authz_object")
    return `A peer identity can read or change another identity's object at ${method} ${target}`
  if (requirement.class === "authz_function")
    return `A lower-privileged identity can invoke ${method} ${target}, which the policy reserves for a higher role`
  return `A protected field on ${method} ${target} changes when the client sends it`
}

function procedure(requirement: ForkCyberRulePacks.Requirement, asset: Asset) {
  const method = methodOf(asset.locator)
  if (requirement.class === "authz_object") {
    const bodyless = BODYLESS.has(method)
    return bodyless
      ? "Send the same bodyless request as the object owner and a peer identity. Keep a healthy control that denies the peer, verify anonymous denial, and require the owner's object marker in the response. Anonymous success is an observation, never BOLA."
      : "State-changing object authorization requires an R2 identity matrix that is not implemented in A2. Keep this obligation untested, or block it with the missing capability; do not send a state-changing authorization probe from this task."
  }
  if (requirement.class === "authz_function") {
    const bodyless = BODYLESS.has(method)
    return bodyless
      ? "Send the same bodyless request as a higher-privileged identity and a lower-privileged identity. Keep a healthy control that denies the lower role, verify anonymous denial, and require the function's role marker in the response. Anonymous success is an observation, never BFLA."
      : "State-changing function authorization requires an R2 identity matrix that is not implemented in A2. Keep this obligation untested, or block it with the missing capability; do not send a state-changing authorization probe from this task."
  }
  return "Send the documented body with and without the protected field and compare the recorded object state. Keep a healthy control where the field is required to be ignored, and do not treat a reflected field as a state change."
}

function draft(owner: string, asset: Asset, candidate: Candidate, inputs: ReadonlyArray<Input>): Draft {
  const relevant = relevantInputs(candidate.requirement, inputs)
  return {
    id: createHash("sha256")
      .update(JSON.stringify([owner, candidate.pack.id, candidate.pack.version, asset.id, candidate.requirement.class]))
      .digest("hex"),
    asset: asset.id,
    asset_locator: asset.locator,
    rule_id: candidate.pack.id,
    rule_version: candidate.pack.version,
    rule: candidate.rule.id,
    class: candidate.requirement.class,
    oracle: candidate.requirement.oracle,
    risk: candidate.requirement.risk,
    phase: candidate.requirement.phase,
    priority: score(asset, candidate.requirement),
    equivalence_key: equivalenceKey(candidate.requirement, asset, inputs),
    hypothesis: hypothesis(candidate.requirement, asset),
    procedure: procedure(candidate.requirement, asset),
    inputs: relevant.map((input) => input.id),
  }
}

function better(candidate: Candidate, current: Candidate, asset: Asset) {
  if (candidate.specificity !== current.specificity) return candidate.specificity > current.specificity
  const left = score(asset, candidate.requirement)
  const right = score(asset, current.requirement)
  if (left !== right) return left > right
  return candidate.pack.id.localeCompare(current.pack.id) < 0
}

// One obligation per asset and class. When several reviewed rules require the same class for one route, the most
// specific rule wins (more `when` clauses), then the higher priority, then the rule-pack identifier. That keeps
// the output deterministic without running the same class twice against one asset.
export function compile(input: CompileInput) {
  const packs = input.packs ?? ForkCyberRulePacks.builtin
  const byAsset = new Map<string, Input[]>()
  for (const item of input.inputs) {
    const list = byAsset.get(item.asset) ?? []
    list.push(item)
    byAsset.set(item.asset, list)
  }
  const chosen = new Map<string, { asset: Asset; candidate: Candidate }>()
  for (const asset of input.assets) {
    if (asset.kind !== "route") continue
    const inputs = byAsset.get(asset.id) ?? []
    for (const pack of packs) {
      for (const rule of pack.rules) {
        if (!applicable(rule.when, asset, inputs)) continue
        for (const requirement of rule.require) {
          const key = `${asset.id}\u0000${requirement.class}`
          const candidate: Candidate = { pack, rule, requirement, specificity: Object.keys(rule.when).length }
          const current = chosen.get(key)
          if (current === undefined || better(candidate, current.candidate, asset))
            chosen.set(key, { asset, candidate })
        }
      }
    }
  }
  return [...chosen.values()]
    .map(({ asset, candidate }) => draft(input.owner, asset, candidate, byAsset.get(asset.id) ?? []))
    .sort((left, right) => right.priority - left.priority || left.id.localeCompare(right.id))
}
