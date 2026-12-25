export * as ForkCyberToolNames from "./tool-names.js"

import type { Permission } from "@opencode/schema/permission"
import { Wildcard } from "../util/wildcard.js"
import { ForkCyberNativeTools } from "./native-tools.js"

// Final short names replace these historical names. Stored rows keep the original identifier; readers resolve it only
// when the replacement is the registered native tool, so an intermediate build never shows a name it cannot call.
export const Legacy: Readonly<Record<string, string>> = {
  cyber_capabilities: "capabilities",
  cyber_proxy: "proxy",
  cyber_report: "report",
  http_compare: "compare",
  http_replay: "replay",
  http_request: "request",
  http_sequence: "sequence",
}

type Rule = Permission.Rule
type Ruleset = Permission.Ruleset

function activeReplacement(name: string, active: ReadonlySet<string>) {
  const next = Object.hasOwn(Legacy, name) ? Legacy[name] : undefined
  return next !== undefined && active.has(next) ? next : undefined
}

export function canonical(name: string, active: ReadonlySet<string> = ForkCyberNativeTools.names) {
  return activeReplacement(name, active) ?? name
}

// The final name regardless of which build reads the row, for logic that compares stored identifiers.
export function equivalent(name: string) {
  return Object.hasOwn(Legacy, name) ? Legacy[name] : name
}

// Names that identify the same tool in stored rows. Filters accept either the current or the historical identifier.
export function storedNames(name: string, active: ReadonlySet<string> = ForkCyberNativeTools.names) {
  const current = canonical(name, active)
  return [
    ...new Set([
      current,
      ...Object.entries(Legacy)
        .filter(([old, next]) => next === current && active.has(next))
        .map(([old]) => old),
    ]),
  ]
}

// Presentation of one stored identifier: current name first, with the historical name when it differs.
export function present(stored: string, active: ReadonlySet<string> = ForkCyberNativeTools.names) {
  const tool = canonical(stored, active)
  return tool === stored ? { tool } : { tool, legacy_tool: stored }
}

const splitAction = (value: string) => {
  const dot = value.indexOf(".")
  return dot === -1 ? { tool: value, suffix: "" } : { tool: value.slice(0, dot), suffix: value.slice(dot) }
}

export function action(value: string, active: ReadonlySet<string> = ForkCyberNativeTools.names) {
  const parts = splitAction(value)
  const tool = canonical(parts.tool, active)
  return tool === parts.tool ? value : `${tool}${parts.suffix}`
}

type ManifestLike = {
  rules_of_engagement: {
    validation?: { actions: readonly string[] }
    credentials?: readonly { actions: readonly string[] }[]
  }
}

// Stored manifests keep their original action names. Resolve validation and credential declarations on read.
export function manifest<T extends ManifestLike>(value: T, active: ReadonlySet<string> = ForkCyberNativeTools.names): T {
  const validation = value.rules_of_engagement.validation
  const credentials = value.rules_of_engagement.credentials
  if (validation === undefined && credentials === undefined) return value
  const map = (names: readonly string[]) => names.map((name) => action(name, active))
  const rules_of_engagement = {
    ...value.rules_of_engagement,
    ...(validation ? { validation: { ...validation, actions: map(validation.actions) } } : {}),
    ...(credentials ? { credentials: credentials.map((item) => ({ ...item, actions: map(item.actions) })) } : {}),
  }
  return { ...value, rules_of_engagement }
}

const WILDCARD = /[*?]/

export type PermissionNormalization = {
  rules: Ruleset
  warnings: readonly string[]
}

// Persisted rules were written with the old tool names. Keep every original rule (so a not-yet-renamed build still
// matches it) and derive the equivalent rule for the current name immediately after it, preserving last-match-wins
// order. Wildcards are expanded only for legacy names they matched that the pattern would stop matching. A legacy rule
// therefore never adds access the original rule did not grant, and any restriction it carried stays attached to the
// renamed tool. Rules that needed wildcard expansion, or that mix old and new names, produce warnings.
export function permissionRules(rules: Ruleset): PermissionNormalization {
  const output: Rule[] = []
  const warnings = new Set<string>()
  const entries = Object.entries(Legacy)
  for (const rule of rules) {
    output.push(rule)
    if (Object.hasOwn(Legacy, rule.action)) {
      output.push({ ...rule, action: Legacy[rule.action]! })
      continue
    }
    const wildcard = entries
      .filter(
        ([old, next]) =>
          Wildcard.match(old, rule.action) &&
          !Wildcard.match(next, rule.action) &&
          WILDCARD.test(rule.action),
      )
      .map(([, next]) => next)
    const derived = [...new Set(wildcard)]
    for (const next of derived) output.push({ ...rule, action: next })
    if (derived.length > 0)
      warnings.add(
        `Permission rule "${rule.action}" matched historical tool names and was expanded to ${derived.join(", ")} to preserve its effect.`,
      )
  }
  const actions = new Set(rules.map((rule) => rule.action))
  for (const [oldName, nextName] of entries) {
    if (actions.has(oldName) && actions.has(nextName))
      warnings.add(
        `Permission rules reference both "${oldName}" and "${nextName}"; their order is preserved and conflicting effects are ambiguous.`,
      )
  }
  return { rules: output, warnings: [...warnings] }
}
