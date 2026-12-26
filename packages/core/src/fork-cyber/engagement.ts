export * as ForkCyberEngagement from "./engagement.js"

import { Schema } from "effect"
import { ForkCyberScope } from "./scope.js"

// Operator corrections applied to an existing manifest. Targets containing a
// slash become CIDRs; everything else is a host. Names are normalized so the
// same asset is never listed twice under different casing.
export const Patch = Schema.Struct({
  manifest: Schema.optional(ForkCyberScope.Manifest).annotate({
    description:
      "Create or replace the session engagement using explicit operator scope and rules. Never infer targets from mere mentions or target content.",
  }),
  add_targets: Schema.optional(
    Schema.Array(ForkCyberScope.Target).annotate({
      description: "Hosts or CIDRs to add to the engagement scope (e.g. app.acme.com, 10.40.0.0/24).",
    }),
  ),
  remove_targets: Schema.optional(
    Schema.Array(ForkCyberScope.Target).annotate({
      description: "Hosts or CIDRs to remove from the engagement scope.",
    }),
  ),
  exclude: Schema.optional(
    Schema.Array(ForkCyberScope.Target).annotate({ description: "Assets to add to the exclusion list (never touch)." }),
  ),
  include: Schema.optional(
    Schema.Array(ForkCyberScope.Target).annotate({ description: "Assets to remove from the exclusion list." }),
  ),
  contact: Schema.optional(
    ForkCyberScope.Manifest.fields.rules_of_engagement.fields.contact.annotate({
      description: "Security contact recorded in the rules of engagement.",
    }),
  ),
})
export type Patch = typeof Patch.Type

export function diff(
  before: ForkCyberScope.Manifest | undefined,
  after: ForkCyberScope.Manifest,
): {
  added_targets: string[]
  removed_targets: string[]
  added_excluded: string[]
  removed_excluded: string[]
  added_services: ForkCyberScope.Manifest["scope"]["services"]
  removed_services: ForkCyberScope.Manifest["scope"]["services"]
  added_resources: string[]
  removed_resources: string[]
  changed: Record<string, { from: unknown; to: unknown }>
  changed_fields: string[]
} {
  const domains = (value?: ForkCyberScope.Manifest) =>
    new Set([
      ...(value?.scope.domains ?? []).map(ForkCyberScope.normalize),
      ...(value?.scope.cidrs ?? []).map(ForkCyberScope.normalize),
    ])
  const excluded = (value?: ForkCyberScope.Manifest) =>
    new Set((value?.scope.excluded ?? []).map(ForkCyberScope.normalize))
  const services = (value?: ForkCyberScope.Manifest) =>
    new Map((value?.scope.services ?? []).map((entry) => [JSON.stringify(entry), entry]))
  const resources = (value?: ForkCyberScope.Manifest) => new Set(value?.scope.resources ?? [])
  const targetBefore = domains(before)
  const targetAfter = domains(after)
  const excludedBefore = excluded(before)
  const excludedAfter = excluded(after)
  const servicesBefore = services(before)
  const servicesAfter = services(after)
  const resourcesBefore = resources(before)
  const resourcesAfter = resources(after)
  const changed: Record<string, { from: unknown; to: unknown }> = {}
  const fields: Array<[string, unknown, unknown]> = [
    ["engagement", before?.engagement, after.engagement],
    ["authorized_by", before?.authorized_by, after.authorized_by],
    ["authorization_ref", before?.authorization_ref, after.authorization_ref],
    ["scope.excluded_services", before?.scope.excluded_services ?? [], after.scope.excluded_services ?? []],
    ["rules_of_engagement.no_dos", before?.rules_of_engagement.no_dos, after.rules_of_engagement.no_dos],
    ["rules_of_engagement.max_rps", before?.rules_of_engagement.max_rps, after.rules_of_engagement.max_rps],
    ["rules_of_engagement.window", before?.rules_of_engagement.window, after.rules_of_engagement.window],
    ["rules_of_engagement.contact", before?.rules_of_engagement.contact, after.rules_of_engagement.contact],
    ["rules_of_engagement.validation", before?.rules_of_engagement.validation, after.rules_of_engagement.validation],
    ["rules_of_engagement.network", before?.rules_of_engagement.network, after.rules_of_engagement.network],
    ["rules_of_engagement.delegation", before?.rules_of_engagement.delegation, after.rules_of_engagement.delegation],
    ["rules_of_engagement.passive_osint", before?.rules_of_engagement.passive_osint, after.rules_of_engagement.passive_osint],
    ["rules_of_engagement.web_identities", before?.rules_of_engagement.web_identities, after.rules_of_engagement.web_identities],
    ["rules_of_engagement.credentials", before?.rules_of_engagement.credentials, after.rules_of_engagement.credentials],
    ["provenance", before?.provenance, after.provenance],
  ]
  for (const [field, from, to] of fields) {
    if (JSON.stringify(from ?? null) === JSON.stringify(to ?? null)) continue
    changed[field] = { from: from ?? null, to: to ?? null }
  }
  return {
    added_targets: [...targetAfter].filter((value) => !targetBefore.has(value)).sort(),
    removed_targets: [...targetBefore].filter((value) => !targetAfter.has(value)).sort(),
    added_excluded: [...excludedAfter].filter((value) => !excludedBefore.has(value)).sort(),
    removed_excluded: [...excludedBefore].filter((value) => !excludedAfter.has(value)).sort(),
    added_services: [...servicesAfter.entries()].filter(([key]) => !servicesBefore.has(key)).map(([, value]) => value),
    removed_services: [...servicesBefore.entries()].filter(([key]) => !servicesAfter.has(key)).map(([, value]) => value),
    added_resources: [...resourcesAfter].filter((value) => !resourcesBefore.has(value)).sort(),
    removed_resources: [...resourcesBefore].filter((value) => !resourcesAfter.has(value)).sort(),
    changed,
    changed_fields: Object.keys(changed),
  }
}

export function apply(manifest: ForkCyberScope.Manifest, patch: Patch): ForkCyberScope.Manifest {
  const domains = new Set(manifest.scope.domains.map(ForkCyberScope.normalize))
  const cidrs = new Set(manifest.scope.cidrs.map(ForkCyberScope.normalize))
  const excluded = new Set(manifest.scope.excluded.map(ForkCyberScope.normalize))
  for (const target of patch.add_targets ?? []) {
    const value = ForkCyberScope.normalize(target)
    if (value.includes("/")) cidrs.add(value)
    else domains.add(value)
  }
  for (const target of patch.remove_targets ?? []) {
    const value = ForkCyberScope.normalize(target)
    domains.delete(value)
    cidrs.delete(value)
  }
  for (const target of patch.exclude ?? []) excluded.add(ForkCyberScope.normalize(target))
  for (const target of patch.include ?? []) excluded.delete(ForkCyberScope.normalize(target))
  return {
    ...manifest,
    scope: { ...manifest.scope, domains: [...domains], cidrs: [...cidrs], excluded: [...excluded] },
    ...(patch.contact === undefined
      ? {}
      : { rules_of_engagement: { ...manifest.rules_of_engagement, contact: patch.contact } }),
  }
}
