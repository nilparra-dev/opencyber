export * as ForkCyberChains from "./chains.js"

import { Schema } from "effect"

// Fixed predicate vocabulary for finding conditions (coverage-runtime.md section 4.8). A predicate is a short,
// literal statement about access, state or network position; free text, patterns and paths are not accepted.
// Exact string equality connects one finding's postcondition to the next finding's precondition. The list is a
// subset of all plausible predicates and it is closed: adding one is a reviewed code change, not a model choice.
export const Predicate = Schema.Literals([
  "owner",
  "peer",
  "higher_role",
  "lower_role",
  "authenticated",
  "anonymous",
  "session",
  "object_read",
  "object_write",
  "field_write",
  "field_ignore",
  "internal_network",
  "external_network",
  "metadata_access",
  "credentials",
])
export type Predicate = typeof Predicate.Type

export const Predicates = Schema.Array(Predicate).check(Schema.isMaxLength(16))

// A link exists only when a declared postcondition is also a declared precondition. The result is sorted and
// deduplicated so a chain's recorded match is deterministic.
export function match(postconditions: readonly string[], preconditions: readonly string[]) {
  const next = new Set(preconditions)
  return [...new Set(postconditions)].filter((predicate) => next.has(predicate)).sort()
}
