export * as ForkCyberAdvice from "./advice.js"

import { createHash } from "node:crypto"
import { Schema } from "effect"

// A critic verdict is evidence about a finding, never a finding state (coverage-runtime.md section 4.7). Only a
// support verdict from an independent session lets a finding be confirmed.
export const Verdict = Schema.Literals(["support", "refute", "inconclusive"])
export type Verdict = typeof Verdict.Type

// Recursive key sorting makes the digest independent of object construction order. Array order is kept except for
// evidence ids, which the confirmation gate treats as a set: they are deduplicated and sorted before hashing.
function sort(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sort)
  if (typeof value === "object" && value !== null) {
    const record = value as Record<string, unknown>
    return Object.fromEntries(
      Object.keys(record)
        .sort()
        .map((key) => [key, sort(record[key])]),
    )
  }
  return value
}

export type Subject = {
  finding: string
  revision: number
  validation: unknown
  evidence: readonly string[]
}

// The subject binds one review to the exact finding revision, validation record and evidence ids. The store
// computes it from stored or proposed content; a model never supplies a subject.
export function subject(input: Subject) {
  return createHash("sha256")
    .update(JSON.stringify(sort([input.finding, input.revision, input.validation ?? null, [...new Set(input.evidence)].sort()])))
    .digest("hex")
}
