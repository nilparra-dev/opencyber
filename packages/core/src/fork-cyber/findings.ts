export * as ForkCyberFindings from "./findings.js"

import { Schema } from "effect"
import { ForkCyberLanguage } from "./language.js"

const text = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(4000), Schema.isPattern(/\S/)).annotate({
  description: ForkCyberLanguage.prose,
})

const reference = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(2048))

export const Metadata = Schema.Struct({
  severity: Schema.optional(Schema.Literals(["critical", "high", "medium", "low", "info"])),
  cwe: Schema.optional(Schema.String.check(Schema.isPattern(/^CWE-[0-9]{1,6}$/))),
  cvss: Schema.optional(
    Schema.String.check(
      Schema.isPattern(/^CVSS:(3\.1|4\.0)\/[A-Za-z0-9:/.()-]+$/),
      Schema.isMaxLength(512),
    ),
  ),
  cvss_score: Schema.optional(Schema.Number.check(Schema.isBetween({ minimum: 0, maximum: 10 }))),
  confidence: Schema.optional(Schema.Number.check(Schema.isBetween({ minimum: 0, maximum: 1 }))),
  dedupe_key: Schema.optional(Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(200))),
  remediation: Schema.optional(text),
  references: Schema.optional(Schema.Array(reference).check(Schema.isMaxLength(32))),
})
export type Metadata = typeof Metadata.Type

// CVSS bands are fixed by the specification; a low finding with a 5.3 score is a reporting error, not a judgement
// call. Info findings carry no score because there is no demonstrated impact to rate.
const bands: Record<NonNullable<Metadata["severity"]>, { minimum: number; maximum: number }> = {
  critical: { minimum: 9.0, maximum: 10 },
  high: { minimum: 7.0, maximum: 8.9 },
  medium: { minimum: 4.0, maximum: 6.9 },
  low: { minimum: 0.1, maximum: 3.9 },
  info: { minimum: 0, maximum: 0 },
}

export function cvssIssue(metadata: Metadata) {
  if (metadata.severity === undefined || metadata.cvss_score === undefined) return undefined
  const band = bands[metadata.severity]
  if (metadata.cvss_score < band.minimum || metadata.cvss_score > band.maximum)
    return `CVSS ${metadata.cvss_score} does not match severity ${metadata.severity}; expected ${band.minimum}-${band.maximum}`
  return undefined
}

export const ValidationResult = Schema.Literals(["supported", "refuted", "inconclusive", "observed"])
export type ValidationResult = typeof ValidationResult.Type

// Internal validation record attached to a candidate or confirmed finding. It preserves the validator's
// session and agent (derived from the recorded executions, never supplied by the model), the candidate
// revision it validated, the result and the execution references used as evidence.
export const ValidationRecord = Schema.Struct({
  author: Schema.Struct({ session: Schema.String, agent: Schema.String }),
  revision: Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(1)),
  result: ValidationResult,
  executions: Schema.Array(Schema.String),
  evidence: Schema.Array(Schema.String),
})
export type ValidationRecord = typeof ValidationRecord.Type

export const Validation = Schema.Struct({
  // Legacy validation-task binding. New records reference executions directly instead of a cyber_tasks task.
  task: Schema.optional(text),
  executions: Schema.optional(
    Schema.Array(Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(256))).check(
      Schema.isMinLength(1),
      Schema.isMaxLength(32),
    ),
  ),
  result: Schema.optional(ValidationResult),
  asset: text,
  method: Schema.Literals(["dynamic", "static", "configuration"]),
  identity: text,
  expected: text,
  observed: text,
  impact: Schema.optional(text).annotate({
    description:
      "Demonstrated security impact supported by the linked evidence. Required for confirmation; header observations and assumed access to protected data do not establish impact.",
  }),
  controls: text,
  reproduction: text,
  remediation: text,
})
export type Validation = typeof Validation.Type

export const StoredValidation = Schema.Struct({ ...Validation.fields, record: Schema.optional(ValidationRecord) })
export type StoredValidation = typeof StoredValidation.Type

export function stripRecord(value: StoredValidation): Validation {
  const { record: _record, ...validation } = value
  return validation
}
