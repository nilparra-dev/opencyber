export * as ForkCyberFindings from "./findings.js"

import { Schema } from "effect"
import { ForkCyberAdvice } from "./advice.js"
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
  // Legacy validation-task binding. New records reference executions directly instead of a stored task.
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

export type ReviewEvidence = {
  readonly finding: string
  readonly subject: string
  readonly verdict: string
  readonly reasons: string
  readonly control: string
  readonly control_evidence: readonly string[]
  readonly reviewer_session: string
  readonly reviewer_agent: string
  readonly created_at: number
}

export type MissingRequirement = { readonly code: string; readonly message: string }

// A projection of what still blocks confirmation and which review was evaluated. This mirrors the store gates
// only to explain them; the store remains the enforcing boundary.
export function confirmationState(input: {
  id: string
  status: "candidate" | "confirmed" | "discarded"
  revision: number
  evidence: readonly string[]
  validation: StoredValidation | null
  validation_author_session: string | null
  reviews: readonly ReviewEvidence[]
}):
  | {
      ready: boolean
      state: "confirmed" | "not_applicable" | "missing_requirements" | "ready"
      missing: MissingRequirement[]
      review_subject: string | null
      reviews: Array<ReviewEvidence & { independent: boolean | null; subject_matches_current: boolean; counts_as_support: boolean }>
    } {
  const validation = input.validation ? stripRecord(input.validation) : null
  const subject =
    validation === null
      ? null
      : ForkCyberAdvice.subject({
          finding: input.id,
          revision: input.revision,
          validation,
          evidence: input.evidence,
        })
  const reviews = input.reviews.map((review) => {
    const independent =
      input.validation_author_session === null ? null : review.reviewer_session !== input.validation_author_session
    const subjectMatches = subject !== null && review.subject === subject
    return {
      ...review,
      independent,
      subject_matches_current: subjectMatches,
      counts_as_support: independent === true && subjectMatches && review.verdict === "support",
    }
  })
  if (input.status === "discarded")
    return { ready: false, state: "not_applicable", missing: [], review_subject: subject, reviews }
  if (input.status === "confirmed")
    return { ready: true, state: "confirmed", missing: [], review_subject: subject, reviews }
  const missing: MissingRequirement[] = []
  if (input.evidence.length === 0)
    missing.push({
      code: "evidence",
      message: "Link at least one completed output artifact from this engagement to the candidate.",
    })
  if (validation === null) {
    missing.push({
      code: "validation",
      message: "Record validation bound to this candidate revision with findings.validate.",
    })
  } else {
    const record = input.validation?.record
    if (record && record.revision !== input.revision)
      missing.push({
        code: "validation_revision",
        message: `Recorded validation belongs to revision ${record.revision}, not current revision ${input.revision}.`,
      })
    const result = record?.result ?? validation.result ?? "supported"
    if (result !== "supported")
      missing.push({
        code: "validation_result",
        message: `Validation result is ${result}; confirmation requires a supported result.`,
      })
    if (!validation.impact)
      missing.push({
        code: "impact",
        message: "Record demonstrated security impact in validation.impact, supported by the linked evidence.",
      })
    if (record) {
      const recorded = [...new Set(record.evidence)].sort()
      const current = [...new Set(input.evidence)].sort()
      if (JSON.stringify(recorded) !== JSON.stringify(current))
        missing.push({
          code: "validation_evidence",
          message: "Candidate evidence does not match the evidence recorded by the validation.",
        })
      if (
        validation.executions !== undefined &&
        JSON.stringify([...new Set(validation.executions)].sort()) !==
          JSON.stringify([...new Set(record.executions)].sort())
      )
        missing.push({
          code: "validation_executions",
          message: "Declared validation executions do not match the recorded validation executions.",
        })
    }
    const support = reviews.some((review) => review.counts_as_support)
    if (!support) {
      const verdicts = reviews
        .filter((review) => review.subject_matches_current)
        .map((review) => `${review.verdict}${review.independent === false ? " (author session)" : ""}`)
      missing.push({
        code: "independent_review",
        message:
          verdicts.length === 0
            ? "No review matches the current revision, validation and evidence. Record an independent support review with findings review."
            : `Evaluated reviews for the current subject do not include an independent support verdict (${verdicts.join(", ")}).`,
      })
    }
  }
  return {
    ready: missing.length === 0,
    state: missing.length === 0 ? "ready" : "missing_requirements",
    missing,
    review_subject: subject,
    reviews,
  }
}
