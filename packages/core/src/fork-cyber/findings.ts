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

export const Validation = Schema.Struct({
  task: text,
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
