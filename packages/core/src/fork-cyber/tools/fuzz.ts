export * as ForkCyberFuzzTools from "./fuzz.js"

// Legacy action schema for historical fuzz fixture tests. It is not registered as a native tool.

import { Schema } from "effect"

const identifier = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(256))
const url = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(8192))
const marker = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(200))
const Headers = Schema.Record(Schema.String, Schema.String).check(
  Schema.makeFilter((value) => Object.keys(value).length <= 32 || "At most 32 confirmation headers are supported"),
)

export const ProfileAction = Schema.Struct({
  action: Schema.Literal("profile"),
  profile: identifier,
  target: url,
  artifact: Schema.optional(identifier),
  obligation: Schema.optional(identifier),
})
export const ImportAction = Schema.Struct({
  action: Schema.Literal("import"),
  source: Schema.Literals(["zap", "burp", "restler"]),
  artifact: identifier,
  obligation: Schema.optional(identifier),
})
export const SequenceAction = Schema.Struct({
  action: Schema.Literal("sequence"),
  profile: Schema.optional(identifier),
  observation: Schema.optional(identifier),
  confirmation: Schema.Struct({
    url,
    method: Schema.optional(Schema.Literal("GET")),
    marker,
    headers: Schema.optional(Headers),
  }),
  obligation: Schema.optional(identifier),
}).check(
  Schema.makeFilter((value) => {
    if (value.profile === undefined && value.observation === undefined)
      return "A sequence requires a recorded observation artifact or a profile id"
    if (value.profile !== undefined && value.observation !== undefined)
      return "A sequence accepts either a recorded observation artifact or a profile id, not both"
    return true
  }),
)
export const Action = Schema.Union([ProfileAction, ImportAction, SequenceAction])
export type Action = typeof Action.Type
