export * as ForkCyberAdviceTools from "./advice.js"

// Legacy storage helper for reading and building historical advice rows. It is not registered as a native tool.

import { Effect, Schema } from "effect"
import { ForkCyberChains } from "../chains.js"
import { ForkCyberLanguage } from "../language.js"
import { ForkCyberStore } from "../store.js"

const identifier = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(256))
const text = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(4000), Schema.isPattern(/\S/)).annotate({
  description: ForkCyberLanguage.prose,
})

export const Siblings = Schema.Struct({ action: Schema.Literal("siblings"), finding: identifier })
export type Siblings = typeof Siblings.Type

export const Conditions = Schema.Struct({
  action: Schema.Literal("conditions"),
  finding: identifier,
  preconditions: ForkCyberChains.Predicates,
  postconditions: ForkCyberChains.Predicates,
})
export const Define = Schema.Struct({
  action: Schema.Literal("define"),
  title: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(200)).annotate({
    description: `Chain title. ${ForkCyberLanguage.prose}`,
  }),
  nodes: Schema.Array(identifier).check(Schema.isMinLength(2), Schema.isMaxLength(8)),
})
export const Link = Schema.Struct({
  action: Schema.Literal("link"),
  chain: identifier,
  from: identifier,
  to: identifier,
  evidence: identifier,
  note: Schema.optional(text),
})
export const Read = Schema.Struct({ action: Schema.Literal("read"), id: Schema.optional(identifier) })
export const Chain = Schema.Union([Conditions, Define, Link, Read])
export type Chain = typeof Chain.Type

type Store = Effect.Success<ReturnType<typeof ForkCyberStore.open>>
export type Assessment = { owner: string; session: string; agent: string }

export const variants = Effect.fn("ForkCyberAdviceTools.variants")(function* (
  store: Store,
  assessment: Assessment,
  input: Siblings,
) {
  return yield* store.advice.variants(assessment.owner, input.finding)
})

export const chain = Effect.fn("ForkCyberAdviceTools.chain")(function* (
  store: Store,
  assessment: Assessment,
  input: Chain,
) {
  if (input.action === "conditions")
    return yield* store.advice.conditions(assessment.owner, input.finding, input)
  if (input.action === "define") return yield* store.advice.defineChain(assessment.owner, input)
  if (input.action === "link") return yield* store.advice.linkChain(assessment.owner, input)
  return yield* store.advice.chains(assessment.owner, input.id)
})
