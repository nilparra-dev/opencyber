export * as ForkCyberObligationsTools from "./obligations.js"

// Legacy storage helper for reading and building historical obligation rows. It is not registered as a native tool.

import { Effect, Schema } from "effect"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberLanguage } from "../language.js"
import { ForkCyberRulePacks } from "../rule-packs.js"
import { ForkCyberStore } from "../store.js"

const text = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(2000), Schema.isPattern(/\S/)).annotate({
  description: ForkCyberLanguage.prose,
})
const identifier = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(256))
const revision = Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(1))
const offset = Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(0)))
const evidence = Schema.Array(identifier).check(Schema.isMinLength(1), Schema.isMaxLength(32))

export const Compile = Schema.Struct({ action: Schema.Literal("compile") })
export const List = Schema.Struct({
  action: Schema.Literal("list"),
  class: Schema.optional(ForkCyberRulePacks.Class),
  asset: Schema.optional(identifier),
  include_superseded: Schema.optional(Schema.Boolean),
  offset,
})
export const Get = Schema.Struct({ action: Schema.Literal("get"), id: identifier })
export const Claim = Schema.Struct({ action: Schema.Literal("claim"), id: identifier, revision })
export const Complete = Schema.Struct({
  action: Schema.Literal("complete"),
  id: identifier,
  revision,
  outcome: Schema.Literals(["observed", "supported", "refuted", "inconclusive"]),
  rationale: text,
  evidence,
})
export const Block = Schema.Struct({
  action: Schema.Literal("block"),
  id: identifier,
  revision,
  reason: text,
})
export const Report = Schema.Struct({ action: Schema.Literal("report"), offset })
export const Action = Schema.Union([Compile, List, Get, Claim, Complete, Block, Report])
export type Action = typeof Action.Type

type Store = Effect.Success<ReturnType<typeof ForkCyberStore.open>>
export type Assessment = { owner: string; session: string; agent: string }

function refuse(message: string, recovery: string) {
  return new ForkCyberDiagnostics.Failure({
    category: "capability",
    operation: "cyber_obligations",
    message,
    target_started: false,
    effects: "not_started",
    recovery,
  })
}

function evidenceFailure(message: string, recovery: string, details?: Record<string, string | number | null>) {
  return new ForkCyberDiagnostics.Failure({
    category: "evidence",
    operation: "cyber_obligations.complete",
    message,
    target_started: false,
    effects: "not_started",
    recovery,
    ...(details === undefined ? {} : { details }),
  })
}

// An authz completion is accepted only with the summary produced by the same task's cyber_authz execution. The
// summary must carry a passing healthy control and the same oracle result; that keeps a model's prose from
// converting a control failure or anonymous access into BOLA/BFLA.
const requireAuthzSummary = Effect.fnUntraced(function* (
  store: Store,
  assessment: Assessment,
  obligation: { id: string; class: string },
  input: typeof Complete.Type,
) {
  if (obligation.class !== "authz_object" && obligation.class !== "authz_function") return
  if (input.outcome === "observed")
    return yield* Effect.fail(
      evidenceFailure(
        "Authorization obligations complete as supported, refuted or inconclusive; an observation is not an oracle result",
        "Use cyber_authz.matrix and complete with the oracle result recorded in its summary.",
      ),
    )
  const summary = yield* store.obligations.authzSummary(assessment.owner, input.evidence)
  if (!summary)
    return yield* Effect.fail(
      evidenceFailure(
        "Authorization completion requires an opencyber-authz-v1 summary artifact from this task",
        "Claim the obligation, run cyber_authz.matrix with a healthy control, and include its output artifact in completion evidence.",
        { obligation: obligation.id, class: obligation.class },
      ),
    )
  if (summary.class !== obligation.class)
    return yield* Effect.fail(
      evidenceFailure(
        "The authorization summary class does not match the obligation class",
        "Use the matrix class recorded by the obligation and rerun it.",
        { obligation_class: obligation.class, summary_class: summary.class },
      ),
    )
  if (!summary.healthy_control.passed)
    return yield* Effect.fail(
      evidenceFailure(
        "The authorization summary has no passing healthy control",
        "Fix the healthy control and rerun cyber_authz.matrix; a control failure cannot complete an obligation.",
        { obligation: obligation.id, control: summary.healthy_control.reason },
      ),
    )
  if (summary.oracle !== input.outcome)
    return yield* Effect.fail(
      evidenceFailure(
        "The completion outcome does not match the authorization oracle",
        "Complete with the oracle result recorded in the summary, or rerun the matrix.",
        { obligation: obligation.id, oracle: summary.oracle, outcome: input.outcome },
      ),
    )
})

export const run = Effect.fn("ForkCyberObligationsTools.run")(function* (
  store: Store,
  assessment: Assessment,
  input: Action,
) {
  if (assessment.agent === "cyber-report" && !["list", "get", "report"].includes(input.action))
    return yield* Effect.fail(
      refuse("The reporting agent can only read obligations", "Read obligations and report their compiled coverage."),
    )
  if (input.action === "compile") return yield* store.obligations.compile(assessment.owner)
  if (input.action === "list")
    return yield* store.obligations.list(assessment.owner, {
      ...(input.class === undefined ? {} : { class: input.class }),
      ...(input.asset === undefined ? {} : { asset: input.asset }),
      ...(input.include_superseded === undefined ? {} : { includeSuperseded: input.include_superseded }),
      ...(input.offset === undefined ? {} : { offset: input.offset }),
    })
  if (input.action === "get") return yield* store.obligations.get(assessment.owner, input.id)
  if (input.action === "report") return yield* store.obligations.report(assessment.owner, input.offset)

  const obligation = yield* store.obligations.current(assessment.owner, input.id)
  if (!obligation)
    return yield* Effect.fail(
      refuse(
        "Obligation not found in this engagement or already superseded",
        "Compile obligations again and use a current obligation id.",
      ),
    )
  const key = store.obligations.taskKey(obligation.id)
  const actor = { owner: assessment.owner, session: assessment.session, agent: assessment.agent }
  if (input.action === "claim")
    return yield* store.coordination.run(actor, { action: "claim", key, revision: input.revision }, { reserved: true })
  if (input.action === "block") {
    const result = yield* store.coordination.run(
      actor,
      { action: "block", key, revision: input.revision, reason: input.reason },
      { reserved: true },
    )
    yield* store.obligations.recordUnknown(assessment.owner, {
      obligation: obligation.id,
      asset: obligation.asset,
      class: obligation.class,
      reason: "blocked",
      blocker: input.reason,
      next_action:
        "Resolve the blocker or create an explicit retry with the operator's authorization; blocked work is never replayed automatically.",
      source: "execution",
    })
    return result
  }
  yield* requireAuthzSummary(store, assessment, obligation, input)
  const result = yield* store.coordination.run(
    actor,
    {
      action: "complete",
      key,
      revision: input.revision,
      outcome: input.outcome,
      rationale: input.rationale,
      evidence: input.evidence,
    },
    { reserved: true },
  )
  if (input.outcome === "inconclusive")
    yield* store.obligations.recordUnknown(assessment.owner, {
      obligation: obligation.id,
      asset: obligation.asset,
      class: obligation.class,
      reason: "inconclusive",
      blocker: input.rationale,
      next_action:
        "Collect the missing runtime dimension or control and create an explicit successor obligation. Inconclusive is not a refutation.",
      source: "execution",
    })
  return result
})
