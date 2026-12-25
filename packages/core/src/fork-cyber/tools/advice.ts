export * as ForkCyberAdviceTools from "./advice.js"

import { Effect, Schema } from "effect"
import { ForkCyberAdvice } from "../advice.js"
import { ForkCyberChains } from "../chains.js"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberFindings } from "../findings.js"
import { ForkCyberLanguage } from "../language.js"
import { ForkCyberRoles } from "../roles.js"
import { ForkCyberStore } from "../store.js"
import { ForkCyberToolRuntime } from "./runtime.js"

const identifier = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(256))
const text = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(4000), Schema.isPattern(/\S/)).annotate({
  description: ForkCyberLanguage.prose,
})
const revision = Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(1))

export const Review = Schema.Struct({
  action: Schema.Literal("review"),
  finding: identifier,
  revision,
  validation: ForkCyberFindings.Validation,
  evidence: Schema.Array(identifier).check(Schema.isMinLength(1), Schema.isMaxLength(32)),
  verdict: ForkCyberAdvice.Verdict,
  reasons: text,
  control: Schema.optional(text),
  control_evidence: Schema.optional(Schema.Array(identifier).check(Schema.isMaxLength(32))),
})
export type Review = typeof Review.Type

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

function refuse(tool: string, agent: string) {
  return new ForkCyberDiagnostics.Failure({
    category: "capability",
    operation: tool,
    message: `Phase ${agent} cannot execute ${tool}`,
    target_started: false,
    effects: "not_started",
    recovery: `Use a role that lists ${tool}.`,
  })
}

export const review = Effect.fn("ForkCyberAdviceTools.review")(function* (
  store: Store,
  assessment: Assessment,
  input: Review,
) {
  if (!ForkCyberRoles.allowed(assessment.agent, "cyber_critic"))
    return yield* Effect.fail(refuse("cyber_critic", assessment.agent))
  return yield* store.advice.review(
    assessment.owner,
    { session: assessment.session, agent: assessment.agent },
    input,
  )
})

export const variants = Effect.fn("ForkCyberAdviceTools.variants")(function* (
  store: Store,
  assessment: Assessment,
  input: Siblings,
) {
  if (!ForkCyberRoles.allowed(assessment.agent, "cyber_variants"))
    return yield* Effect.fail(refuse("cyber_variants", assessment.agent))
  return yield* store.advice.variants(assessment.owner, input.finding)
})

export const chain = Effect.fn("ForkCyberAdviceTools.chain")(function* (
  store: Store,
  assessment: Assessment,
  input: Chain,
) {
  if (!ForkCyberRoles.allowed(assessment.agent, "cyber_chain"))
    return yield* Effect.fail(refuse("cyber_chain", assessment.agent))
  if (input.action === "conditions")
    return yield* store.advice.conditions(assessment.owner, input.finding, input)
  if (input.action === "define") return yield* store.advice.defineChain(assessment.owner, input)
  if (input.action === "link") return yield* store.advice.linkChain(assessment.owner, input)
  return yield* store.advice.chains(assessment.owner, input.id)
})

export const register = Effect.fnUntraced(function* (runtime: ForkCyberToolRuntime.Runtime) {
  const context = runtime.context
  const permission = runtime.permission
  const store = runtime.store
  const topLevel = runtime.topLevel

  yield* context.tool.transform((editor) => {
    editor.add({
      name: "cyber_critic",
      options: { codemode: false },
      input: Review,
      description:
        'Record an independent critic review before a finding can be confirmed. New reviews use findings review; this legacy tool accepts explicit validation and evidence ids and binds a support, refute or inconclusive verdict to the exact finding revision, validation record and evidence ids; the store computes the subject, so a later confirmation with different content is refused. A support verdict requires control text describing the healthy behavior checked; control_evidence optionally names completed outputs from this engagement and cannot be invented. The reviewer session must differ from the validation author session. This tool never sends traffic, never confirms a finding and never changes severity or scope. Example: {"action":"review","finding":"finding-id","revision":1,"validation":{"task":"obligation:abc","asset":"https://app.test/items/{id}","method":"dynamic","identity":"peer account","expected":"denied","observed":"owner marker returned","impact":"peer reads another account object","controls":"owner route allowed; anonymous denied","reproduction":"repeat the recorded read as the peer","remediation":"check object ownership"},"evidence":["output-artifact-id"],"verdict":"support","reasons":"Reproduced from the stored output and the control denied the peer","control":"The owner request succeeded and the anonymous request was denied"}.',
      execute: (input, tool) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(tool.sessionID)
          yield* permission.assert({
            action: "cyber_critic",
            resources: [owner],
            save: [owner],
            sessionID: tool.sessionID,
            agent: tool.agent,
            source: { type: "tool", messageID: tool.messageID, id: tool.id },
          })
          return {
            content: JSON.stringify(
              yield* review(store, { owner, session: tool.sessionID, agent: tool.agent }, input),
            ),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_critic"))),
    })

    editor.add({
      name: "cyber_variants",
      options: { codemode: false },
      input: Siblings,
      description:
        'Run deterministic variant analysis for a finding. siblings reads the finding validation task, requires an obligation:<id> task key, compiles the current obligations, and links current obligations with the same reviewed rule and class on other assets in finding_variant. It returns sibling obligation ids, asset labels and derived states, or available:false with the reason when no obligation-backed task exists. It never sends traffic, never creates or confirms findings and never guesses a rule, class, path or asset. Example: {"action":"siblings","finding":"finding-id"}.',
      execute: (input, tool) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(tool.sessionID)
          yield* permission.assert({
            action: "cyber_variants",
            resources: [owner],
            save: [owner],
            sessionID: tool.sessionID,
            agent: tool.agent,
            source: { type: "tool", messageID: tool.messageID, id: tool.id },
          })
          return {
            content: JSON.stringify(
              yield* variants(store, { owner, session: tool.sessionID, agent: tool.agent }, input),
            ),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_variants"))),
    })

    editor.add({
      name: "cyber_chain",
      options: { codemode: false },
      input: Chain,
      description:
        'Build and read finding chains without changing a finding. conditions records or replaces a confirmed finding preconditions and postconditions from the fixed predicate vocabulary. define creates an ordered chain of two to eight confirmed findings. link fills one consecutive link with mandatory evidence already recorded on an endpoint finding and succeeds only when a postcondition equals a precondition exactly. read returns chains, nodes, links and status: validated only when every consecutive link has evidence and a matching predicate; otherwise described. A chain is never a finding and never changes status, severity or scope. The model cannot supply a predicate outside the vocabulary, an asset or a rule. Example: {"action":"define","title":"Read then write","nodes":["finding-a","finding-b"]}, then {"action":"link","chain":"chain-id","from":"finding-a","to":"finding-b","evidence":"artifact-id","note":"read output used to reach the write"}.',
      execute: (input, tool) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(tool.sessionID)
          yield* permission.assert({
            action: "cyber_chain",
            resources: [owner],
            save: [owner],
            sessionID: tool.sessionID,
            agent: tool.agent,
            source: { type: "tool", messageID: tool.messageID, id: tool.id },
          })
          return {
            content: JSON.stringify(
              yield* chain(store, { owner, session: tool.sessionID, agent: tool.agent }, input),
            ),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_chain"))),
    })
  })
})
