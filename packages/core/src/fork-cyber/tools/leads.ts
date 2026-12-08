export * as ForkCyberLeadTools from "./leads.js"

import { Effect } from "effect"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberLeads } from "../leads.js"
import { ForkCyberToolRuntime } from "./runtime.js"

export const register = Effect.fnUntraced(function* (runtime: ForkCyberToolRuntime.Runtime) {
  const ctx = runtime.context
  const store = runtime.store
  const topLevel = runtime.topLevel

  yield* ctx.tool.transform((editor) => {
    editor.add({
      name: "cyber_leads",
      options: { codemode: false },
      input: ForkCyberLeads.Action,
      description:
        'Keep the durable lead ledger. add records one hypothesis with the asset, procedure and an optional next action; update changes its status, evidence, next action or note; list returns the latest state of recent leads, open and high-priority first. The ledger is stored as notes, so it survives compaction and appears in the session context. Use it after every failed attempt: record what was tested and what to try next. The loop guard stops the third identical result, so mark that lead blocked and move to another avenue. Example: {"action":"add","asset":"10.129.165.128:8443","hypothesis":"the kiosk accepts a forged badge","procedure":"scan a generated Code128","priority":2}.',
      execute: (input, context) =>
        Effect.gen(function* () {
          if (
            input.action !== "list" &&
            ["cyber-report", "cyber-critic", "cyber-code-review"].includes(context.agent)
          )
            return yield* Effect.fail(new Error("This read-only agent can only list leads"))
          const owner = yield* topLevel(context.sessionID)
          const notes = yield* store.notes(owner, Number.MAX_SAFE_INTEGER, 500)
          const leads = ForkCyberLeads.latest(notes)
          if (input.action === "list") {
            const filtered = input.status === undefined ? leads : leads.filter((lead) => lead.status === input.status)
            return { content: JSON.stringify({ leads: filtered, count: filtered.length }) }
          }
          if (input.action === "add") {
            const lead = ForkCyberLeads.add(input)
            yield* store.append(owner, JSON.stringify(lead), `lead:${lead.id}:${crypto.randomUUID()}`)
            return { content: JSON.stringify({ lead }) }
          }
          const current = leads.find((lead) => lead.id === input.id)
          if (current === undefined)
            return yield* Effect.fail(
              new ForkCyberDiagnostics.Failure({
                category: "input",
                operation: "cyber_leads",
                message: `No lead ${input.id} exists in this engagement`,
                target_started: false,
                effects: "not_started",
                recovery: "Call cyber_leads with action list and use one of the returned ids.",
              }),
            )
          for (const artifact of input.evidence ?? []) {
            const result = yield* store.readArtifact(owner, artifact).pipe(Effect.result)
            if (result._tag === "Failure")
              return yield* Effect.fail(
                new ForkCyberDiagnostics.Failure({
                  category: "evidence",
                  operation: "cyber_leads",
                  message: `Evidence ${artifact} is not an artifact in this engagement`,
                  target_started: false,
                  effects: "not_started",
                  recovery: "Use an artifact ID returned by an execution in this engagement.",
                }),
              )
          }
          const lead = ForkCyberLeads.update(current, input)
          yield* store.append(owner, JSON.stringify(lead), `lead:${lead.id}:${crypto.randomUUID()}`)
          return { content: JSON.stringify({ lead }) }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_leads"))),
    })
  })
})
