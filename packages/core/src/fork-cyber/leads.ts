export * as ForkCyberLeads from "./leads.js"

import { Option, Schema } from "effect"

// A lead is the durable hypothesis ledger. It lives in the existing note table as JSON, so it needs no new migration
// and appears in the session notes the model already receives.
export const Status = Schema.Literals(["new", "testing", "confirmed", "refuted", "blocked"])
export type Status = typeof Status.Type

const Text = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(4000))
const Priority = Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 1, maximum: 5 }))
const Evidence = Schema.Array(Schema.String.check(Schema.isMaxLength(256))).check(Schema.isMaxLength(64))

export const Lead = Schema.Struct({
  id: Schema.String.check(Schema.isPattern(/^lead-[a-f0-9]{8,32}$/)),
  asset: Text,
  hypothesis: Text,
  procedure: Text,
  status: Status,
  priority: Priority,
  evidence: Evidence,
  next_action: Schema.optional(Text),
  note: Schema.optional(Text),
  created_at: Schema.Number,
  updated_at: Schema.Number,
})
export type Lead = typeof Lead.Type

const Add = Schema.Struct({
  action: Schema.Literal("add"),
  asset: Text,
  hypothesis: Text,
  procedure: Text,
  priority: Schema.optional(Priority),
  next_action: Schema.optional(Text),
})
const Update = Schema.Struct({
  action: Schema.Literal("update"),
  id: Schema.String.check(Schema.isPattern(/^lead-[a-f0-9]{8,32}$/)),
  status: Schema.optional(Status),
  evidence: Schema.optional(Evidence),
  next_action: Schema.optional(Text),
  note: Schema.optional(Text),
})
const List = Schema.Struct({
  action: Schema.Literal("list"),
  status: Schema.optional(Status),
})
export const Action = Schema.Union([Add, Update, List])
export type Action = typeof Action.Type

const decode = Schema.decodeUnknownOption(Schema.fromJsonString(Lead))
const rank: Record<Status, number> = { testing: 0, new: 1, blocked: 2, confirmed: 3, refuted: 4 }

// Notes arrive newest first. The latest record for an id wins, then open and high-priority leads sort first.
export function latest(notes: ReadonlyArray<{ content: string }>): Lead[] {
  const seen = new Map<string, Lead>()
  for (const note of notes) {
    const lead = Option.getOrUndefined(decode(note.content))
    if (lead === undefined || seen.has(lead.id)) continue
    seen.set(lead.id, lead)
  }
  return [...seen.values()].sort(
    (left, right) =>
      rank[left.status] - rank[right.status] || right.priority - left.priority || right.updated_at - left.updated_at,
  )
}

export function add(
  input: typeof Add.Type,
  now = Date.now(),
  id = `lead-${crypto.randomUUID().replaceAll("-", "").slice(0, 12)}`,
): Lead {
  return {
    id,
    asset: input.asset,
    hypothesis: input.hypothesis,
    procedure: input.procedure,
    status: "new",
    priority: input.priority ?? 3,
    evidence: [],
    next_action: input.next_action,
    created_at: now,
    updated_at: now,
  }
}

export function update(current: Lead, input: typeof Update.Type, now = Date.now()): Lead {
  return {
    ...current,
    status: input.status ?? current.status,
    evidence: input.evidence ?? current.evidence,
    next_action: input.next_action ?? current.next_action,
    note: input.note ?? current.note,
    updated_at: now,
  }
}
