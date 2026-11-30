export * as ForkCyberInteract from "./interact.js"

import { Effect, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { ForkCyberDiagnostics } from "./diagnostics.js"
import { ForkCyberRedaction } from "./redaction.js"

// DNS, HTTP and SMTP are the callback channels an operator listener may report. The SQL CHECK repeats this
// list so a write that bypasses the schema cannot record an unknown protocol.
export const protocols = ["dns", "http", "smtp"] as const
export const Protocol = Schema.Literals(protocols)
export type Protocol = typeof Protocol.Type

export const DEFAULT_LIFETIME_MS = 60 * 60 * 1000
// A token that lives for a whole day is a standing capability. One day is enough for a callback to arrive
// and short enough that a leaked payload stops working.
export const MAX_LIFETIME_MS = 24 * 60 * 60 * 1000
export const DEFAULT_POLL = 25
export const MAX_POLL = 100
export const MAX_PAYLOAD_PREVIEW = 4096
// Redaction scans this bounded input; the raw callback belongs in an artifact, not in the preview.
const MAX_PAYLOAD_INPUT = 16 * 1024

const Owner = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(200))
export const CorrelationKey = Schema.String.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(200),
  Schema.isPattern(/^[a-zA-Z0-9._:/-]+$/),
)
export const TokenIdentifier = Schema.String.check(Schema.isPattern(/^[0-9a-f]{32}$/))
const Source = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(200))
const Artifact = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(200))
const Timestamp = Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(0))
const Lifetime = Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 1, maximum: MAX_LIFETIME_MS }))
const Cursor = Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(0))
const Limit = Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 1, maximum: MAX_POLL }))

// A token is scoped to one engagement and one correlation key. The listener resolves the token before it
// knows which engagement received the callback, so the identifier is globally unique and never reused.
export const Token = Schema.Struct({
  owner: Owner,
  id: TokenIdentifier,
  correlation_key: CorrelationKey,
  created_at: Timestamp,
  expires_at: Timestamp,
})
export type Token = typeof Token.Type

export const Issue = Schema.Struct({
  owner: Owner,
  correlation_key: CorrelationKey,
  lifetime_ms: Schema.optional(Lifetime),
})
export type Issue = typeof Issue.Type

export const Register = Schema.Struct({
  owner: Owner,
  token: TokenIdentifier,
  protocol: Protocol,
  source: Source,
  // When the callback itself carries the key, comparing it here prevents a listener from attaching an
  // interaction to the wrong probe. Without it the token's key is authoritative.
  correlation_key: Schema.optional(CorrelationKey),
  payload: Schema.optional(Schema.String),
  artifact: Schema.optional(Artifact),
  received_at: Schema.optional(Timestamp),
})
export type Register = typeof Register.Type

export const Interaction = Schema.Struct({
  seq: Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(1)),
  owner: Owner,
  token: TokenIdentifier,
  correlation_key: CorrelationKey,
  protocol: Protocol,
  source: Source,
  received_at: Timestamp,
  payload_preview: Schema.String,
  artifact: Schema.NullOr(Artifact),
})
export type Interaction = typeof Interaction.Type

export const Poll = Schema.Struct({
  owner: Owner,
  after: Cursor,
  protocol: Schema.optional(Protocol),
  limit: Schema.optional(Limit),
})
export type Poll = typeof Poll.Type

// Actions for the future cyber_interact tool. A listener never calls this schema: it calls register directly
// from the operator-controlled process that owns the public endpoint.
export const Action = Schema.Union([
  Schema.Struct({
    action: Schema.Literal("issue"),
    correlation_key: CorrelationKey,
    lifetime_ms: Schema.optional(Lifetime),
  }),
  Schema.Struct({ action: Schema.Literal("list") }),
  Schema.Struct({
    action: Schema.Literal("poll"),
    after: Schema.optional(Cursor),
    protocol: Schema.optional(Protocol),
    limit: Schema.optional(Limit),
  }),
])
export type Action = typeof Action.Type

export type RecordedInteraction = Omit<Interaction, "seq">

// Storage is injected so tests and the listener can use an in-memory store while the managed database uses
// SQLite. The callback row copies correlation_key so it remains meaningful after its token is swept.
export type Store = {
  insertToken(token: Token): Effect.Effect<void, Error>
  findToken(id: string): Effect.Effect<Token | undefined, Error>
  listTokens(owner: string): Effect.Effect<ReadonlyArray<Token>, Error>
  recordInteraction(interaction: RecordedInteraction): Effect.Effect<Interaction, Error>
  listInteractions(input: {
    owner: string
    after: number
    protocol?: Protocol
    limit: number
  }): Effect.Effect<ReadonlyArray<Interaction>, Error>
  expireTokens(owner: string, before: number): Effect.Effect<number, Error>
}

export function memory(): Store {
  const tokens = new Map<string, Token>()
  const interactions: Interaction[] = []
  let cursor = 0
  return {
    insertToken: (token) =>
      Effect.suspend(() => {
        if (tokens.has(token.id)) return Effect.fail(new Error("Interaction token identifier already exists"))
        tokens.set(token.id, { ...token })
        return Effect.void
      }),
    findToken: (id) =>
      Effect.sync(() => {
        const token = tokens.get(id)
        return token === undefined ? undefined : { ...token }
      }),
    listTokens: (owner) =>
      Effect.sync(() =>
        [...tokens.values()]
          .filter((token) => token.owner === owner)
          .sort(
            (left, right) =>
              left.created_at - right.created_at || (left.id < right.id ? -1 : left.id > right.id ? 1 : 0),
          )
          .map((token) => ({ ...token })),
      ),
    recordInteraction: (input) =>
      Effect.sync(() => {
        cursor += 1
        const interaction = { ...input, seq: cursor }
        interactions.push(interaction)
        return { ...interaction }
      }),
    listInteractions: (input) =>
      Effect.sync(() =>
        interactions
          .filter(
            (interaction) =>
              interaction.owner === input.owner &&
              interaction.seq > input.after &&
              (input.protocol === undefined || interaction.protocol === input.protocol),
          )
          .slice(0, input.limit)
          .map((interaction) => ({ ...interaction })),
      ),
    expireTokens: (owner, before) =>
      Effect.sync(() => {
        const expired = [...tokens.values()].filter((token) => token.owner === owner && token.expires_at <= before)
        for (const token of expired) tokens.delete(token.id)
        return expired.length
      }),
  }
}

// The version is explicit because parallel workstreams share store-migrations.ts. The default follows the
// surface graph migration (15); the orchestrator passes the resolved step number instead.
export function migrate(sql: SqlClient.SqlClient, version = 16) {
  return sql.withTransaction(
    Effect.gen(function* () {
      // The identifier is the primary key, not (owner, id): a listener resolves the token before it knows the
      // engagement, and a collision across engagements must fail rather than become two valid tokens.
      yield* sql`CREATE TABLE IF NOT EXISTS interact_token (
      id TEXT PRIMARY KEY,
      owner TEXT NOT NULL,
      correlation_key TEXT NOT NULL CHECK(length(correlation_key) > 0),
      created_at INTEGER NOT NULL CHECK(created_at >= 0),
      expires_at INTEGER NOT NULL CHECK(expires_at >= created_at))`
      yield* sql`CREATE INDEX IF NOT EXISTS interact_token_owner ON interact_token(owner, expires_at)`
      // No foreign key to interact_token: interactions outlive the token sweep, and their token column is kept
      // as provenance. The artifact reference stays inside one engagement when it is present.
      yield* sql`CREATE TABLE IF NOT EXISTS interact_callback (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      owner TEXT NOT NULL,
      token TEXT NOT NULL CHECK(length(token) > 0),
      correlation_key TEXT NOT NULL CHECK(length(correlation_key) > 0),
      protocol TEXT NOT NULL CHECK(protocol IN ('dns','http','smtp')),
      source TEXT NOT NULL CHECK(length(source) > 0),
      received_at INTEGER NOT NULL CHECK(received_at >= 0),
      payload_preview TEXT NOT NULL CHECK(length(payload_preview) <= ${sql.literal(String(MAX_PAYLOAD_PREVIEW))}),
      artifact TEXT,
      FOREIGN KEY(owner, artifact) REFERENCES artifact(owner, id))`
      yield* sql`CREATE INDEX IF NOT EXISTS interact_callback_owner ON interact_callback(owner, seq)`
      yield* sql`PRAGMA user_version = ${sql.literal(String(Math.trunc(version)))}`
    }),
  )
}

export function repository(sql: SqlClient.SqlClient): Store {
  return {
    insertToken: (token) =>
      sql`INSERT INTO interact_token(id, owner, correlation_key, created_at, expires_at)
      VALUES (${token.id}, ${token.owner}, ${token.correlation_key}, ${token.created_at}, ${token.expires_at})`.pipe(
        Effect.asVoid,
      ),
    findToken: (id) =>
      sql<Token>`SELECT owner, id, correlation_key, created_at, expires_at FROM interact_token WHERE id = ${id}`.pipe(
        Effect.map((rows) => rows[0]),
      ),
    listTokens: (owner) =>
      sql<Token>`SELECT owner, id, correlation_key, created_at, expires_at FROM interact_token
      WHERE owner = ${owner} ORDER BY created_at, id`,
    recordInteraction: (input) =>
      sql<{ seq: number }>`INSERT INTO interact_callback(
        owner, token, correlation_key, protocol, source, received_at, payload_preview, artifact)
      VALUES (${input.owner}, ${input.token}, ${input.correlation_key}, ${input.protocol}, ${input.source},
        ${input.received_at}, ${input.payload_preview}, ${input.artifact})
      RETURNING seq`.pipe(
        Effect.flatMap((rows) => {
          if (!rows[0]) return Effect.fail(new Error("Interaction was not recorded"))
          return Effect.succeed({ ...input, seq: rows[0].seq })
        }),
      ),
    listInteractions: (input) =>
      sql<Interaction>`SELECT seq, owner, token, correlation_key, protocol, source, received_at, payload_preview, artifact
      FROM interact_callback WHERE owner = ${input.owner} AND seq > ${input.after}
      AND (${input.protocol ?? null} IS NULL OR protocol = ${input.protocol ?? null})
      ORDER BY seq LIMIT ${input.limit}`,
    expireTokens: (owner, before) =>
      sql<{ id: string }>`DELETE FROM interact_token WHERE owner = ${owner} AND expires_at <= ${before}
      RETURNING id`.pipe(Effect.map((rows) => rows.length)),
  }
}

export type Options = {
  now?: () => number
  identifier?: () => string
}

export function make(store: Store, options: Options = {}) {
  const now = options.now ?? (() => Date.now())
  const identifier =
    options.identifier ?? (() => Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("hex"))

  const issue = Effect.fn("ForkCyberInteract.issue")(function* (input: Issue) {
    const lifetime = input.lifetime_ms ?? DEFAULT_LIFETIME_MS
    if (!Schema.is(Lifetime)(lifetime))
      return yield* Effect.fail(
        refuse(
          "cyber_interact.issue",
          `Token lifetime must be a whole number of milliseconds between 1 and ${MAX_LIFETIME_MS}`,
          "Choose a lifetime inside the bound; callbacks after expiry are refused.",
          { lifetime_ms: lifetime, maximum_ms: MAX_LIFETIME_MS },
        ),
      )
    const created = now()
    const token: Token = {
      owner: input.owner,
      id: identifier(),
      correlation_key: input.correlation_key,
      created_at: created,
      expires_at: created + lifetime,
    }
    yield* store.insertToken(token)
    return token
  })

  const resolve = Effect.fn("ForkCyberInteract.resolve")(function* (token: string) {
    return yield* store.findToken(token)
  })

  const register = Effect.fn("ForkCyberInteract.register")(function* (input: Register) {
    const time = now()
    const token = yield* store.findToken(input.token)
    // A token from another engagement is indistinguishable from an unknown token. This refuses it without
    // confirming that the identifier exists elsewhere.
    if (!token || token.owner !== input.owner)
      return yield* Effect.fail(
        refuse(
          "cyber_interact.register",
          "Callback token is not registered for this engagement",
          "Issue a token in this engagement and use that identifier in the callback host or payload.",
          { token: input.token, protocol: input.protocol },
        ),
      )
    if (token.expires_at <= time)
      return yield* Effect.fail(
        refuse(
          "cyber_interact.register",
          "Callback token expired",
          "Issue a new token; callbacks received after the lifetime are refused and the old token is swept on poll.",
          { token: token.id, expires_at: token.expires_at, registered_at: time },
        ),
      )
    if (input.correlation_key !== undefined && input.correlation_key !== token.correlation_key)
      return yield* Effect.fail(
        refuse(
          "cyber_interact.register",
          "Callback correlation key does not match the token",
          "Use the correlation key returned when the token was issued, or omit it so the token's key is recorded.",
          { token: token.id },
        ),
      )
    const received = input.received_at ?? time
    if (!Schema.is(Timestamp)(received))
      return yield* Effect.fail(
        refuse(
          "cyber_interact.register",
          "Callback received_at must be a non-negative integer in milliseconds",
          "Pass the listener's observation time in epoch milliseconds, or omit it to use the current time.",
          { received_at: received },
        ),
      )
    return yield* store.recordInteraction({
      owner: token.owner,
      token: token.id,
      correlation_key: token.correlation_key,
      protocol: input.protocol,
      source: input.source,
      received_at: received,
      payload_preview: preview(input.payload),
      artifact: input.artifact ?? null,
    })
  })

  const poll = Effect.fn("ForkCyberInteract.poll")(function* (input: Poll) {
    if (!Schema.is(Cursor)(input.after))
      return yield* Effect.fail(
        refuse(
          "cyber_interact.poll",
          "Poll cursor must be a non-negative integer",
          "Use next_cursor from the previous poll, or 0 for the first page.",
          { after: input.after },
        ),
      )
    const limit = input.limit ?? DEFAULT_POLL
    if (!Schema.is(Limit)(limit))
      return yield* Effect.fail(
        refuse(
          "cyber_interact.poll",
          `Poll limit must be a whole number between 1 and ${MAX_POLL}`,
          "Request a smaller page and follow next_cursor.",
          { limit },
        ),
      )
    const expired = yield* store.expireTokens(input.owner, now())
    const rows = yield* store.listInteractions({
      owner: input.owner,
      after: input.after,
      protocol: input.protocol,
      limit: limit + 1,
    })
    const items = rows.slice(0, limit)
    return {
      items,
      limit,
      has_more: rows.length > limit,
      next_cursor: items.at(-1)?.seq ?? input.after,
      expired_tokens: expired,
    }
  })

  const list = Effect.fn("ForkCyberInteract.list")(function* (owner: string) {
    yield* store.expireTokens(owner, now())
    return yield* store.listTokens(owner)
  })

  return { issue, resolve, register, poll, list }
}

function preview(payload: string | undefined) {
  if (payload === undefined) return ""
  return ForkCyberRedaction.text(payload.slice(0, MAX_PAYLOAD_INPUT)).slice(0, MAX_PAYLOAD_PREVIEW)
}

function refuse(
  operation: string,
  message: string,
  recovery: string,
  details: typeof Schema.Json.Type,
): ForkCyberDiagnostics.Failure {
  return new ForkCyberDiagnostics.Failure({
    category: "input",
    operation,
    message,
    target_started: false,
    effects: "not_started",
    recovery,
    details,
  })
}
