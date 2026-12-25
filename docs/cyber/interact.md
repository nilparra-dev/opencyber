# Out-of-band interaction core

The `cyber_interact` tool is retired in Phase 3; no current native tool issues tokens or polls callbacks. Stored callback tokens and interaction rows remain readable through the operator listener and `evidence` provenance. The core and mechanism record below remain for historical compatibility.

`packages/core/src/fork-cyber/interact.ts` is the token, registration and polling core for out-of-band application security testing (OAST). It does not open a socket, bind a port, choose a public domain or build a callback URL. An operator-configured listener owns the DNS, HTTP and SMTP endpoints and calls this module when a callback arrives. The listener can run in the same process as the plugin or in a separate process that shares the evidence database.

This guide covers the core and the `cyber_interact` tool that issues tokens and polls recorded callbacks. The listener still uses the core directly.

## Scope

The core owns four things:

1. A random, engagement-scoped token with a bounded lifetime.
2. A registration call that accepts DNS, HTTP and SMTP callbacks from the listener.
3. A store interface for recorded interactions and two adapters: an in-memory store for tests and a SQLite repository.
4. A poll operation that returns interactions after a cursor and sweeps expired tokens.

It sends no traffic, reads no engagement manifest and needs no model. Tests use the in-memory store, so they need no listener, network access, public domain or database file; one adapter test uses a temporary SQLite database.

## Tokens

`issue({ owner, correlation_key, lifetime_ms? })` creates one token. An engagement can hold several tokens, one per probe or payload; `owner` scopes every token and interaction.

```ts
{
  owner: string
  id: string // 16 random bytes, 32 lowercase hex characters
  correlation_key: string
  created_at: number // epoch milliseconds
  expires_at: number
}
```

- The identifier is generated from `crypto.getRandomValues` and is a global primary key. A listener resolves the identifier before it knows which engagement received the callback, so two engagements cannot hold the same token even by accident.
- The default lifetime is one hour; the maximum is 24 hours. `issue` refuses a non-integer, zero, negative or over-limit lifetime.
- `correlation_key` names the probe or payload the token was issued for, for example `"ssrf-import-url"`. It is a label, not a unique identifier: the token is the identity, and two tokens may share a key. The key is copied onto every interaction, so a callback remains attributable after the token is swept.
- `resolve(token)` returns the token record or `undefined`. It does not hide an expired token that has not been swept; `register` is the enforcement point.
- `list(owner)` sweeps that engagement's expired tokens first, then returns the remaining tokens ordered by `created_at` and `id`.

```ts
const interact = ForkCyberInteract.make(store.interact)

const token =
  yield *
  interact.issue({
    owner,
    correlation_key: "ssrf-import-url",
    lifetime_ms: 15 * 60 * 1000,
  })

const resolved = yield * interact.resolve(token.id)
// { owner, id, correlation_key: "ssrf-import-url", created_at, expires_at }
```

## Recording callbacks

`register(input)` is the listener-facing registration interface. It accepts one callback from one protocol:

```ts
{
  owner: string
  token: string
  protocol: "dns" | "http" | "smtp"
  source: string                 // the listener's observed source address, with port when present
  correlation_key?: string       // compared with the token when the callback carries it
  payload?: string               // raw callback summary; only a redacted preview is stored
  artifact?: string              // evidence artifact holding the raw payload
  received_at?: number           // listener observation time in epoch milliseconds
}
```

The call refuses, with an `invalid_input` diagnostic:

- a token that is unknown or belongs to another engagement;
- a token whose lifetime has ended;
- a correlation key that does not match the token;
- a `received_at` that is not a non-negative integer.

The ownership check happens first and returns the same message for an unknown token and another engagement's token, so the failure does not confirm that an identifier exists elsewhere. Expiry is evaluated at registration time, not from `received_at`.

A successful registration returns an interaction:

```ts
{
  seq: number // global, append-only cursor
  owner: string
  token: string
  correlation_key: string
  protocol: "dns" | "http" | "smtp"
  source: string
  received_at: number
  payload_preview: string
  artifact: string | null
}
```

`payload_preview` is derived from the first 16 KiB of `payload`, passed through the shared redactor and truncated to 4096 characters. It is a convenience, not evidence: the listener must store the exact callback bytes as an artifact and pass its identifier. The SQLite schema requires that artifact to exist in the same engagement. The in-memory store treats the reference as opaque, because it has no artifact table.

`source` is whatever the listener observed. It is not authenticated by this module and may be a resolver address, the connecting peer or a recorded header, depending on the protocol and the listener's configuration.

## Store interface

`Store` is the only persistence dependency:

| Method                                                 | Purpose                                                                          |
| ------------------------------------------------------ | -------------------------------------------------------------------------------- |
| `insertToken(token)`                                   | Insert a token; a duplicate identifier fails.                                    |
| `findToken(id)`                                        | Resolve one token by identifier, regardless of expiry.                           |
| `listTokens(owner)`                                    | List one engagement's remaining tokens.                                          |
| `recordInteraction(input)`                             | Append an interaction and return it with its `seq`.                              |
| `listInteractions({ owner, after, protocol?, limit })` | Read rows with `seq > after`, optionally filtered by protocol, ordered by `seq`. |
| `expireTokens(owner, before)`                          | Delete tokens whose `expires_at <= before` and return the count.                 |

`memory()` implements the interface with a map and an array. It is deterministic and used by the tests. `repository(sql)` implements it with the SQLite tables below. Neither adapter calls back into the tool runtime, so a listener can use the repository directly.

## Polling and cursor

`poll({ owner, after, protocol?, limit? })` sweeps expired tokens for the owner, then reads the next page:

```ts
{
  items: Interaction[]
  limit: number
  has_more: boolean
  next_cursor: number
  expired_tokens: number
}
```

- `after` is exclusive. Pass `0` for the first page.
- The default limit is 25; the maximum is 100. A larger or non-positive limit is refused before any sweep.
- Rows are ordered by the global `seq`, not by `received_at`. Registration order is the replay order; a callback recorded late is returned late even if the listener observed it earlier.
- Protocol filtering is applied in the store before paging, so a filtered page does not consume its limit on other protocols.
- `next_cursor` is the last returned `seq`, or the input `after` when the page is empty. `has_more` reports whether a further matching row exists.
- Interactions survive token expiry. Polling an expired token's owner still returns its recorded callbacks; only the token row is deleted.
- The cursor is global across engagements. Reading engagement A with a cursor from engagement A cannot skip an A interaction because engagement B appended rows in between.

## SQLite schema

`migrate(sql, version)` creates two tables and two indexes:

```sql
interact_token(
  id TEXT PRIMARY KEY,
  owner TEXT NOT NULL,
  correlation_key TEXT NOT NULL CHECK(length(correlation_key) > 0),
  created_at INTEGER NOT NULL CHECK(created_at >= 0),
  expires_at INTEGER NOT NULL CHECK(expires_at >= created_at)
)
interact_token_owner(owner, expires_at)

interact_callback(
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  owner TEXT NOT NULL,
  token TEXT NOT NULL CHECK(length(token) > 0),
  correlation_key TEXT NOT NULL CHECK(length(correlation_key) > 0),
  protocol TEXT NOT NULL CHECK(protocol IN ('dns','http','smtp')),
  source TEXT NOT NULL CHECK(length(source) > 0),
  received_at INTEGER NOT NULL CHECK(received_at >= 0),
  payload_preview TEXT NOT NULL CHECK(length(payload_preview) <= 4096),
  artifact TEXT,
  FOREIGN KEY(owner, artifact) REFERENCES artifact(owner, id)
)
interact_callback_owner(owner, seq)
```

There is no foreign key from `interact_callback.token` to `interact_token`: interactions must outlive the token sweep, and the token column remains as provenance. The artifact reference is a composite `(owner, artifact)` foreign key, so a callback cannot cite an artifact from another engagement. `migrate` already runs in a transaction and sets `PRAGMA user_version`; do not wrap it in another transaction. The default version is 16, following the surface graph at 15.

## SQLite compatibility

The schema and queries stay inside SQLite 3.39.4:

- `RETURNING` (3.35+) is used for `seq` and for the expiry sweep.
- No `jsonb`, `->>` or `unixepoch()`.
- Timestamps come from JavaScript in milliseconds; the database clock is not used.
- Constants inside `CREATE TABLE ... CHECK` are emitted with `sql.literal`, not bound parameters, because SQLite rejects parameters in DDL.
- `PRAGMA foreign_keys = ON` is required, as the store already sets it.

## Listener flow

The future operator listener, not part of this workstream, should do the following for each callback:

1. Extract the token from the DNS label, HTTP host/path or SMTP recipient.
2. Call `resolve(token)` to obtain the engagement owner and correlation key. Refuse an unknown token.
3. Create an artifact with the exact callback bytes through the shared evidence store, using the listener's own execution record.
4. Call `register({ owner, token, protocol, source, payload, artifact, received_at })`.
5. Let the assessment agent call `cyber_interact` action `poll` with its last `next_cursor`.

The listener must not use the token as the only authorization for arbitrary target traffic. The token proves that a callback arrived; it does not expand engagement scope.

## Tool integration

`Action` is the schema the future `cyber_interact` tool uses:

```ts
{ action: "issue", correlation_key: string, lifetime_ms?: number }
{ action: "list" }
{ action: "poll", after?: number, protocol?: "dns" | "http" | "smtp", limit?: number }
```

Suggested risk: R0 for all three actions. Issuing a token, listing tokens and reading recorded callbacks send no target traffic; the token only becomes useful when another tool places it in a payload.

The tool module should record one execution per call with `store.start` and `store.finish`, return `completion_evidence`, and pass `input.after ?? 0` to `poll`. A literal example for the description:

```text
Example: {"action":"issue","correlation_key":"ssrf-import-url"} or {"action":"poll","after":0,"protocol":"dns"}.
```

`register` is intentionally absent from the tool actions: only the operator listener registers callbacks.

## Wiring

The orchestrator applies these edits; this workstream does not edit the shared files.

1. **Migration.** In `packages/core/src/fork-cyber/store-migrations.ts`, import `{ ForkCyberInteract } from "./interact.js"` and append the next step after version 15:

   ```ts
   {
     version: 16,
     up: ForkCyberInteract.migrate(sql, 16),
   },
   ```

   If another workstream claims 16, renumber the step and pass the resolved number to `migrate`; the function writes that number to `PRAGMA user_version`.

2. **Repository.** In `packages/core/src/fork-cyber/store.ts`, import `ForkCyberInteract`, add
   `const interact = ForkCyberInteract.repository(sql)`
   next to `const surfaceGraph = ForkCyberSurfaceGraph.make(sql)`, and return it as `interact` in the object returned by `open`.

3. **Archive and purge.** In `packages/core/src/fork-cyber/store-archive.ts`, add both tables to `exportArchive` and `analysisArchive`:

   ```ts
   interact_tokens: yield* sql`SELECT * FROM interact_token WHERE owner = ${owner} ORDER BY created_at, id`,
   interact_callbacks: yield* sql`SELECT * FROM interact_callback WHERE owner = ${owner} ORDER BY seq`,
   ```

   In `purge`, delete `interact_callback` and `interact_token` before `DELETE FROM artifact`; the callback's artifact foreign key requires that order.

4. **Tool.** Create `packages/core/src/fork-cyber/tools/interact.ts` with a `register(runtime)` that adds `cyber_interact` using `ForkCyberInteract.Action`, and call it from `packages/core/src/plugin/fork-cyber.ts` after `ForkCyberWebTools.register(runtime)`.

5. **Roles and risk.** Add `"cyber_interact"` to the `observe` list in `packages/core/src/fork-cyber/roles.ts`. Add `cyber_interact: { issue: "R0", list: "R0", poll: "R0" }` to `declared` in `packages/core/src/fork-cyber/decision.ts`.

6. **Catalog tests and docs.** Applied: `"cyber_interact"` is in the fork exclusion list and the exact `modeTools` lists. The tool is registered, the guide is linked from `docs/cyber/README.md`, and the catalog now lists 34 native tools.

## Tests

From `packages/core`:

```sh
bun test test/plugin/fork-cyber-interact.test.ts
bun typecheck
```

The test file uses the in-memory store for the core behaviour and one temporary SQLite database for the adapter. It covers:

- Token uniqueness across 256 issues, the 32-hex format, the default and custom lifetimes, the maximum bound and a duplicate identifier refusal.
- Expiry at the exact millisecond, refusal of a late callback, the sweep on poll, interactions surviving expiry, and the token disappearing from `list` and `resolve`.
- Correlation by token and by correlation key, DNS/HTTP/SMTP filtering, payload redaction, the 4096-character preview bound, and the correlation-key mismatch refusal.
- Cursor paging across three pages, an empty page, protocol-filtered paging and an out-of-range limit refusal.
- Refusal of a token issued to another engagement and isolation of each engagement's interactions.
- SQLite migration idempotence, `user_version`, repository reads and writes, the expiry sweep and the engagement-scoped artifact foreign key.

Local result on Windows with Bun 1.4.4: 6 tests passed, 60 assertions. The scoped typecheck for the module and its test passed. The package-wide `bun typecheck` run at the same time failed on files owned by other in-progress workstreams; it reported no error in `interact.ts` or this test.

## Limits

- No listener, DNS server, HTTP server, SMTP server, public domain or callback URL builder. The operator supplies those.
- No protocol parser. The listener extracts the token, source and payload; this module stores what it is given.
- No artifact creation. The listener must create the raw callback artifact before registering it, and the SQLite foreign key refuses an unknown or cross-engagement artifact. The in-memory store cannot enforce that.
- No per-engagement token cap or issuance rate limit. An authorized tool can create tokens until the database fills; add a cap when the tool is registered.
- No deduplication. A retried SMTP delivery or repeated HTTP request is recorded again.
- A token accepts all three protocols. There is no per-token protocol allowlist.
- The protocol vocabulary is a SQL `CHECK`; adding a protocol requires a table rebuild migration.
- Tokens are correlation identifiers at rest, not encrypted secrets. Anyone with database read access can see them; the database is already the trust boundary for evidence.
- The only protection against a forged callback is the 128-bit random identifier plus the lifetime. A leaked token can be replayed until it expires or is swept.
- `source` and `received_at` are listener-supplied. The core does not authenticate either.
- The sweep is per owner and lazy: an expired token from an engagement that never polls or lists remains until the next call for that owner.
- The cursor is a global integer. `next_cursor` can jump over another engagement's sequences, which is harmless because reads are owner-filtered.
- There is no archive import path for the two new tables yet; export is symmetric, import remains a follow-up. `analysisArchive` session selection does not filter interactions, because they have no session column, so an interaction may reference an artifact outside the selected sessions.
- The tool is not registered in this workstream. `cyber_interact` is available only after the wiring above.
