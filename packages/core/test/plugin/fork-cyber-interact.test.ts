import { expect } from "bun:test"
import { Context, Effect, Exit, Layer } from "effect"
import { SqlClient } from "effect/sql"
import path from "node:path"
import { sqliteLayer } from "#sqlite"
import { ForkCyberInteract } from "@opencode/core/fork-cyber/interact"
import { tmpdirScoped } from "../fixture/tmpdir"
import { it } from "../lib/effect"

const owner = "engagement-a"

const connect = Effect.fn("forkCyberInteract.connect")(function* (file: string) {
  const context = yield* Layer.build(sqliteLayer({ filename: file, disableWAL: true }))
  const sql = Context.get(context, SqlClient.SqlClient)
  yield* sql`PRAGMA busy_timeout = 5000`
  yield* sql`PRAGMA foreign_keys = ON`
  return sql
})

it.live("issues unique random tokens with a bounded lifetime", () =>
  Effect.gen(function* () {
    const interact = ForkCyberInteract.make(ForkCyberInteract.memory(), { now: () => 1_000 })
    const tokens = yield* Effect.forEach(
      Array.from({ length: 256 }, (_, index) => index),
      (index) => interact.issue({ owner, correlation_key: `probe-${index}` }),
    )
    expect(new Set(tokens.map((token) => token.id)).size).toBe(256)
    expect(tokens.every((token) => /^[0-9a-f]{32}$/.test(token.id))).toBe(true)
    expect(tokens.every((token) => token.expires_at - token.created_at === ForkCyberInteract.DEFAULT_LIFETIME_MS)).toBe(
      true,
    )

    const short = yield* interact.issue({ owner, correlation_key: "short", lifetime_ms: 5_000 })
    expect(short).toMatchObject({ correlation_key: "short", created_at: 1_000, expires_at: 6_000 })

    const denied = yield* interact
      .issue({ owner, correlation_key: "too-long", lifetime_ms: ForkCyberInteract.MAX_LIFETIME_MS + 1 })
      .pipe(Effect.flip)
    expect(denied).toMatchObject({ diagnostic: { kind: "input" } })

    // The store, not the owner scope, enforces global identifier uniqueness.
    const fixed = ForkCyberInteract.make(ForkCyberInteract.memory(), {
      now: () => 1_000,
      identifier: () => "a".repeat(32),
    })
    yield* fixed.issue({ owner, correlation_key: "first" })
    const duplicate = yield* fixed.issue({ owner: "engagement-b", correlation_key: "second" }).pipe(Effect.exit)
    expect(Exit.isFailure(duplicate)).toBe(true)
  }),
)

it.live("refuses callbacks after the lifetime and sweeps expired tokens on poll", () =>
  Effect.gen(function* () {
    let clock = 10_000
    const interact = ForkCyberInteract.make(ForkCyberInteract.memory(), { now: () => clock })
    const token = yield* interact.issue({ owner, correlation_key: "ssrf-1", lifetime_ms: 1_000 })
    expect(token.expires_at).toBe(11_000)

    const first = yield* interact.register({
      owner,
      token: token.id,
      protocol: "http",
      source: "192.0.2.10:443",
      payload: "GET / HTTP/1.1",
    })
    expect(first.received_at).toBe(10_000)

    clock = 10_999
    yield* interact.register({
      owner,
      token: token.id,
      protocol: "dns",
      source: "192.0.2.11:53",
      payload: "x.oast.test",
    })

    clock = 11_000
    const expired = yield* interact
      .register({ owner, token: token.id, protocol: "smtp", source: "192.0.2.12:25", payload: "MAIL FROM" })
      .pipe(Effect.flip)
    expect(expired).toMatchObject({ diagnostic: { kind: "input", message: "Callback token expired" } })

    const page = yield* interact.poll({ owner, after: 0 })
    expect(page.expired_tokens).toBe(1)
    expect(page.items.map((item) => item.protocol)).toEqual(["http", "dns"])
    expect(page.items.map((item) => item.received_at)).toEqual([10_000, 10_999])
    expect(yield* interact.list(owner)).toEqual([])

    const gone = yield* interact
      .register({ owner, token: token.id, protocol: "http", source: "192.0.2.10:443" })
      .pipe(Effect.flip)
    expect(gone).toMatchObject({ diagnostic: { message: "Callback token is not registered for this engagement" } })
    expect(yield* interact.resolve(token.id)).toBeUndefined()
  }),
)

it.live("correlates callbacks by token and filters by protocol", () =>
  Effect.gen(function* () {
    const interact = ForkCyberInteract.make(ForkCyberInteract.memory(), { now: () => 2_000 })
    const first = yield* interact.issue({ owner, correlation_key: "probe-a" })
    const second = yield* interact.issue({ owner, correlation_key: "probe-b" })

    const dns = yield* interact.register({
      owner,
      token: first.id,
      protocol: "dns",
      source: "203.0.113.5:53",
      payload: "a1b2.oast.test",
    })
    const http = yield* interact.register({
      owner,
      token: first.id,
      protocol: "http",
      source: "198.51.100.7:443",
      payload: "GET /cb HTTP/1.1\r\nAuthorization: Bearer supersecret\r\n",
    })
    const smtp = yield* interact.register({
      owner,
      token: second.id,
      protocol: "smtp",
      source: "203.0.113.9:25",
      payload: "EHLO scanner",
    })

    expect(dns).toMatchObject({ token: first.id, correlation_key: "probe-a", protocol: "dns" })
    expect(smtp).toMatchObject({ token: second.id, correlation_key: "probe-b", protocol: "smtp" })
    expect(http.payload_preview).not.toContain("supersecret")
    expect(http.payload_preview).toContain("[REDACTED]")

    const bounded = yield* interact.register({
      owner,
      token: first.id,
      protocol: "http",
      source: "198.51.100.8:443",
      payload: "x".repeat(10_000),
    })
    expect(bounded.payload_preview.length).toBe(ForkCyberInteract.MAX_PAYLOAD_PREVIEW)

    expect(yield* interact.resolve(first.id)).toMatchObject({ owner, correlation_key: "probe-a" })
    expect(yield* interact.resolve(second.id)).toMatchObject({ owner, correlation_key: "probe-b" })
    expect(yield* interact.resolve("f".repeat(32))).toBeUndefined()

    const all = yield* interact.poll({ owner, after: 0 })
    expect(all.items.map((item) => item.protocol)).toEqual(["dns", "http", "smtp", "http"])
    expect((yield* interact.poll({ owner, after: 0, protocol: "http" })).items.map((item) => item.token)).toEqual([
      first.id,
      first.id,
    ])
    expect((yield* interact.poll({ owner, after: 0, protocol: "dns" })).items.map((item) => item.token)).toEqual([
      first.id,
    ])
    expect((yield* interact.poll({ owner, after: 0, protocol: "smtp" })).items.map((item) => item.token)).toEqual([
      second.id,
    ])

    const mismatch = yield* interact
      .register({
        owner,
        token: first.id,
        protocol: "http",
        source: "198.51.100.8:443",
        correlation_key: "probe-b",
      })
      .pipe(Effect.flip)
    expect(mismatch).toMatchObject({ diagnostic: { message: "Callback correlation key does not match the token" } })
    const matched = yield* interact.register({
      owner,
      token: first.id,
      protocol: "http",
      source: "198.51.100.8:443",
      correlation_key: "probe-a",
    })
    expect(matched.correlation_key).toBe("probe-a")
  }),
)

it.live("pages recorded interactions after a cursor", () =>
  Effect.gen(function* () {
    const interact = ForkCyberInteract.make(ForkCyberInteract.memory(), { now: () => 3_000 })
    const token = yield* interact.issue({ owner, correlation_key: "paging" })
    const protocols = ["dns", "http", "dns", "http", "dns", "http"] as const
    yield* Effect.forEach(protocols, (protocol, index) =>
      interact.register({
        owner,
        token: token.id,
        protocol,
        source: `192.0.2.${index + 1}:0`,
        payload: `callback-${index}`,
      }),
    )

    const first = yield* interact.poll({ owner, after: 0, limit: 2 })
    expect(first.items.map((item) => item.seq)).toEqual([1, 2])
    expect(first).toMatchObject({ limit: 2, has_more: true, next_cursor: 2, expired_tokens: 0 })

    const second = yield* interact.poll({ owner, after: first.next_cursor, limit: 2 })
    expect(second.items.map((item) => item.seq)).toEqual([3, 4])
    expect(second).toMatchObject({ has_more: true, next_cursor: 4 })

    const third = yield* interact.poll({ owner, after: second.next_cursor, limit: 2 })
    expect(third.items.map((item) => item.seq)).toEqual([5, 6])
    expect(third).toMatchObject({ has_more: false, next_cursor: 6 })

    const empty = yield* interact.poll({ owner, after: third.next_cursor, limit: 2 })
    expect(empty).toMatchObject({ items: [], has_more: false, next_cursor: 6 })

    const dnsFirst = yield* interact.poll({ owner, after: 0, protocol: "dns", limit: 2 })
    expect(dnsFirst.items.map((item) => item.seq)).toEqual([1, 3])
    expect(dnsFirst).toMatchObject({ has_more: true, next_cursor: 3 })

    const dnsSecond = yield* interact.poll({ owner, after: dnsFirst.next_cursor, protocol: "dns", limit: 2 })
    expect(dnsSecond.items.map((item) => item.seq)).toEqual([5])
    expect(dnsSecond).toMatchObject({ has_more: false, next_cursor: 5 })

    const denied = yield* interact.poll({ owner, after: 0, limit: ForkCyberInteract.MAX_POLL + 1 }).pipe(Effect.flip)
    expect(denied).toMatchObject({ diagnostic: { kind: "input" } })
  }),
)

it.live("refuses a token issued for another engagement", () =>
  Effect.gen(function* () {
    const interact = ForkCyberInteract.make(ForkCyberInteract.memory(), { now: () => 4_000 })
    const ours = yield* interact.issue({ owner: "engagement-a", correlation_key: "probe-a" })
    const theirs = yield* interact.issue({ owner: "engagement-b", correlation_key: "probe-b" })

    const denied = yield* interact
      .register({ owner: "engagement-b", token: ours.id, protocol: "http", source: "198.51.100.20:443" })
      .pipe(Effect.flip)
    expect(denied).toMatchObject({
      diagnostic: { kind: "input", message: "Callback token is not registered for this engagement" },
    })

    const accepted = yield* interact.register({
      owner: "engagement-b",
      token: theirs.id,
      protocol: "http",
      source: "198.51.100.21:443",
    })
    expect(accepted.token).toBe(theirs.id)

    const left = yield* interact.poll({ owner: "engagement-a", after: 0 })
    const right = yield* interact.poll({ owner: "engagement-b", after: 0 })
    expect(left.items).toEqual([])
    expect(right.items).toHaveLength(1)
    expect(right.items[0]?.token).toBe(theirs.id)
    expect(yield* interact.resolve(ours.id)).toMatchObject({ owner: "engagement-a" })

    const unknown = yield* interact
      .register({ owner: "engagement-a", token: "0".repeat(32), protocol: "dns", source: "203.0.113.1:53" })
      .pipe(Effect.flip)
    expect(unknown).toMatchObject({ diagnostic: { message: "Callback token is not registered for this engagement" } })
  }),
)

it.live("stores tokens and callbacks in SQLite and scopes artifact references", () =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const file = path.join(tmp.path, "interact.sqlite")
    const sql = yield* connect(file)
    // The production store creates artifact in migration 1. This test keeps only the dependency the callback
    // foreign key needs, so it does not depend on the shared migration number.
    yield* sql`CREATE TABLE artifact (
      id TEXT PRIMARY KEY, owner TEXT NOT NULL, execution TEXT NOT NULL, kind TEXT NOT NULL,
      media_type TEXT NOT NULL, sha256 TEXT NOT NULL, bytes INTEGER NOT NULL, data TEXT NOT NULL,
      UNIQUE(owner, id))`
    yield* sql`INSERT INTO artifact VALUES (
      'artifact-a', ${owner}, 'listener', 'output', 'application/json', '0', 0, '')`
    yield* ForkCyberInteract.migrate(sql, 16)
    yield* ForkCyberInteract.migrate(sql, 16)

    const tables = yield* sql<{ name: string }>`SELECT name FROM sqlite_master WHERE type = 'table'
      AND name IN ('interact_token','interact_callback') ORDER BY name`
    expect(tables.map((table) => table.name)).toEqual(["interact_callback", "interact_token"])
    const version = yield* sql<{ user_version: number }>`PRAGMA user_version`
    expect(version[0]?.user_version).toBe(16)

    const evidence = "artifact-a"

    let clock = 5_000
    const interact = ForkCyberInteract.make(ForkCyberInteract.repository(sql), { now: () => clock })
    const token = yield* interact.issue({ owner, correlation_key: "probe-a", lifetime_ms: 1_000 })
    expect(token.id).toMatch(/^[0-9a-f]{32}$/)
    const callback = yield* interact.register({
      owner,
      token: token.id,
      protocol: "http",
      source: "198.51.100.9:443",
      payload: "GET /cb",
      artifact: evidence,
    })
    expect(callback).toMatchObject({ token: token.id, correlation_key: "probe-a", seq: 1, artifact: evidence })

    const page = yield* interact.poll({ owner, after: 0 })
    expect(page.items).toEqual([callback])
    expect(page.expired_tokens).toBe(0)
    expect((yield* interact.list(owner)).map((item) => item.id)).toEqual([token.id])

    // The SQLite store keeps an artifact reference inside its engagement.
    const other = yield* interact.issue({ owner: "engagement-b", correlation_key: "probe-b" })
    const foreign = yield* interact
      .register({
        owner: "engagement-b",
        token: other.id,
        protocol: "dns",
        source: "203.0.113.1:53",
        artifact: evidence,
      })
      .pipe(Effect.exit)
    expect(Exit.isFailure(foreign)).toBe(true)

    clock = 6_000
    const sweep = yield* interact.poll({ owner, after: 0 })
    expect(sweep.expired_tokens).toBe(1)
    expect(sweep.items).toEqual([callback])
    expect(yield* interact.list(owner)).toEqual([])

    clock = 3_605_000
    const otherSweep = yield* interact.poll({ owner: "engagement-b", after: 0 })
    expect(otherSweep.expired_tokens).toBe(1)
  }),
)
