export * as ForkCyberStoreWebSession from "./store-web-session.js"

import { Effect, Schema } from "effect"
import { SqlClient } from "effect/sql"
import path from "node:path"
import { ForkCyberKeyFile } from "./key-file.js"
import { ForkCyberWebSession } from "./web-session.js"

// A new lease is valid for one day. The operator can shorten it in the row; a sequence never extends an existing
// expiry. The sealed state stays apart from the credential table because its binding includes the origin.
const DEFAULT_LIFETIME_MS = 24 * 60 * 60 * 1000

// The existing operator key protects web session state without involving the credential catalog or exposing
// the retired cyber_credentials tool. Keep this path stable so previously sealed sessions remain readable across upgrades.
export const keyFile = (stateDirectory: string) => path.join(stateDirectory, "opencyber", "credential.key")
export const loadKey = (stateDirectory: string) => ForkCyberKeyFile.loadKey(keyFile(stateDirectory))
export const status = (stateDirectory: string) => ForkCyberKeyFile.status(keyFile(stateDirectory))

export function migrate(sql: SqlClient.SqlClient, version = 17) {
  return sql.withTransaction(
    Effect.gen(function* () {
      yield* sql`CREATE TABLE IF NOT EXISTS web_session (
      owner TEXT NOT NULL, label TEXT NOT NULL, origin TEXT NOT NULL,
      nonce TEXT NOT NULL, ciphertext TEXT NOT NULL,
      expires_at INTEGER NOT NULL, revoked_at INTEGER,
      created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
      PRIMARY KEY(owner, label))`
      yield* sql`CREATE INDEX IF NOT EXISTS web_session_owner ON web_session(owner, label)`
      yield* sql`PRAGMA user_version = ${sql.literal(String(Math.trunc(version)))}`
    }),
  )
}

const Row = Schema.Struct({
  owner: Schema.String,
  label: Schema.String,
  origin: Schema.String,
  nonce: Schema.String,
  ciphertext: Schema.String,
  expires_at: Schema.Number,
  revoked_at: Schema.NullOr(Schema.Number),
  updated_at: Schema.Number,
})

export function make(sql: SqlClient.SqlClient): ForkCyberWebSession.Provider {
  return {
    read: (owner, label) =>
      sql<typeof Row.Type>`SELECT owner, label, origin, nonce, ciphertext, expires_at, revoked_at, updated_at
      FROM web_session WHERE owner = ${owner} AND label = ${label}`.pipe(
        Effect.flatMap((rows) => {
          const row = rows[0]
          if (!row) return Effect.succeed(undefined)
          if (row.revoked_at !== null)
            return Effect.fail(new Error(`Web session ${label} is revoked`))
          if (row.expires_at <= Date.now())
            return Effect.fail(new Error(`Web session ${label} is expired`))
          return Effect.succeed({
            owner: row.owner,
            label: row.label,
            origin: row.origin,
            sealed: { nonce: row.nonce, ciphertext: row.ciphertext },
            updated_at: row.updated_at,
          })
        }),
      ),
    write: (record) =>
      sql<{ label: string }>`INSERT INTO web_session(
        owner, label, origin, nonce, ciphertext, expires_at, revoked_at, created_at, updated_at)
      VALUES (${record.owner}, ${record.label}, ${record.origin}, ${record.sealed.nonce},
        ${record.sealed.ciphertext}, ${record.updated_at + DEFAULT_LIFETIME_MS}, NULL,
        ${record.updated_at}, ${record.updated_at})
      ON CONFLICT(owner, label) DO UPDATE SET origin = excluded.origin, nonce = excluded.nonce,
        ciphertext = excluded.ciphertext, updated_at = excluded.updated_at
      WHERE web_session.revoked_at IS NULL AND web_session.expires_at > excluded.updated_at
      RETURNING label`.pipe(
        Effect.flatMap((rows) =>
          rows.length === 0
            ? Effect.fail(new Error(`Web session ${record.label} is expired or revoked`))
            : Effect.void,
        ),
      ),
  }
}
