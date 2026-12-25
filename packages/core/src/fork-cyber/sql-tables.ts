export * as ForkCyberSqlTables from "./sql-tables.js"

import { Effect } from "effect"
import type { SqlClient } from "effect/sql"

// Optional coverage tables can be absent in historical or coverage-free databases. Reports probe before querying so
// they can state that coverage was not evaluated instead of failing or presenting an empty plan as complete.
export function present(sql: SqlClient.SqlClient, names: readonly string[]) {
  return Effect.forEach(names, (name) =>
    sql<{ name: string }>`SELECT name FROM sqlite_master
      WHERE type IN ('table', 'view') AND name = ${name}`.pipe(
      Effect.map((rows) => [name, rows.length > 0] as const),
    ),
  ).pipe(
    Effect.map(
      (entries) =>
        Object.fromEntries(entries) as Readonly<Record<string, boolean>>,
    ),
  )
}
