export * as ForkCyberStoreObligations from "./store-obligations.js"

import { Effect, Option, Schema } from "effect"
import type { SqlClient } from "effect/sql"
import { ForkCyberAuthz } from "./authz.js"
import { ForkCyberCoordination } from "./coordination.js"
import { ForkCyberDiagnostics } from "./diagnostics.js"
import { ForkCyberObligations } from "./obligations.js"
import { ForkCyberPagination } from "./pagination.js"
import { ForkCyberRulePacks } from "./rule-packs.js"
import { ForkCyberSqlTables } from "./sql-tables.js"

type Coordination = ReturnType<typeof ForkCyberCoordination.make>

type RulePackRow = {
  id: string
  version: number
  sha256: string
  manifest: string
  reviewed_by: string
  reviewed_at: string
  created_at: number
}

type ObligationRow = {
  id: string
  owner: string
  asset: string
  rule_id: string
  rule_version: number
  rule: string
  class: string
  oracle: string
  risk: string
  phase: string
  priority: number
  equivalence_key: string
  hypothesis: string
  procedure: string
  created_at: number
  superseded_at: number | null
  asset_locator: string
  asset_label: string
  task_status: string | null
  task_outcome: string | null
  task_revision: number | null
  task_session: string | null
  task_agent: string | null
  running_executions: number
  evidence_count: number
}

type CoverageCount = {
  applicable: number
  tested: number
  supported: number
  refuted: number
  observed: number
  inconclusive: number
  unknown: number
  blocked: number
  not_started: number
}

type CellRow = CoverageCount & {
  owner: string
  asset: string
  class: string
  locator: string
  label: string
}

type UnknownRow = {
  seq: number
  owner: string
  obligation: string | null
  asset: string | null
  class: string
  reason: string
  blocker: string
  next_action: string
  source: string
  created_at: number
  locator: string | null
  asset_label: string | null
}

export type ObligationSummary = {
  format: "opencyber-obligation-summary-v1"
  compiled: boolean
  total: number
  tested: number
  by_class: Record<string, number>
  rule_packs: Array<{ id: string; version: number; sha256: string }>
}

export type UnknownInput = {
  obligation?: string | null
  asset?: string | null
  class: string
  reason: "not_started" | "blocked" | "inconclusive" | "control_failure"
  blocker: string
  next_action: string
  source: "compiler" | "execution"
}

const JsonObject = Schema.Record(Schema.String, Schema.Unknown)
const decodeJson = Schema.decodeUnknownOption(Schema.fromJsonString(JsonObject))

function jsonObject(text: string) {
  return Option.getOrElse(decodeJson(text), () => ({}))
}

function taskKey(id: string) {
  return `obligation:${id}`
}

export function stateOf(
  row: Pick<ObligationRow, "superseded_at" | "task_status" | "task_outcome" | "running_executions">,
) {
  if (row.superseded_at !== null) return "superseded"
  if (row.task_status === null || row.task_status === "pending") return "planned"
  if (row.task_status === "active") return row.running_executions > 0 ? "running" : "claimed"
  if (row.task_status === "blocked") return "blocked"
  return row.task_outcome ?? "completed"
}

export function bucketOf(row: Pick<ObligationRow, "superseded_at" | "task_status" | "task_outcome">) {
  if (row.superseded_at !== null) return "superseded"
  if (row.task_status === "completed")
    return row.task_outcome === "supported" || row.task_outcome === "refuted" || row.task_outcome === "observed"
      ? "tested"
      : "unknown"
  if (row.task_status === "blocked") return "blocked"
  return "not_started"
}

function obligationFrom(row: ObligationRow) {
  return {
    id: row.id,
    asset: row.asset,
    asset_locator: row.asset_locator,
    asset_label: row.asset_label,
    rule_id: row.rule_id,
    rule_version: row.rule_version,
    rule: row.rule,
    class: row.class,
    oracle: row.oracle,
    risk: row.risk,
    phase: row.phase,
    priority: row.priority,
    equivalence_key: row.equivalence_key,
    hypothesis: row.hypothesis,
    procedure: row.procedure,
    created_at: row.created_at,
    superseded_at: row.superseded_at,
    state: stateOf(row),
    bucket: bucketOf(row),
    task: {
      key: taskKey(row.id),
      status: row.task_status,
      outcome: row.task_outcome,
      revision: row.task_revision,
      session: row.task_session,
      agent: row.task_agent,
      running_executions: Number(row.running_executions),
      evidence_count: Number(row.evidence_count),
    },
  }
}

function packFrom(row: RulePackRow) {
  return {
    id: row.id,
    version: row.version,
    sha256: row.sha256,
    reviewed_by: row.reviewed_by,
    reviewed_at: row.reviewed_at,
  }
}

export function make(sql: SqlClient.SqlClient, dependencies: { coordination: Coordination }) {
  const ensurePacks = Effect.fnUntraced(function* () {
    for (const pack of ForkCyberRulePacks.builtin) {
      const decoded = ForkCyberRulePacks.decode(pack)
      const manifest = ForkCyberRulePacks.canonical(decoded)
      const sha256 = ForkCyberRulePacks.hash(decoded)
      yield* sql`INSERT INTO rule_pack(id, version, sha256, manifest, reviewed_by, reviewed_at, created_at)
        VALUES (${decoded.id}, ${decoded.version}, ${sha256}, ${manifest}, ${decoded.reviewed_by},
          ${decoded.reviewed_at}, ${Date.now()}) ON CONFLICT(id, version) DO NOTHING`
      const rows =
        yield* sql<RulePackRow>`SELECT * FROM rule_pack WHERE id = ${decoded.id} AND version = ${decoded.version}`
      if (!rows[0] || rows[0].sha256 !== sha256 || rows[0].manifest !== manifest)
        return yield* Effect.fail(
          new ForkCyberDiagnostics.Failure({
            category: "configuration",
            operation: "cyber_obligations.compile",
            message: `Rule pack ${decoded.id} version ${decoded.version} does not match its recorded manifest`,
            target_started: false,
            effects: "not_started",
            recovery:
              "A pack with the same id and version was recorded with different content. Publish a new version instead of editing a reviewed pack.",
            details: { rule_pack: decoded.id, version: decoded.version, expected_sha256: sha256 },
          }),
        )
    }
  })

  const packs = Effect.fnUntraced(function* () {
    const rows = yield* sql<RulePackRow>`SELECT * FROM rule_pack ORDER BY id, version`
    return rows.map(packFrom)
  })

  const obligationRows = (
    owner: string,
    filter: {
      id?: string
      class?: string
      asset?: string
      includeSuperseded?: boolean
      offset?: number
      limit?: number
    },
  ) => {
    const limit = Math.min(Math.max(filter.limit ?? 25, 1), 100)
    const offset = Math.max(filter.offset ?? 0, 0)
    return sql<ObligationRow>`SELECT o.*, a.locator AS asset_locator, a.label AS asset_label,
      t.status AS task_status, t.outcome AS task_outcome, t.revision AS task_revision,
      t.session AS task_session, t.agent AS task_agent,
      (SELECT COUNT(*) FROM cyber_task_execution x JOIN execution e ON e.owner = x.owner AND e.id = x.execution
        WHERE x.owner = o.owner AND x.task = t.key AND e.status = 'running') AS running_executions,
      (SELECT COUNT(*) FROM cyber_task_evidence v WHERE v.owner = o.owner AND v.task = t.key) AS evidence_count
      FROM obligation o
      JOIN surface_asset a ON a.owner = o.owner AND a.id = o.asset
      LEFT JOIN cyber_task t ON t.owner = o.owner AND t.key = 'obligation:' || o.id
      WHERE o.owner = ${owner}
      AND (${filter.id ?? null} IS NULL OR o.id = ${filter.id ?? null})
      AND (${filter.class ?? null} IS NULL OR o.class = ${filter.class ?? null})
      AND (${filter.asset ?? null} IS NULL OR o.asset = ${filter.asset ?? null})
      AND (${filter.includeSuperseded ? 1 : 0} = 1 OR o.superseded_at IS NULL)
      ORDER BY o.priority DESC, o.id LIMIT ${limit + 1} OFFSET ${offset}`
  }

  const list = Effect.fnUntraced(function* (
    owner: string,
    filter: {
      id?: string
      class?: string
      asset?: string
      includeSuperseded?: boolean
      offset?: number
      limit?: number
    } = {},
  ) {
    const rows = yield* obligationRows(owner, filter)
    const page = ForkCyberPagination.page(rows, filter.offset ?? 0, Math.min(Math.max(filter.limit ?? 25, 1), 100))
    return { ...page, items: page.items.map(obligationFrom) }
  })

  const current = Effect.fnUntraced(function* (owner: string, id: string) {
    const rows = yield* obligationRows(owner, { id, includeSuperseded: true, limit: 1 })
    return rows[0]?.superseded_at === null ? rows[0] : undefined
  })

  // Variant analysis selects current obligations with one reviewed rule and class on other assets. It is
  // exhaustive for that rule at the call site: no page limit hides a sibling.
  const variants = Effect.fnUntraced(function* (
    owner: string,
    filter: { rule_id: string; class: string; asset: string },
  ) {
    const rows = yield* sql<ObligationRow>`SELECT o.*, a.locator AS asset_locator, a.label AS asset_label,
      t.status AS task_status, t.outcome AS task_outcome, t.revision AS task_revision,
      t.session AS task_session, t.agent AS task_agent,
      (SELECT COUNT(*) FROM cyber_task_execution x JOIN execution e ON e.owner = x.owner AND e.id = x.execution
        WHERE x.owner = o.owner AND x.task = t.key AND e.status = 'running') AS running_executions,
      (SELECT COUNT(*) FROM cyber_task_evidence v WHERE v.owner = o.owner AND v.task = t.key) AS evidence_count
      FROM obligation o
      JOIN surface_asset a ON a.owner = o.owner AND a.id = o.asset
      LEFT JOIN cyber_task t ON t.owner = o.owner AND t.key = 'obligation:' || o.id
      WHERE o.owner = ${owner} AND o.rule_id = ${filter.rule_id} AND o.class = ${filter.class}
      AND o.asset != ${filter.asset} AND o.superseded_at IS NULL
      ORDER BY o.priority DESC, o.id`
    return rows.map(obligationFrom)
  })

  const find = Effect.fnUntraced(function* (owner: string, id: string) {
    const rows = yield* obligationRows(owner, { id, includeSuperseded: true, limit: 1 })
    if (!rows[0]) return yield* Effect.fail(new Error("Obligation not found in this engagement"))
    return rows[0]
  })

  const get = Effect.fnUntraced(function* (owner: string, id: string) {
    const row = yield* find(owner, id)
    const inputs = yield* sql<{
      id: string
      location: string
      name: string
      type: string
      ownership: string
      sink: string
    }>`SELECT i.id, i.location, i.name, i.type, i.ownership, i.sink FROM obligation_input oi
      JOIN surface_input i ON i.owner = oi.owner AND i.id = oi.input
      WHERE oi.owner = ${owner} AND oi.obligation = ${id} ORDER BY i.location, i.name`
    const task = yield* dependencies.coordination.get(owner, taskKey(id)).pipe(Effect.option)
    const unknowns = yield* sql<UnknownRow>`SELECT u.*, a.locator, a.label AS asset_label FROM coverage_unknown u
      LEFT JOIN surface_asset a ON a.owner = u.owner AND a.id = u.asset
      WHERE u.owner = ${owner} AND u.obligation = ${id} ORDER BY u.seq`
    return {
      obligation: obligationFrom(row),
      inputs,
      task: Option.isSome(task) ? task.value : null,
      unknowns,
    }
  })

  const compile = Effect.fnUntraced(function* (owner: string) {
    const now = Date.now()
    return yield* sql.withTransaction(
      Effect.gen(function* () {
        yield* ensurePacks()
        const assetRows = yield* sql<{
          id: string
          kind: string
          locator: string
          label: string
          provenance: string
          confidence: string
          attributes: string
        }>`SELECT id, kind, locator, label, provenance, confidence, attributes FROM surface_asset
          WHERE owner = ${owner} AND kind = 'route' ORDER BY locator, id`
        const inputRows = yield* sql<{
          id: string
          asset: string
          location: string
          name: string
          type: string
          ownership: string
        }>`SELECT id, asset, location, name, type, ownership FROM surface_input WHERE owner = ${owner} ORDER BY asset, location, name`
        const drafts = ForkCyberObligations.compile({
          owner,
          assets: assetRows.map((row) => ({ ...row, attributes: jsonObject(row.attributes) })),
          inputs: inputRows.map((row) => ({
            ...row,
            location: row.location as ForkCyberObligations.Input["location"],
          })),
        })
        const superseded = yield* Effect.forEach(
          ForkCyberRulePacks.builtin,
          (pack) =>
            sql<{ id: string }>`UPDATE obligation SET superseded_at = ${now}
            WHERE owner = ${owner} AND rule_id = ${pack.id} AND rule_version != ${pack.version}
            AND superseded_at IS NULL RETURNING id`,
        )
        const results = yield* Effect.forEach(
          drafts,
          (item) =>
            Effect.gen(function* () {
              const inserted = yield* sql<{ id: string }>`INSERT INTO obligation
                (id, owner, asset, rule_id, rule_version, rule, class, oracle, risk, phase, priority,
                  equivalence_key, hypothesis, procedure, created_at, superseded_at)
                VALUES (${item.id}, ${owner}, ${item.asset}, ${item.rule_id}, ${item.rule_version}, ${item.rule},
                  ${item.class}, ${item.oracle}, ${item.risk}, ${item.phase}, ${item.priority},
                  ${item.equivalence_key}, ${item.hypothesis}, ${item.procedure}, ${now}, NULL)
                ON CONFLICT(owner, id) DO NOTHING RETURNING id`
              yield* Effect.forEach(
                item.inputs,
                (input) =>
                  sql`INSERT INTO obligation_input(owner, obligation, input) VALUES (${owner}, ${item.id}, ${input})
                  ON CONFLICT DO NOTHING`,
              )
              const createdTask = yield* dependencies.coordination.createReserved(owner, {
                key: taskKey(item.id),
                asset: item.asset_locator,
                procedure: item.procedure,
                phase: item.phase,
                hypothesis: item.hypothesis,
              })
              const unknown =
                createdTask.task.status === "pending"
                  ? yield* sql<{ seq: number }>`INSERT INTO coverage_unknown
                      (owner, obligation, asset, class, reason, blocker, next_action, source, created_at)
                      SELECT ${owner}, ${item.id}, ${item.asset}, ${item.class}, 'not_started',
                        'Obligation compiled but not executed',
                        ${"Claim " + taskKey(item.id) + " and run its recorded procedure."}, 'compiler', ${now}
                      WHERE NOT EXISTS (SELECT 1 FROM coverage_unknown
                        WHERE owner = ${owner} AND obligation = ${item.id} AND reason = 'not_started')
                      RETURNING seq`
                  : []
              return {
                created: inserted.length === 1,
                task: createdTask.created,
                unknown: unknown.length === 1,
              }
            }),
          { discard: false },
        )
        return {
          compiled: true as const,
          total: drafts.length,
          created: results.filter((item) => item.created).length,
          existing: results.filter((item) => !item.created).length,
          superseded: superseded.reduce((count, rows) => count + rows.length, 0),
          tasks_created: results.filter((item) => item.task).length,
          tasks_existing: results.filter((item) => !item.task).length,
          unknowns_created: results.filter((item) => item.unknown).length,
          rule_packs: yield* packs(),
        }
      }),
    )
  })

  const summary = Effect.fnUntraced(function* (owner: string) {
    const rows = yield* sql<{ class: string; count: number; tested: number }>`SELECT o.class AS class,
      COUNT(*) AS count,
      SUM(CASE WHEN t.status = 'completed' AND t.outcome IN ('supported', 'refuted', 'observed') THEN 1 ELSE 0 END) AS tested
      FROM obligation o LEFT JOIN cyber_task t ON t.owner = o.owner AND t.key = 'obligation:' || o.id
      WHERE o.owner = ${owner} AND o.superseded_at IS NULL GROUP BY o.class`
    const recorded = yield* sql<RulePackRow>`SELECT rp.* FROM rule_pack rp
      WHERE EXISTS (SELECT 1 FROM obligation o WHERE o.owner = ${owner}
        AND o.rule_id = rp.id AND o.rule_version = rp.version)
      ORDER BY rp.id, rp.version`
    const byClass: Record<string, number> = {}
    for (const row of rows) byClass[row.class] = Number(row.count)
    const total = rows.reduce((count, row) => count + Number(row.count), 0)
    return {
      format: "opencyber-obligation-summary-v1",
      // Rule packs are global, so their presence does not prove this engagement was compiled. The summary is a
      // count of current obligations; an empty graph is indistinguishable from never compiled here.
      compiled: total > 0,
      total,
      tested: rows.reduce((count, row) => count + Number(row.tested ?? 0), 0),
      by_class: byClass,
      rule_packs: recorded.map((row) => ({ id: row.id, version: row.version, sha256: row.sha256 })),
    }
  })

  const unknowns = Effect.fnUntraced(function* (owner: string, offset = 0) {
    const rows = yield* sql<UnknownRow>`SELECT u.*, a.locator, a.label AS asset_label FROM coverage_unknown u
      LEFT JOIN obligation o ON o.owner = u.owner AND o.id = u.obligation
      LEFT JOIN cyber_task t ON t.owner = u.owner AND t.key = 'obligation:' || u.obligation
      LEFT JOIN surface_asset a ON a.owner = u.owner AND a.id = u.asset
      WHERE u.owner = ${owner}
      AND (u.obligation IS NULL OR o.superseded_at IS NULL)
      AND (u.reason != 'not_started' OR t.status IS NULL OR t.status IN ('pending', 'active'))
      ORDER BY u.seq DESC LIMIT 26 OFFSET ${offset}`
    const counts = yield* sql<{ reason: string; count: number }>`SELECT u.reason AS reason, COUNT(*) AS count
      FROM coverage_unknown u
      LEFT JOIN obligation o ON o.owner = u.owner AND o.id = u.obligation
      LEFT JOIN cyber_task t ON t.owner = u.owner AND t.key = 'obligation:' || u.obligation
      WHERE u.owner = ${owner}
      AND (u.obligation IS NULL OR o.superseded_at IS NULL)
      AND (u.reason != 'not_started' OR t.status IS NULL OR t.status IN ('pending', 'active'))
      GROUP BY u.reason`
    return {
      ...ForkCyberPagination.page(rows, offset),
      total: counts.reduce((count, row) => count + Number(row.count), 0),
      by_reason: Object.fromEntries(counts.map((row) => [row.reason, Number(row.count)])),
    }
  })

  const report = Effect.fnUntraced(function* (owner: string, offset = 0) {
    const tablePresence = yield* ForkCyberSqlTables.present(sql, [
      "coverage_cell",
      "obligation",
      "coverage_unknown",
      "rule_pack",
      "surface_asset",
      "cyber_task",
    ])
    const hasCoverageTables = Object.values(tablePresence).every(Boolean)
    const emptyCounts: CoverageCount = {
      applicable: 0,
      tested: 0,
      supported: 0,
      refuted: 0,
      observed: 0,
      inconclusive: 0,
      unknown: 0,
      blocked: 0,
      not_started: 0,
    }
    if (!hasCoverageTables)
      return {
        format: "opencyber-obligations-report-v1" as const,
        status: "not_evaluated" as const,
        evaluated: false,
        reason:
          "Coverage not evaluated: historical obligation coverage tables are not present for this engagement. Absence of coverage records is not complete coverage.",
        compiled: false,
        total_obligations: 0,
        coverage: { totals: emptyCounts, by_class: {} as Record<string, CoverageCount>, cells: [] as CellRow[] },
        rule_packs: [] as Array<{
          id: string
          version: number
          sha256: string
          reviewed_by: string
          reviewed_at: string
        }>,
        unknowns: {
          total: 0,
          by_reason: {} as Record<string, number>,
          items: [] as UnknownRow[],
          offset,
          limit: 25,
          has_more: false,
          next_offset: null,
        },
        limitations: [
          "Coverage not evaluated because historical obligation coverage tables are not present for this engagement.",
          "Absence of coverage records is not evidence that testing is complete.",
        ],
      }
    const cells = yield* sql<CellRow>`SELECT c.*, a.locator, a.label FROM coverage_cell c
      JOIN surface_asset a ON a.owner = c.owner AND a.id = c.asset
      WHERE c.owner = ${owner} ORDER BY a.locator, c.class`
    const page = yield* unknowns(owner, offset)
    // The cell view is the projection. This separate count is the anchor the coverage gate compares it against, so
    // a report cannot drop a cell and keep totals that still look complete.
    const counted = yield* sql<{ total: number }>`SELECT COUNT(*) AS total FROM obligation
      WHERE owner = ${owner} AND superseded_at IS NULL`
    const totalObligations = Number(counted[0]?.total ?? 0)
    const byClass = new Map<string, CoverageCount>()
    for (const cell of cells) {
      const current = byClass.get(cell.class) ?? { ...emptyCounts }
      for (const key of [
        "applicable",
        "tested",
        "supported",
        "refuted",
        "observed",
        "inconclusive",
        "unknown",
        "blocked",
        "not_started",
      ] as const)
        current[key] += Number(cell[key])
      byClass.set(cell.class, current)
    }
    const totals = [...byClass.values()].reduce(
      (total, value) => {
        for (const key of Object.keys(total) as Array<keyof typeof total>) total[key] += value[key]
        return total
      },
      { ...emptyCounts },
    )
    const evaluated = totalObligations > 0
    return {
      format: "opencyber-obligations-report-v1" as const,
      status: evaluated ? ("evaluated" as const) : ("not_evaluated" as const),
      evaluated,
      ...(evaluated
        ? {}
        : {
            reason:
              "Coverage not evaluated: no compiled obligations are recorded for this engagement. Absence of obligations is not complete coverage.",
          }),
      // compiled is explicit even when the report is empty; total_obligations anchors the cell projection to the
      // current obligation rows. The coverage gate checks both.
      compiled: totalObligations > 0,
      total_obligations: totalObligations,
      coverage: {
        totals,
        by_class: Object.fromEntries([...byClass.entries()].sort(([left], [right]) => left.localeCompare(right))),
        cells: cells.map((cell) => ({
          asset: cell.asset,
          locator: cell.locator,
          label: cell.label,
          class: cell.class,
          applicable: Number(cell.applicable),
          tested: Number(cell.tested),
          supported: Number(cell.supported),
          refuted: Number(cell.refuted),
          observed: Number(cell.observed),
          inconclusive: Number(cell.inconclusive),
          unknown: Number(cell.unknown),
          blocked: Number(cell.blocked),
          not_started: Number(cell.not_started),
        })),
      },
      rule_packs: yield* packs(),
      unknowns: {
        total: page.total,
        by_reason: page.by_reason,
        items: page.items,
        offset: page.offset,
        limit: page.limit,
        has_more: page.has_more,
        next_offset: page.next_offset,
      },
      limitations: [
        ...(evaluated
          ? []
          : [
              "Coverage not evaluated because no compiled obligations are recorded for this engagement. Absence of obligations is not complete coverage.",
            ]),
        "Coverage counts derive from compiled obligations and their cyber_task records. Applicable is not the whole attack surface.",
        "Tested means the oracle returned supported, refuted or observed with accepted evidence. It is not proof that the asset is secure.",
        "Unknown includes planned, claimed, running, blocked and inconclusive obligations. Hidden cells remain unknown.",
        "Rule packs are reviewed deterministic manifests. The model cannot choose a pack, a scope or an image.",
        "A2 executes bodyless object and function authorization only. State-changing authorization requires R2 and stays untested.",
      ],
    }
  })

  const recordUnknown = Effect.fnUntraced(function* (owner: string, input: UnknownInput) {
    const rows = yield* sql<{ seq: number }>`INSERT INTO coverage_unknown
      (owner, obligation, asset, class, reason, blocker, next_action, source, created_at)
      VALUES (${owner}, ${input.obligation ?? null}, ${input.asset ?? null}, ${input.class}, ${input.reason},
        ${input.blocker}, ${input.next_action}, ${input.source}, ${Date.now()})
      ON CONFLICT DO NOTHING RETURNING seq`
    return rows[0]?.seq ?? null
  })

  const authzSummary = Effect.fnUntraced(function* (owner: string, evidence: readonly string[]) {
    const found = yield* Effect.forEach([...new Set(evidence)], (id) =>
      Effect.gen(function* () {
        const rows = yield* sql<{ data: string }>`SELECT a.data FROM artifact a
          JOIN execution e ON e.owner = a.owner AND e.id = a.execution
          WHERE a.owner = ${owner} AND a.id = ${id} AND a.kind = 'output' AND e.status = 'completed'
          AND e.tool = 'cyber_authz'`
        if (!rows[0]) return undefined
        const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(ForkCyberAuthz.Summary))(
          Buffer.from(rows[0].data, "base64").toString("utf8"),
        )
        return Option.isSome(decoded) ? decoded.value : undefined
      }),
    )
    return found.find((item) => item !== undefined)
  })

  const obligationForTask = Effect.fnUntraced(function* (owner: string, key: string) {
    if (!key.startsWith("obligation:")) return undefined
    const rows = yield* obligationRows(owner, {
      id: key.slice("obligation:".length),
      includeSuperseded: true,
      limit: 1,
    })
    return rows[0]?.superseded_at === null ? rows[0] : undefined
  })

  return {
    ensurePacks,
    packs,
    compile,
    list,
    get,
    find,
    current,
    variants,
    summary,
    unknowns,
    report,
    recordUnknown,
    authzSummary,
    obligationForTask,
    taskKey,
  }
}
