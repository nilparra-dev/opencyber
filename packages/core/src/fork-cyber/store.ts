export * as ForkCyberStore from "./store.js"

import { sqliteLayer } from "#sqlite"
import { Context, Effect, Layer, Option, Schedule, Schema, Semaphore } from "effect"
import { SqlClient } from "effect/sql"
import { createHash } from "node:crypto"
import { mkdir } from "node:fs/promises"
import path from "node:path"
import { ForkCyberScope } from "./scope.js"
import { ForkCyberCoordination } from "./coordination.js"
import { ForkCyberPagination } from "./pagination.js"
import { ForkCyberRedaction } from "./redaction.js"
import { ForkCyberDiagnostics } from "./diagnostics.js"
import { ForkCyberStoreMigrations } from "./store-migrations.js"
import { ForkCyberStoreCredentials } from "./store-credentials.js"
import { ForkCyberStoreAdvice } from "./store-advice.js"
import { ForkCyberStoreFindings } from "./store-findings.js"
import { ForkCyberStoreAsg } from "./store-asg.js"
import { ForkCyberStoreObligations } from "./store-obligations.js"
import { ForkCyberStoreArchive } from "./store-archive.js"
import { ForkCyberInteract } from "./interact.js"
import { ForkCyberStoreWebSession } from "./store-web-session.js"
import { ForkCyberSqlTables } from "./sql-tables.js"
import { ForkCyberToolNames } from "./tool-names.js"

// Fork-owned database: no upstream migrations or session-table ownership.
// Several Locations can open the same fresh database in one process. Serialize the startup migration so each
// connection does not contend for the schema write lock and retry the whole transaction.
const migrations = Semaphore.makeUnsafe(1)

export const open = Effect.fn("ForkCyberStore.open")(function* (filename: string) {
  yield* Effect.tryPromise(() => mkdir(path.dirname(filename), { recursive: true, mode: 0o700 }))
  // Set the lock timeout before enabling WAL: the native adapter enables it before
  // configuring a timeout, which can fail when two processes first open one file.
  const context = yield* Layer.build(sqliteLayer({ filename, disableWAL: true }))
  const sql = Context.get(context, SqlClient.SqlClient)
  yield* sql`PRAGMA busy_timeout = 5000`
  yield* sql`PRAGMA journal_mode = WAL`.pipe(
    Effect.retry({
      while: (error) => error.reason._tag === "LockTimeoutError",
      times: 3,
      schedule: Schedule.spaced(25),
    }),
  )
  yield* sql`PRAGMA foreign_keys = ON`
  const coordination = ForkCyberCoordination.make(sql)
  yield* migrations.withPermits(1)(
    Effect.gen(function* () {
      // The version must be read inside the lock: another connection can finish the migration while this one waits.
      const version = yield* sql<{ user_version: number }>`PRAGMA user_version`
      yield* ForkCyberStoreMigrations.migrate(sql, version[0]?.user_version ?? -1, coordination)
    }),
  )

  const startAttempt = (input: {
    id: string
    owner?: string
    session: string
    message: string
    logical_step?: number
    request: typeof Schema.Json.Type
  }) =>
    sql.withTransaction(
      Effect.gen(function* () {
        const content = JSON.stringify(input.request)
        const sha256 = digest(Buffer.from(content))
        yield* sql`INSERT INTO harness_request VALUES (${sha256}, ${content}) ON CONFLICT DO NOTHING`
        yield* sql`INSERT INTO harness_attempt VALUES (${input.id}, ${input.owner ?? input.session}, ${input.session}, ${input.message}, ${input.logical_step ?? null}, ${Date.now()}, NULL, 'running', ${sha256}, NULL)`
      }),
    )
  const finishAttempt = (id: string, status: string, result: typeof Schema.Json.Type) =>
    sql`UPDATE harness_attempt SET finished_at = ${Date.now()}, status = ${status}, result = ${JSON.stringify(result)} WHERE id = ${id} AND status = 'running'`
  const attempts = (session: string) =>
    sql<{
      id: string
      session: string
      message: string
      logical_step: number | null
      started_at: number
      finished_at: number | null
      status: string
      request_sha256: string
      content: string
      result: string | null
    }>`SELECT a.*, r.content FROM harness_attempt a JOIN harness_request r ON r.sha256 = a.request_sha256 WHERE a.session = ${session} ORDER BY a.started_at, a.id`

  const reserveNetwork = Effect.fn(function* (owner: string, bytes: number, maximum: number) {
    if (!Number.isSafeInteger(bytes) || bytes <= 0 || !Number.isSafeInteger(maximum) || bytes > maximum)
      return yield* Effect.fail(new Error("Invalid network byte reservation"))
    const changed = yield* sql<{ reserved_bytes: number }>`INSERT INTO network_budget VALUES (${owner}, ${bytes})
      ON CONFLICT(owner) DO UPDATE SET reserved_bytes = reserved_bytes + excluded.reserved_bytes
      WHERE reserved_bytes <= ${maximum - bytes} RETURNING reserved_bytes`
    if (!changed[0])
      return yield* Effect.fail(
        new ForkCyberDiagnostics.Failure({
          category: "budget",
          operation: "kali_network_reservation",
          message: "Engagement network byte budget exhausted",
          target_started: false,
          effects: "not_started",
          recovery:
            "Read the remaining network budget. Use network: none for offline analysis, or have the operator approve a revised budget.",
          details: { reservation_bytes: bytes, maximum_bytes: maximum, refunds: false },
        }),
      )
    return changed[0].reserved_bytes
  })

  // Admit one start, atomically across Locations/processes; waiting callers retry.
  const claimHttp = Effect.fn(function* (owner: string, interval: number) {
    // Evaluate time in the write statement, after SQLite acquires its lock.
    const changed = yield* sql<{
      at: number
    }>`INSERT INTO http_budget VALUES (${owner}, CAST(unixepoch('subsec') * 1000 AS INTEGER) + ${interval})
      ON CONFLICT(owner) DO UPDATE SET next_at = excluded.next_at
      WHERE next_at <= CAST(unixepoch('subsec') * 1000 AS INTEGER)
      RETURNING next_at - ${interval} AS at`
    if (changed[0]) return { status: "admitted" as const, at: changed[0].at }
    const rows = yield* sql<{ next_at: number }>`SELECT next_at FROM http_budget WHERE owner = ${owner}`
    return { status: "waiting" as const, delay: Math.max(1, (rows[0]?.next_at ?? Date.now() + interval) - Date.now()) }
  })

  const manifest = (owner: string) =>
    sql<{ revision: number; manifest: string }>`SELECT revision, manifest FROM engagement WHERE owner = ${owner}`
  const approval = (owner: string) =>
    sql<{
      revision: number
      sha256: string
      approved_at: number
      source: string
    }>`SELECT revision, sha256, approved_at, source FROM engagement_approval WHERE owner = ${owner} ORDER BY revision DESC LIMIT 1`
  const proposal = (owner: string) =>
    sql<{
      base_revision: number
      manifest: string
      sha256: string
      created_at: number
      session: string
      agent: string
    }>`SELECT base_revision, manifest, sha256, created_at, session, agent FROM engagement_proposal WHERE owner = ${owner}`
  const saveProposal = (input: {
    owner: string
    manifest: string
    sha256: string
    base_revision: number
    session: string
    agent: string
    now?: number
  }) =>
    sql`INSERT INTO engagement_proposal(owner, base_revision, manifest, sha256, created_at, session, agent)
      VALUES (${input.owner}, ${input.base_revision}, ${input.manifest}, ${input.sha256}, ${input.now ?? Date.now()},
        ${input.session}, ${input.agent})
      ON CONFLICT(owner) DO UPDATE SET base_revision = excluded.base_revision, manifest = excluded.manifest,
        sha256 = excluded.sha256, created_at = excluded.created_at, session = excluded.session, agent = excluded.agent`
  const legacyAllowed = (owner: string) =>
    sql`SELECT owner FROM legacy_tombstone WHERE owner = ${owner}`.pipe(Effect.map((rows) => rows.length === 0))
  const saveManifest = Effect.fn(function* (owner: string, value: ForkCyberScope.Manifest, revision: number) {
    const changed =
      revision === 0
        ? yield* sql`INSERT INTO engagement VALUES (${owner}, 1, ${JSON.stringify(value)}) ON CONFLICT DO NOTHING RETURNING owner`
        : yield* sql`UPDATE engagement SET manifest = ${JSON.stringify(value)}, revision = revision + 1 WHERE owner = ${owner} AND revision = ${revision} RETURNING owner`
    if (changed.length === 0)
      return yield* Effect.fail(
        new ForkCyberDiagnostics.Failure({
          category: "revision",
          operation: "engagement_update",
          message: "Engagement changed concurrently; read it again before applying the patch",
          target_started: false,
          effects: "not_started",
          recovery: "Read engagement and reapply the intended patch to its current revision.",
        }),
      )
  })
  const append = Effect.fnUntraced(function* (
    owner: string,
    content: string,
    origin: string = crypto.randomUUID(),
    metadata?: { kind?: string; references?: readonly string[] },
  ) {
    const inserted = yield* sql<{ seq: number }>`INSERT INTO note(owner, origin, content, created_at)
      VALUES (${owner}, ${origin}, ${content}, ${Date.now()})
      ON CONFLICT DO NOTHING RETURNING seq`
    if (inserted.length > 0 && (metadata?.kind !== undefined || (metadata?.references?.length ?? 0) > 0))
      yield* sql`INSERT INTO note_metadata(owner, origin, kind, references_json)
        VALUES (${owner}, ${origin}, ${metadata?.kind ?? "observation"},
          ${metadata?.references === undefined || metadata.references.length === 0 ? null : JSON.stringify(metadata.references)})
        ON CONFLICT(owner, origin) DO UPDATE SET kind = excluded.kind, references_json = excluded.references_json`
    return inserted
  })
  type NoteRow = {
    seq: number
    origin: string
    content: string
    created_at: number
    kind: string
    references_json: string | null
  }
  const presentNote = (row: NoteRow) => ({
    seq: row.seq,
    origin: row.origin,
    content: row.content,
    created_at: row.created_at,
    kind: row.kind,
    references: Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Array(Schema.String)))(
      row.references_json ?? "[]",
    ).pipe(Option.getOrElse(() => [] as string[])),
  })
  const notes = (owner: string, before = Number.MAX_SAFE_INTEGER, limit = 25) =>
    sql<NoteRow>`SELECT n.seq, n.origin, n.content, n.created_at, COALESCE(m.kind, 'observation') AS kind, m.references_json
      FROM note n LEFT JOIN note_metadata m ON m.owner = n.owner AND m.origin = n.origin
      WHERE n.owner = ${owner} AND n.seq < ${before} ORDER BY n.seq DESC LIMIT ${limit}`.pipe(
      Effect.map((rows) => rows.map(presentNote)),
    )
  // Context projection: the newest window plus every open pending item or blocker, even older than the window.
  const notesForContext = Effect.fnUntraced(function* (owner: string, limit = 25) {
    const recent = yield* notes(owner, Number.MAX_SAFE_INTEGER, limit)
    const pinned = yield* sql<NoteRow>`SELECT n.seq, n.origin, n.content, n.created_at, m.kind, m.references_json
      FROM note n JOIN note_metadata m ON m.owner = n.owner AND m.origin = n.origin
      WHERE n.owner = ${owner} AND m.kind IN ('pending', 'blocker')
      ORDER BY n.seq DESC LIMIT 100`.pipe(Effect.map((rows) => rows.map(presentNote)))
    const merged = new Map<number, ReturnType<typeof presentNote>>()
    for (const row of [...recent, ...pinned]) merged.set(row.seq, row)
    return [...merged.values()].sort((left, right) => right.seq - left.seq)
  })
  const notesPage = Effect.fn(function* (owner: string, before?: number) {
    const rows = yield* notes(owner, before, 26)
    return {
      items: rows.slice(0, 25),
      limit: 25,
      has_more: rows.length > 25,
      next_before: rows.length > 25 ? rows[24]!.seq : null,
    }
  })
  const noteReferences = Effect.fnUntraced(function* (owner: string, references: readonly string[]) {
    const invalid: string[] = []
    for (const id of [...new Set(references)]) {
      const rows = yield* sql<{ id: string }>`SELECT id FROM artifact WHERE owner = ${owner} AND id = ${id}
        UNION SELECT id FROM execution WHERE owner = ${owner} AND id = ${id}
        UNION SELECT id FROM finding WHERE owner = ${owner} AND id = ${id}`
      if (rows.length === 0) invalid.push(id)
    }
    return invalid
  })
  const artifact = (owner: string, execution: string, kind: string, bytes: Uint8Array, mediaType: string) => {
    const id = crypto.randomUUID()
    return sql<{
      id: string
    }>`INSERT INTO artifact VALUES (${id}, ${owner}, ${execution}, ${kind}, ${mediaType}, ${digest(bytes)}, ${bytes.byteLength}, ${Buffer.from(bytes).toString("base64")}) RETURNING id`
  }
  const approvedManifest = (owner: string) => sql<{
    revision: number
    manifest: string
    sha256: string
  }>`SELECT e.revision, e.manifest, a.sha256
    FROM engagement e JOIN engagement_approval a ON a.owner = e.owner AND a.revision = e.revision AND a.manifest = e.manifest
    WHERE e.owner = ${owner}`
  const approveManifest = (owner: string, value: ForkCyberScope.Manifest, expectedRevision: number) =>
    sql.withTransaction(
      Effect.gen(function* () {
        yield* saveManifest(owner, value, expectedRevision)
        const manifest = JSON.stringify(value)
        yield* sql`INSERT INTO engagement_approval VALUES (${owner}, ${expectedRevision + 1}, ${manifest}, ${digest(Buffer.from(manifest))}, ${Date.now()}, 'operator-cli')`
        // An approved revision supersedes any pending model proposal for the previous revision.
        yield* sql`DELETE FROM engagement_proposal WHERE owner = ${owner}`
      }),
    )
  const start = (input: {
    id: string
    owner: string
    session: string
    tool: string
    agent: string
    input: unknown
    provenance?: unknown
  }) =>
    sql.withTransaction(
      Effect.gen(function* () {
        yield* sql`INSERT INTO execution VALUES (${input.id}, ${input.owner}, ${input.session}, ${input.tool}, ${input.agent}, ${Date.now()}, NULL, ${JSON.stringify(input.provenance ?? null)}, 'running')`
        yield* coordination.attach(input, input.id)
        return yield* artifact(
          input.owner,
          input.id,
          "input",
          Buffer.from(JSON.stringify(input.input) ?? "null"),
          "application/json",
        )
      }),
    )
  const finish = (
    owner: string,
    id: string,
    status: "completed" | "error",
    output: unknown,
    termination?: "interrupted" | "timeout",
  ) =>
    sql.withTransaction(
      Effect.gen(function* () {
        const changed = yield* sql`UPDATE execution SET status = ${status}, finished_at = ${Date.now()},
            provenance = CASE WHEN ${termination ?? null} IS NULL THEN provenance
              ELSE json_set(COALESCE(NULLIF(provenance, 'null'), '{}'), '$.termination', ${termination ?? null}) END
            WHERE owner = ${owner} AND id = ${id} AND status = 'running' RETURNING id`
        if (changed.length !== 1) return yield* Effect.fail(new Error("Execution is missing or already finished"))
        return yield* artifact(
          owner,
          id,
          status === "completed" ? "output" : "error",
          Buffer.from(JSON.stringify(output) ?? "null"),
          "application/json",
        )
      }),
    )
  const executions = (owner: string, offset = 0) =>
    sql<{
      id: string
      session: string
      agent: string
      tool: string
      status: string
      finished_at: number | null
      provenance: string
    }>`SELECT * FROM execution WHERE owner = ${owner} ORDER BY started_at, id LIMIT 25 OFFSET ${offset}`.pipe(
      Effect.map((rows) => rows.map((row) => ({ ...row, ...ForkCyberToolNames.present(row.tool) }))),
    )
  const executionsPage = Effect.fn(function* (
    owner: string,
    input: {
      offset?: number
      task?: string
      tool?: string
      status?: string
      operation_class?: string
      detail?: boolean
    } = {},
  ) {
    const tables = yield* ForkCyberSqlTables.present(sql, ["cyber_task_execution"])
    const names = input.tool === undefined ? undefined : ForkCyberToolNames.storedNames(input.tool)
    const storedTool = names?.[0] ?? null
    const legacyTool = names?.[1] ?? null
    const rows =
      tables.cyber_task_execution === true
        ? yield* sql<{
            id: string
            session: string
            tool: string
            agent: string
            status: string
            started_at: number
            finished_at: number | null
            operation_class: string
            provenance: string
            completion_evidence: string
            termination: string | null
          }>`SELECT e.*, COALESCE(json_extract(e.provenance, '$.operation_class'), 'unknown') AS operation_class,
      (SELECT json_group_array(a.id) FROM artifact a WHERE a.owner = e.owner AND a.execution = e.id AND a.kind = 'output' AND e.status = 'completed') AS completion_evidence,
      json_extract(e.provenance, '$.termination') AS termination
      FROM execution e WHERE e.owner = ${owner}
      AND (${input.task ?? null} IS NULL OR EXISTS (SELECT 1 FROM cyber_task_execution t WHERE t.owner = e.owner AND t.execution = e.id AND t.task = ${input.task ?? null}))
      AND (${storedTool} IS NULL OR e.tool = ${storedTool} OR (${legacyTool} IS NOT NULL AND e.tool = ${legacyTool}))
      AND (${input.status ?? null} IS NULL OR e.status = ${input.status ?? null})
      AND (${input.operation_class ?? null} IS NULL OR COALESCE(json_extract(e.provenance, '$.operation_class'), 'unknown') = ${input.operation_class ?? null})
      ORDER BY e.started_at, e.id LIMIT 26 OFFSET ${input.offset ?? 0}`
        : yield* sql<{
            id: string
            session: string
            tool: string
            agent: string
            status: string
            started_at: number
            finished_at: number | null
            operation_class: string
            provenance: string
            completion_evidence: string
            termination: string | null
          }>`SELECT e.*, COALESCE(json_extract(e.provenance, '$.operation_class'), 'unknown') AS operation_class,
      (SELECT json_group_array(a.id) FROM artifact a WHERE a.owner = e.owner AND a.execution = e.id AND a.kind = 'output' AND e.status = 'completed') AS completion_evidence,
      json_extract(e.provenance, '$.termination') AS termination
      FROM execution e WHERE e.owner = ${owner}
      AND (${input.task ?? null} IS NULL)
      AND (${storedTool} IS NULL OR e.tool = ${storedTool} OR (${legacyTool} IS NOT NULL AND e.tool = ${legacyTool}))
      AND (${input.status ?? null} IS NULL OR e.status = ${input.status ?? null})
      AND (${input.operation_class ?? null} IS NULL OR COALESCE(json_extract(e.provenance, '$.operation_class'), 'unknown') = ${input.operation_class ?? null})
      ORDER BY e.started_at, e.id LIMIT 26 OFFSET ${input.offset ?? 0}`
    return ForkCyberPagination.page(
      rows.map((row) => ({
        id: row.id,
        session: row.session,
        ...ForkCyberToolNames.present(row.tool),
        agent: row.agent,
        status: row.status,
        started_at: row.started_at,
        finished_at: row.finished_at,
        operation_class: row.operation_class,
        termination: row.termination,
        completion_evidence: Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Array(Schema.String)))(
          row.completion_evidence,
        ),
        ...(input.detail ? { provenance: ForkCyberRedaction.text(row.provenance) } : {}),
      })),
      input.offset,
    )
  })
  const networkBudget = Effect.fn(function* (owner: string, maximum: number) {
    const rows = yield* sql<{
      reserved_bytes: number
    }>`SELECT reserved_bytes FROM network_budget WHERE owner = ${owner}`
    const reserved = rows[0]?.reserved_bytes ?? 0
    return { total: maximum, reserved, remaining: Math.max(0, maximum - reserved), unit: "bytes" }
  })
  const artifacts = (owner: string, execution: string) =>
    sql<{
      id: string
      execution: string
      kind: string
      media_type: string
      sha256: string
      bytes: number
    }>`SELECT id, execution, kind, media_type, sha256, bytes FROM artifact WHERE owner = ${owner} AND execution = ${execution} ORDER BY id`
  const artifactsByKind = (owner: string, kind: string) =>
    sql<{
      id: string
      execution: string
      kind: string
      media_type: string
      sha256: string
      bytes: number
      tool: string
      started_at: number
    }>`SELECT a.id, a.execution, a.kind, a.media_type, a.sha256, a.bytes, e.tool, e.started_at
      FROM artifact a JOIN execution e ON e.owner = a.owner AND e.id = a.execution
      WHERE a.owner = ${owner} AND a.kind = ${kind} ORDER BY e.started_at, a.id`.pipe(
      Effect.map((rows) => rows.map((row) => ({ ...row, ...ForkCyberToolNames.present(row.tool) }))),
    )
  const readArtifact = Effect.fn(function* (owner: string, id: string) {
    const rows = yield* sql<{
      data: string
      sha256: string
      bytes: number
      media_type: string
      kind: string
      execution: string
      status: string
      provenance: string
    }>`SELECT a.data, a.sha256, a.bytes, a.media_type, a.kind, a.execution, e.status, e.provenance FROM artifact a
      JOIN execution e ON e.owner = a.owner AND e.id = a.execution WHERE a.owner = ${owner} AND a.id = ${id}`
    if (!rows[0]) return yield* Effect.fail(new Error("Artifact not found in this engagement"))
    const bytes = Buffer.from(rows[0].data, "base64")
    if (bytes.byteLength !== rows[0].bytes || digest(bytes) !== rows[0].sha256)
      return yield* Effect.fail(new Error("Artifact integrity check failed"))
    return {
      bytes,
      media_type: rows[0].media_type,
      sha256: rows[0].sha256,
      kind: rows[0].kind,
      execution: rows[0].execution,
      status: rows[0].status,
      provenance: rows[0].provenance,
    }
  })

  const credentials = ForkCyberStoreCredentials.make(sql)
  const obligations = ForkCyberStoreObligations.make(sql, { coordination })
  const advice = ForkCyberStoreAdvice.make(sql, { obligations })
  const findings = ForkCyberStoreFindings.make(sql, {
    coordination,
    readArtifact,
    executionsPage,
    assertConfirmable: advice.assertConfirmable,
  })
  const asg = ForkCyberStoreAsg.make(sql, { obligations: obligations.summary })
  const interact = ForkCyberInteract.repository(sql)
  const webSession = ForkCyberStoreWebSession.make(sql)
  const archive = ForkCyberStoreArchive.make(sql, { digest, manifest })
  return {
    decision: credentials.decision,
    decisions: credentials.decisions,
    recordRetest: findings.recordRetest,
    grantApproval: credentials.grantApproval,
    activeApproval: credentials.activeApproval,
    putCredential: credentials.putCredential,
    credential: credentials.credential,
    revokeCredential: credentials.revokeCredential,
    credentials: credentials.credentials,
    recordLease: credentials.recordLease,
    recentLeases: credentials.recentLeases,
    leaseAttempts: credentials.leaseAttempts,
    retests: findings.retests,
    findingRecord: findings.findingRecord,
    asg,
    advice,
    obligations,
    interact,
    webSession,
    manifest,
    approval,
    proposal,
    saveProposal,
    saveManifest,
    approvedManifest,
    approveManifest,
    append,
    notes,
    notesForContext,
    notesPage,
    noteReferences,
    start,
    finish,
    executions,
    executionsPage,
    artifact,
    artifacts,
    artifactsByKind,
    readArtifact,
    finding: findings.finding,
    validateFinding: findings.validate,
    findings: findings.findings,
    findingsPage: findings.findingsPage,
    findingReviews: findings.findingReviews,
    findingIdentities: findings.findingIdentities,
    validationAuthor: findings.validationAuthor,
    reviewFinding: advice.reviewCandidate,
    report: findings.report,
    startAttempt,
    finishAttempt,
    attempts,
    exportArchive: archive.exportArchive,
    analysisArchive: archive.analysisArchive,
    purge: archive.purge,
    legacyAllowed,
    claimHttp,
    reserveNetwork,
    networkBudget,
    coordination,
  }
})

export function digest(bytes: Uint8Array) {
  return createHash("sha256").update(bytes).digest("hex")
}

const checkpointPreview = Schema.decodeUnknownOption(
  Schema.fromJsonString(
    Schema.Struct({
      cookies: Schema.Array(
        Schema.Struct({
          name: Schema.String,
          domain: Schema.String,
          path: Schema.String,
          expires: Schema.optional(Schema.Number),
          httpOnly: Schema.optional(Schema.Boolean),
          secure: Schema.optional(Schema.Boolean),
          sameSite: Schema.optional(Schema.String),
        }),
      ),
      origins: Schema.Array(
        Schema.Struct({
          origin: Schema.String,
          localStorage: Schema.Array(Schema.Struct({ name: Schema.String })),
        }),
      ),
    }),
  ),
)

// Checkpoints use an allowlist before pagination; malformed private state is never shown.
export function preview(text: string, position = 0, kind = "output", limit = 8000) {
  if (kind === "browser.state") {
    const state = checkpointPreview(text)
    if (Option.isNone(state))
      return "Browser checkpoint preview unavailable. Private values are withheld.".slice(position, position + limit)
    return JSON.stringify({
      cookies: state.value.cookies.map((cookie) => ({ ...cookie, value: "[REDACTED]" })),
      origins: state.value.origins.map((origin) => ({
        origin: origin.origin,
        localStorage: origin.localStorage.map((entry) => ({ name: entry.name, value: "[REDACTED]" })),
      })),
    }).slice(position, position + limit)
  }
  return ForkCyberRedaction.text(text).slice(position, position + limit)
}
