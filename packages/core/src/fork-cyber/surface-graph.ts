export * as ForkCyberSurfaceGraph from "./surface-graph.js"

import { Effect, Schema } from "effect"
import { SqlClient } from "effect/sql"

// Node kinds and edge vocabulary from docs/cyber/coverage-runtime.md 4.3. The SQL CHECKs repeat the
// kind and confidence lists so a path that bypasses these types still cannot widen the graph silently.
export const AssetKind = Schema.Literals([
  "engagement",
  "host",
  "service",
  "application",
  "route",
  "operation",
  "input",
  "identity",
  "role",
  "object",
  "state",
  "secret",
  "image",
  "repository",
])
export type AssetKind = typeof AssetKind.Type

export const Provenance = Schema.Literals(["spec", "har", "crawl", "code", "manual", "inferred"])
export type Provenance = typeof Provenance.Type

export const Confidence = Schema.Literals(["confirmed", "likely", "candidate"])
export type Confidence = typeof Confidence.Type

export const Risk = Schema.Literals(["R0", "R1", "R2", "R3"])
export type Risk = typeof Risk.Type

export const ObligationState = Schema.Literals([
  "derived",
  "planned",
  "claimed",
  "running",
  "observed",
  "supported",
  "refuted",
  "inconclusive",
  "blocked",
  "not_applicable",
])
export type ObligationState = typeof ObligationState.Type

export const Outcome = Schema.Literals(["observed", "supported", "refuted", "inconclusive"])
export type Outcome = typeof Outcome.Type

export type Asset = {
  id: string
  kind: AssetKind
  locator: string
  provenance: Provenance
  confidence: Confidence
  first_seen: number
  last_seen: number
}

export type SurfaceInput = {
  id: string
  asset: string
  location: string
  name: string
  type: string | null
  constraints: string | null
  required: boolean
  auth: string | null
  ownership: string | null
  sink: string | null
  canonicalization: string | null
}

export type Threat = {
  id: string
  asset: string
  category: string
  abuse_case: string
  invariant: string | null
  source: string
}

export type Obligation = {
  id: string
  asset: string
  input: string | null
  class: string
  oracle: string
  risk: Risk
  priority: number
  state: ObligationState
  equivalence_key: string | null
  rule_id: string
  session: string | null
  agent: string | null
  rationale: string | null
  claimed_at: number | null
  completed_at: number | null
  blocked_at: number | null
  created_at: number
  updated_at: number
  task: string
  evidence: ReadonlyArray<string>
}

export type CoverageCell = {
  asset: string
  class: string
  applicable: number
  tested: number
  supported: number
  refuted: number
  unknown: number
  blocked: number
  not_applicable: number
  gap: number
}

export type Unknown = {
  asset: string
  class: string
  reason: string
  blocker: string | null
  next_action: string | null
  created_at: number
  updated_at: number
}

// The task key is the single execution lock for an obligation (section 4.2). coordination.ts owns the
// claim and its revision; this repository only projects the resulting state so there are not two locks.
export const taskKey = (id: string) => `obligation:${id}`

type Actor = { owner: string; session: string; agent: string }

type InputRow = Omit<SurfaceInput, "required"> & { required: number }

type ObligationRow = Omit<Obligation, "task" | "evidence">

// The schema version is explicit because parallel workstreams share store-migrations.ts. The default is
// the version assigned by the Track A1 brief; the orchestrator passes the resolved step number instead.
export function migrate(sql: SqlClient.SqlClient, version = 14) {
  return sql.withTransaction(
    Effect.gen(function* () {
      // Owner and id are one composite key, so every child foreign key carries the engagement and an
      // id can never be resolved across owners by accident.
      yield* sql`CREATE TABLE IF NOT EXISTS surface_asset (
      owner TEXT NOT NULL, id TEXT NOT NULL,
      kind TEXT NOT NULL CHECK(kind IN ('engagement','host','service','application','route','operation','input','identity','role','object','state','secret','image','repository')),
      locator TEXT NOT NULL,
      provenance TEXT NOT NULL CHECK(provenance IN ('spec','har','crawl','code','manual','inferred')),
      confidence TEXT NOT NULL CHECK(confidence IN ('confirmed','likely','candidate')),
      first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
      PRIMARY KEY(owner, id))`
      yield* sql`CREATE TABLE IF NOT EXISTS surface_input (
      owner TEXT NOT NULL, id TEXT NOT NULL, asset TEXT NOT NULL,
      location TEXT NOT NULL, name TEXT NOT NULL, type TEXT, constraints TEXT,
      required INTEGER NOT NULL CHECK(required IN (0, 1)),
      auth TEXT, ownership TEXT, sink TEXT, canonicalization TEXT,
      PRIMARY KEY(owner, id), FOREIGN KEY(owner, asset) REFERENCES surface_asset(owner, id))`
      yield* sql`CREATE INDEX IF NOT EXISTS surface_input_asset ON surface_input(owner, asset, id)`
      yield* sql`CREATE TABLE IF NOT EXISTS threat (
      owner TEXT NOT NULL, id TEXT NOT NULL, asset TEXT NOT NULL,
      category TEXT NOT NULL, abuse_case TEXT NOT NULL, invariant TEXT, source TEXT NOT NULL,
      PRIMARY KEY(owner, id), FOREIGN KEY(owner, asset) REFERENCES surface_asset(owner, id))`
      yield* sql`CREATE INDEX IF NOT EXISTS threat_asset ON threat(owner, asset, id)`
      yield* sql`CREATE TABLE IF NOT EXISTS obligation (
      owner TEXT NOT NULL, id TEXT NOT NULL, asset TEXT NOT NULL, input TEXT,
      class TEXT NOT NULL CHECK(length(class) > 0),
      oracle TEXT NOT NULL CHECK(length(oracle) > 0),
      risk TEXT NOT NULL CHECK(risk IN ('R0','R1','R2','R3')),
      priority REAL NOT NULL,
      state TEXT NOT NULL CHECK(state IN ('derived','planned','claimed','running','observed','supported','refuted','inconclusive','blocked','not_applicable')),
      equivalence_key TEXT, rule_id TEXT NOT NULL,
      session TEXT, agent TEXT, rationale TEXT,
      claimed_at INTEGER, completed_at INTEGER, blocked_at INTEGER,
      created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
      PRIMARY KEY(owner, id),
      FOREIGN KEY(owner, asset) REFERENCES surface_asset(owner, id),
      FOREIGN KEY(owner, input) REFERENCES surface_input(owner, id))`
      yield* sql`CREATE INDEX IF NOT EXISTS obligation_asset_class ON obligation(owner, asset, class, state)`
      yield* sql`CREATE INDEX IF NOT EXISTS obligation_state ON obligation(owner, state, priority DESC)`
      // Evidence references use the coordination table's completed-output rule through the task link. The
      // artifact foreign key keeps a reference inside one engagement even when a caller skips that check.
      yield* sql`CREATE TABLE IF NOT EXISTS obligation_evidence (
      owner TEXT NOT NULL, obligation TEXT NOT NULL, artifact TEXT NOT NULL,
      PRIMARY KEY(owner, obligation, artifact),
      FOREIGN KEY(owner, obligation) REFERENCES obligation(owner, id),
      FOREIGN KEY(owner, artifact) REFERENCES artifact(owner, id))`
      // Derived rows. coverage() replaces them from obligations; nothing else writes this table.
      yield* sql`CREATE TABLE IF NOT EXISTS coverage_cell (
      owner TEXT NOT NULL, asset TEXT NOT NULL, class TEXT NOT NULL,
      applicable INTEGER NOT NULL, tested INTEGER NOT NULL, supported INTEGER NOT NULL,
      refuted INTEGER NOT NULL, unknown INTEGER NOT NULL, blocked INTEGER NOT NULL,
      not_applicable INTEGER NOT NULL, computed_at INTEGER NOT NULL,
      PRIMARY KEY(owner, asset, class),
      FOREIGN KEY(owner, asset) REFERENCES surface_asset(owner, id))`
      yield* sql`CREATE INDEX IF NOT EXISTS coverage_cell_class ON coverage_cell(owner, class, asset)`
      // One explanation per cell: a newer compile or block replaces the reason instead of stacking noise.
      yield* sql`CREATE TABLE IF NOT EXISTS unknown (
      owner TEXT NOT NULL, asset TEXT NOT NULL, class TEXT NOT NULL,
      reason TEXT NOT NULL CHECK(length(reason) > 0), blocker TEXT, next_action TEXT,
      created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
      PRIMARY KEY(owner, asset, class),
      FOREIGN KEY(owner, asset) REFERENCES surface_asset(owner, id))`
      yield* sql`PRAGMA user_version = ${sql.literal(String(Math.trunc(version)))}`
    }),
  )
}

export function make(sql: SqlClient.SqlClient) {
  const assets = (owner: string, id?: string) =>
    sql<Asset>`SELECT id, kind, locator, provenance, confidence, first_seen, last_seen
    FROM surface_asset WHERE owner = ${owner} AND (${id ?? null} IS NULL OR id = ${id ?? null})
    ORDER BY kind, locator, id`
  const requireAsset = Effect.fn(function* (owner: string, id: string) {
    const rows = yield* assets(owner, id)
    if (!rows[0]) return yield* Effect.fail(new Error(`Surface asset ${id} was not found in this engagement`))
    return rows[0]!
  })

  const upsertAsset = Effect.fn(function* (input: {
    owner: string
    id: string
    kind: AssetKind
    locator: string
    provenance: Provenance
    confidence: Confidence
    first_seen?: number
    last_seen?: number
  }) {
    const firstSeen = input.first_seen ?? Date.now()
    const lastSeen = input.last_seen ?? firstSeen
    // A re-observation may raise confidence but never lower it: a confirmed node does not become a
    // candidate because a weaker source mentions it again. The kind/locator guard keeps an id stable.
    const changed =
      yield* sql`INSERT INTO surface_asset(owner, id, kind, locator, provenance, confidence, first_seen, last_seen)
    VALUES (${input.owner}, ${input.id}, ${input.kind}, ${input.locator}, ${input.provenance}, ${input.confidence}, ${firstSeen}, ${lastSeen})
    ON CONFLICT(owner, id) DO UPDATE SET
      provenance = excluded.provenance,
      confidence = CASE
        WHEN surface_asset.confidence = 'confirmed' THEN 'confirmed'
        WHEN surface_asset.confidence = 'likely' AND excluded.confidence = 'candidate' THEN 'likely'
        ELSE excluded.confidence END,
      last_seen = MAX(surface_asset.last_seen, excluded.last_seen)
    WHERE surface_asset.kind = excluded.kind AND surface_asset.locator = excluded.locator
    RETURNING id`
    if (!changed[0])
      return yield* Effect.fail(new Error("Surface asset id already describes a different kind or locator"))
    return yield* requireAsset(input.owner, input.id)
  })

  const inputRows = (owner: string, id?: string) =>
    sql<InputRow>`SELECT id, asset, location, name, type, constraints, required, auth, ownership, sink, canonicalization
    FROM surface_input WHERE owner = ${owner} AND (${id ?? null} IS NULL OR id = ${id ?? null})
    ORDER BY asset, location, name, id`
  const presentInput = (row: InputRow): SurfaceInput => ({ ...row, required: row.required === 1 })
  const requireInput = Effect.fn(function* (owner: string, id: string) {
    const rows = yield* inputRows(owner, id)
    if (!rows[0]) return yield* Effect.fail(new Error(`Surface input ${id} was not found in this engagement`))
    return presentInput(rows[0]!)
  })

  const upsertInput = Effect.fn(function* (input: {
    owner: string
    id: string
    asset: string
    location: string
    name: string
    type?: string | null
    constraints?: string | null
    required?: boolean
    auth?: string | null
    ownership?: string | null
    sink?: string | null
    canonicalization?: string | null
  }) {
    const changed =
      yield* sql`INSERT INTO surface_input(owner, id, asset, location, name, type, constraints, required, auth, ownership, sink, canonicalization)
    VALUES (${input.owner}, ${input.id}, ${input.asset}, ${input.location}, ${input.name}, ${input.type ?? null},
      ${input.constraints ?? null}, ${input.required ? 1 : 0}, ${input.auth ?? null}, ${input.ownership ?? null},
      ${input.sink ?? null}, ${input.canonicalization ?? null})
    ON CONFLICT(owner, id) DO UPDATE SET
      location = excluded.location, name = excluded.name, type = excluded.type,
      constraints = excluded.constraints, required = excluded.required, auth = excluded.auth,
      ownership = excluded.ownership, sink = excluded.sink, canonicalization = excluded.canonicalization
    WHERE surface_input.asset = excluded.asset
    RETURNING id`
    if (!changed[0]) return yield* Effect.fail(new Error("Surface input id already belongs to a different asset"))
    return yield* requireInput(input.owner, input.id)
  })

  const threatRows = (owner: string, id?: string) =>
    sql<Threat>`SELECT id, asset, category, abuse_case, invariant, source FROM threat
    WHERE owner = ${owner} AND (${id ?? null} IS NULL OR id = ${id ?? null}) ORDER BY asset, id`
  const requireThreat = Effect.fn(function* (owner: string, id: string) {
    const rows = yield* threatRows(owner, id)
    if (!rows[0]) return yield* Effect.fail(new Error(`Threat ${id} was not found in this engagement`))
    return rows[0]!
  })

  const upsertThreat = Effect.fn(function* (input: {
    owner: string
    id: string
    asset: string
    category: string
    abuse_case: string
    invariant?: string | null
    source: string
  }) {
    const changed = yield* sql`INSERT INTO threat(owner, id, asset, category, abuse_case, invariant, source)
    VALUES (${input.owner}, ${input.id}, ${input.asset}, ${input.category}, ${input.abuse_case}, ${input.invariant ?? null}, ${input.source})
    ON CONFLICT(owner, id) DO UPDATE SET
      category = excluded.category, abuse_case = excluded.abuse_case,
      invariant = excluded.invariant, source = excluded.source
    WHERE threat.asset = excluded.asset
    RETURNING id`
    if (!changed[0]) return yield* Effect.fail(new Error("Threat id already belongs to a different asset"))
    return yield* requireThreat(input.owner, input.id)
  })

  const obligations = Effect.fn(function* (owner: string, id?: string) {
    const rows = yield* sql<ObligationRow>`SELECT id, asset, input, class, oracle, risk, priority, state,
      equivalence_key, rule_id, session, agent, rationale, claimed_at, completed_at, blocked_at, created_at, updated_at
    FROM obligation WHERE owner = ${owner} AND (${id ?? null} IS NULL OR id = ${id ?? null})
    ORDER BY asset, class, id`
    const links = yield* sql<{ obligation: string; artifact: string }>`SELECT obligation, artifact
    FROM obligation_evidence WHERE owner = ${owner} AND (${id ?? null} IS NULL OR obligation = ${id ?? null})
    ORDER BY obligation, artifact`
    const evidence = links.reduce((grouped, link) => {
      const artifacts = grouped.get(link.obligation)
      if (artifacts) artifacts.push(link.artifact)
      else grouped.set(link.obligation, [link.artifact])
      return grouped
    }, new Map<string, Array<string>>())
    return rows.map((row) => ({ ...row, task: taskKey(row.id), evidence: evidence.get(row.id) ?? [] }))
  })
  const requireObligation = Effect.fn(function* (owner: string, id: string) {
    const rows = yield* obligations(owner, id)
    if (!rows[0]) return yield* Effect.fail(new Error(`Obligation ${id} was not found in this engagement`))
    return rows[0]!
  })

  const upsertObligation = Effect.fn(function* (input: {
    owner: string
    id: string
    asset: string
    input?: string | null
    class: string
    oracle: string
    risk: Risk
    priority: number
    equivalence_key?: string | null
    rule_id: string
    state?: "derived" | "planned" | "not_applicable"
  }) {
    return yield* sql.withTransaction(
      Effect.gen(function* () {
        const now = Date.now()
        const inserted = yield* sql<{ id: string }>`INSERT INTO obligation(
          owner, id, asset, input, class, oracle, risk, priority, state, equivalence_key, rule_id,
          session, agent, rationale, claimed_at, completed_at, blocked_at, created_at, updated_at)
        VALUES (${input.owner}, ${input.id}, ${input.asset}, ${input.input ?? null}, ${input.class}, ${input.oracle},
          ${input.risk}, ${input.priority}, ${input.state ?? "derived"}, ${input.equivalence_key ?? null}, ${input.rule_id},
          NULL, NULL, NULL, NULL, NULL, NULL, ${now}, ${now})
        ON CONFLICT(owner, id) DO NOTHING
        RETURNING id`
        if (inserted[0]) return yield* requireObligation(input.owner, input.id)
        const existing = yield* sql<{ asset: string; class: string; rule_id: string }>`SELECT asset, class, rule_id
        FROM obligation WHERE owner = ${input.owner} AND id = ${input.id}`
        if (!existing[0]) return yield* Effect.fail(new Error(`Obligation ${input.id} could not be recorded`))
        if (
          existing[0].asset !== input.asset ||
          existing[0].class !== input.class ||
          existing[0].rule_id !== input.rule_id
        )
          return yield* Effect.fail(new Error("Obligation id already describes a different asset, class or rule"))
        // Redefine only work that has not started. A claimed or terminal obligation keeps the oracle and
        // priority it ran with, so coverage cannot be rewritten by recompiling against changed rules.
        yield* sql`UPDATE obligation SET
          input = ${input.input ?? null}, oracle = ${input.oracle}, risk = ${input.risk},
          priority = ${input.priority}, equivalence_key = ${input.equivalence_key ?? null}, updated_at = ${now}
        WHERE owner = ${input.owner} AND id = ${input.id} AND state IN ('derived','planned','not_applicable')
        AND (input IS NOT ${input.input ?? null} OR oracle != ${input.oracle} OR risk != ${input.risk}
          OR priority != ${input.priority} OR equivalence_key IS NOT ${input.equivalence_key ?? null})`
        return yield* requireObligation(input.owner, input.id)
      }),
    )
  })

  const claimObligation = Effect.fn(function* (input: Actor & { id: string }) {
    return yield* sql.withTransaction(
      Effect.gen(function* () {
        const now = Date.now()
        // The UPDATE is the first write so a concurrent claim takes the write lock without a read
        // snapshot upgrade. The EXISTS is the one-claim rule: coordination must already own the task.
        const changed = yield* sql<{ id: string }>`UPDATE obligation SET
          state = 'claimed', session = ${input.session}, agent = ${input.agent},
          claimed_at = ${now}, updated_at = ${now}
        WHERE owner = ${input.owner} AND id = ${input.id} AND state IN ('derived','planned')
        AND EXISTS (SELECT 1 FROM cyber_task t WHERE t.owner = ${input.owner} AND t.key = ${taskKey(input.id)}
          AND t.status = 'active' AND t.session = ${input.session} AND t.agent = ${input.agent})
        RETURNING id`
        if (!changed[0])
          return yield* Effect.fail(
            new Error(
              `Obligation ${input.id} is not pending, or its ${taskKey(input.id)} task is not actively claimed by this session and agent`,
            ),
          )
        return yield* requireObligation(input.owner, input.id)
      }),
    )
  })

  const completeObligation = Effect.fn(function* (
    input: Actor & {
      id: string
      outcome: Outcome
      rationale: string
      evidence: ReadonlyArray<string>
    },
  ) {
    if (input.evidence.length === 0)
      return yield* Effect.fail(new Error("Completing an obligation requires evidence references"))
    return yield* sql.withTransaction(
      Effect.gen(function* () {
        const now = Date.now()
        const key = taskKey(input.id)
        // The task's completed outcome is the oracle result. Wiring the obligation to it here means a
        // completion cannot precede its task or disagree with the evidence coordination accepted.
        const changed = yield* sql<{ id: string }>`UPDATE obligation SET
          state = ${input.outcome}, rationale = ${input.rationale},
          completed_at = ${now}, updated_at = ${now}
        WHERE owner = ${input.owner} AND id = ${input.id} AND state = 'claimed'
        AND session = ${input.session} AND agent = ${input.agent}
        AND EXISTS (SELECT 1 FROM cyber_task t WHERE t.owner = ${input.owner} AND t.key = ${key}
          AND t.status = 'completed' AND t.session = ${input.session} AND t.agent = ${input.agent}
          AND t.outcome = ${input.outcome})
        RETURNING id`
        if (!changed[0])
          return yield* Effect.fail(
            new Error(
              `Obligation ${input.id} is not claimed by this session and agent, or its ${key} task is not completed with outcome ${input.outcome}`,
            ),
          )
        const unique = [...new Set(input.evidence)]
        const linked = yield* sql<{ artifact: string }>`SELECT artifact FROM cyber_task_evidence
        WHERE owner = ${input.owner} AND task = ${key} AND ${sql.in("artifact", unique)}`
        if (linked.length !== unique.length)
          return yield* Effect.fail(
            new Error(`Obligation evidence must be completed output evidence from ${key} in this engagement`),
          )
        yield* sql`INSERT INTO obligation_evidence(owner, obligation, artifact)
        SELECT ${input.owner}, ${input.id}, artifact FROM cyber_task_evidence
        WHERE owner = ${input.owner} AND task = ${key} AND ${sql.in("artifact", unique)}
        ON CONFLICT DO NOTHING`
        return yield* requireObligation(input.owner, input.id)
      }),
    )
  })

  const blockObligation = Effect.fn(function* (input: Actor & { id: string; reason: string }) {
    return yield* sql.withTransaction(
      Effect.gen(function* () {
        const now = Date.now()
        // The claimant can block its own active work; the primary operator can also close abandoned
        // child work. A different worker cannot block a claim it does not own, and terminal work stays terminal.
        const changed = yield* sql<{ id: string }>`UPDATE obligation SET
          state = 'blocked', rationale = ${input.reason}, blocked_at = ${now}, updated_at = ${now}
        WHERE owner = ${input.owner} AND id = ${input.id}
        AND state IN ('derived','planned','claimed','running')
        AND ((session = ${input.session} AND agent = ${input.agent}) OR ${input.session} = ${input.owner})
        RETURNING id`
        if (!changed[0])
          return yield* Effect.fail(new Error("Obligation is terminal, missing, or owned by another session and agent"))
        return yield* requireObligation(input.owner, input.id)
      }),
    )
  })

  const coverage = Effect.fn(function* (owner: string) {
    return yield* sql.withTransaction(
      Effect.gen(function* () {
        const computedAt = Date.now()
        // coverage_cell is a cache of a fold over obligations. Replacing the owner's rows in one
        // transaction keeps a stale cell from surviving a recompile, and no model path writes it.
        yield* sql`DELETE FROM coverage_cell WHERE owner = ${owner}`
        yield* sql`INSERT INTO coverage_cell(
          owner, asset, class, applicable, tested, supported, refuted, unknown, blocked, not_applicable, computed_at)
        SELECT owner, asset, class,
          SUM(CASE WHEN state != 'not_applicable' THEN 1 ELSE 0 END),
          SUM(CASE WHEN state IN ('observed','supported','refuted') THEN 1 ELSE 0 END),
          SUM(CASE WHEN state = 'supported' THEN 1 ELSE 0 END),
          SUM(CASE WHEN state = 'refuted' THEN 1 ELSE 0 END),
          SUM(CASE WHEN state != 'not_applicable' AND state NOT IN ('observed','supported','refuted') THEN 1 ELSE 0 END),
          SUM(CASE WHEN state = 'blocked' THEN 1 ELSE 0 END),
          SUM(CASE WHEN state = 'not_applicable' THEN 1 ELSE 0 END),
          ${computedAt}
        FROM obligation WHERE owner = ${owner}
        GROUP BY owner, asset, class`
        const cells = yield* sql<Omit<CoverageCell, "gap">>`SELECT asset, class, applicable, tested, supported,
          refuted, unknown, blocked, not_applicable FROM coverage_cell WHERE owner = ${owner} ORDER BY asset, class`
        const assets = yield* sql<Omit<CoverageCell, "class" | "gap">>`SELECT asset,
          SUM(applicable) AS applicable, SUM(tested) AS tested, SUM(supported) AS supported,
          SUM(refuted) AS refuted, SUM(unknown) AS unknown, SUM(blocked) AS blocked,
          SUM(not_applicable) AS not_applicable
        FROM coverage_cell WHERE owner = ${owner} GROUP BY asset ORDER BY asset`
        const classes = yield* sql<Omit<CoverageCell, "asset" | "gap">>`SELECT class,
          SUM(applicable) AS applicable, SUM(tested) AS tested, SUM(supported) AS supported,
          SUM(refuted) AS refuted, SUM(unknown) AS unknown, SUM(blocked) AS blocked,
          SUM(not_applicable) AS not_applicable
        FROM coverage_cell WHERE owner = ${owner} GROUP BY class ORDER BY class`
        const reasons = yield* sql<
          Omit<Unknown, "created_at" | "updated_at">
        >`SELECT asset, class, reason, blocker, next_action
        FROM unknown WHERE owner = ${owner} ORDER BY asset, class`
        const present = cells.map((cell) => ({ ...cell, gap: cell.applicable - cell.tested }))
        return {
          cells: present,
          assets: assets.map((row) => ({ ...row, gap: row.applicable - row.tested })),
          classes: classes.map((row) => ({ ...row, gap: row.applicable - row.tested })),
          gaps: present
            .filter((cell) => cell.gap > 0)
            .map((cell) => ({
              asset: cell.asset,
              class: cell.class,
              missing: cell.gap,
              reasons: reasons
                .filter((reason) => reason.asset === cell.asset && reason.class === cell.class)
                .map((reason) => ({
                  reason: reason.reason,
                  blocker: reason.blocker,
                  next_action: reason.next_action,
                })),
            })),
        }
      }),
    )
  })

  const unknownRows = (owner: string, asset?: string, classification?: string) =>
    sql<Unknown>`SELECT asset, class, reason, blocker, next_action, created_at, updated_at FROM unknown
    WHERE owner = ${owner} AND (${asset ?? null} IS NULL OR asset = ${asset ?? null})
      AND (${classification ?? null} IS NULL OR class = ${classification ?? null})
    ORDER BY asset, class`
  const requireUnknown = Effect.fn(function* (owner: string, asset: string, classification: string) {
    const rows = yield* unknownRows(owner, asset, classification)
    if (!rows[0])
      return yield* Effect.fail(new Error(`Unknown row ${asset}/${classification} was not found in this engagement`))
    return rows[0]!
  })

  const upsertUnknown = Effect.fn(function* (input: {
    owner: string
    asset: string
    class: string
    reason: string
    blocker?: string | null
    next_action?: string | null
  }) {
    const now = Date.now()
    const changed = yield* sql<{
      asset: string
    }>`INSERT INTO unknown(owner, asset, class, reason, blocker, next_action, created_at, updated_at)
    VALUES (${input.owner}, ${input.asset}, ${input.class}, ${input.reason}, ${input.blocker ?? null}, ${input.next_action ?? null}, ${now}, ${now})
    ON CONFLICT(owner, asset, class) DO UPDATE SET
      reason = excluded.reason, blocker = excluded.blocker, next_action = excluded.next_action, updated_at = excluded.updated_at
    RETURNING asset`
    if (!changed[0])
      return yield* Effect.fail(new Error(`Unknown row ${input.asset}/${input.class} could not be recorded`))
    return yield* requireUnknown(input.owner, input.asset, input.class)
  })

  const clearUnknown = Effect.fn(function* (owner: string, asset: string, classification: string) {
    const cleared = yield* sql<{ asset: string }>`DELETE FROM unknown
    WHERE owner = ${owner} AND asset = ${asset} AND class = ${classification} RETURNING asset`
    return cleared.length > 0
  })

  return {
    upsertAsset,
    upsertInput,
    upsertThreat,
    listAssets: (owner: string) => assets(owner),
    listInputs: (owner: string) => inputRows(owner).pipe(Effect.map((rows) => rows.map(presentInput))),
    listThreats: (owner: string) => threatRows(owner),
    upsertObligation,
    listObligations: (owner: string) => obligations(owner),
    claimObligation,
    completeObligation,
    blockObligation,
    coverage,
    upsertUnknown,
    clearUnknown,
    unknowns: (owner: string) => unknownRows(owner),
  }
}
