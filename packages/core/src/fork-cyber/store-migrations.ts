export * as ForkCyberStoreMigrations from "./store-migrations.js"

import { Effect, Schedule } from "effect"
import { SqlClient } from "effect/sql"
import type { SqlError } from "effect/sql/SqlError"
import { ForkCyberCoordination } from "./coordination.js"
import { ForkCyberInteract } from "./interact.js"
import { ForkCyberStoreWebSession } from "./store-web-session.js"

type Coordination = ReturnType<typeof ForkCyberCoordination.make>
type Migration = { version: number; up: Effect.Effect<void, SqlError> }

export const migrate = Effect.fn("ForkCyberStoreMigrations.migrate")(function* (
  sql: SqlClient.SqlClient,
  version: number,
  coordination: Coordination,
) {
  const migrations = steps(sql, coordination)
  const versions = migrations.map((migration) => migration.version)
  if (versions.some((migration, index) => migration !== index + 1))
    return yield* Effect.fail(new Error("OpenCyber evidence migrations are not contiguous"))
  const latest = versions.at(-1) ?? 0
  if (!Number.isInteger(version) || version < 0 || version > latest)
    return yield* Effect.fail(new Error("Unsupported OpenCyber evidence database version"))
  yield* Effect.forEach(
    migrations.filter((step) => version < step.version),
    (step) => retryLockTimeout(step.up),
    { discard: true },
  )
})

// Concurrent first-open migrations can acquire a stale deferred SQLite snapshot, so the whole
// rolled-back migration is retried, never just its last statement.
const retryLockTimeout = <A>(effect: Effect.Effect<A, SqlError>) =>
  effect.pipe(
    Effect.retry({
      while: (error) => error.reason._tag === "LockTimeoutError",
      times: 3,
      schedule: Schedule.spaced(25),
    }),
  )

const steps = (sql: SqlClient.SqlClient, coordination: Coordination): ReadonlyArray<Migration> => [
  {
    version: 1,
    up: sql.withTransaction(
      Effect.gen(function* () {
        yield* sql`CREATE TABLE IF NOT EXISTS engagement (
      owner TEXT PRIMARY KEY, revision INTEGER NOT NULL, manifest TEXT NOT NULL)`
        yield* sql`CREATE TABLE IF NOT EXISTS legacy_tombstone (owner TEXT PRIMARY KEY)`
        yield* sql`CREATE TABLE IF NOT EXISTS note (
      seq INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, origin TEXT NOT NULL,
      content TEXT NOT NULL, created_at INTEGER NOT NULL, UNIQUE(owner, origin))`
        yield* sql`CREATE INDEX IF NOT EXISTS note_owner ON note(owner, seq)`
        yield* sql`CREATE TABLE IF NOT EXISTS execution (
      id TEXT PRIMARY KEY, owner TEXT NOT NULL, session TEXT NOT NULL, tool TEXT NOT NULL,
      agent TEXT NOT NULL, started_at INTEGER NOT NULL, finished_at INTEGER, provenance TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('running','completed','error')),
      UNIQUE(owner, id))`
        yield* sql`CREATE INDEX IF NOT EXISTS execution_owner ON execution(owner, started_at, id)`
        yield* sql`CREATE TABLE IF NOT EXISTS artifact (
      id TEXT PRIMARY KEY, owner TEXT NOT NULL, execution TEXT NOT NULL, kind TEXT NOT NULL,
      media_type TEXT NOT NULL, sha256 TEXT NOT NULL, bytes INTEGER NOT NULL, data TEXT NOT NULL,
      UNIQUE(owner, id), FOREIGN KEY(owner, execution) REFERENCES execution(owner, id))`
        yield* sql`CREATE INDEX IF NOT EXISTS artifact_execution ON artifact(owner, execution)`
        yield* sql`CREATE TABLE IF NOT EXISTS finding (
      id TEXT PRIMARY KEY, owner TEXT NOT NULL, revision INTEGER NOT NULL,
      title TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('candidate','confirmed','discarded')),
      rationale TEXT NOT NULL, updated_at INTEGER NOT NULL, UNIQUE(owner, id))`
        yield* sql`CREATE INDEX IF NOT EXISTS finding_owner ON finding(owner, updated_at, id)`
        yield* sql`CREATE TABLE IF NOT EXISTS finding_evidence (
      owner TEXT NOT NULL, finding TEXT NOT NULL, artifact TEXT NOT NULL,
      PRIMARY KEY(owner, finding, artifact),
      FOREIGN KEY(owner, finding) REFERENCES finding(owner, id),
      FOREIGN KEY(owner, artifact) REFERENCES artifact(owner, id))`
        yield* sql`PRAGMA user_version = 1`
      }),
    ),
  },
  {
    version: 2,
    up: sql.withTransaction(
      Effect.gen(function* () {
        yield* sql`CREATE TABLE IF NOT EXISTS http_budget (owner TEXT PRIMARY KEY, next_at REAL NOT NULL)`
        yield* sql`PRAGMA user_version = 2`
      }),
    ),
  },
  {
    version: 3,
    up: coordination.initialize,
  },
  {
    version: 4,
    up: sql.withTransaction(
      Effect.gen(function* () {
        yield* sql`CREATE TABLE IF NOT EXISTS network_budget (owner TEXT PRIMARY KEY, reserved_bytes INTEGER NOT NULL)`
        yield* sql`PRAGMA user_version = 4`
      }),
    ),
  },
  {
    version: 5,
    up: sql.withTransaction(
      Effect.gen(function* () {
        yield* sql`CREATE TABLE IF NOT EXISTS finding_validation (
        owner TEXT NOT NULL, finding TEXT NOT NULL, details TEXT NOT NULL,
        PRIMARY KEY(owner, finding), FOREIGN KEY(owner, finding) REFERENCES finding(owner, id))`
        yield* sql`CREATE TABLE IF NOT EXISTS engagement_approval (
        owner TEXT NOT NULL, revision INTEGER NOT NULL, manifest TEXT NOT NULL, sha256 TEXT NOT NULL,
        approved_at INTEGER NOT NULL, source TEXT NOT NULL, PRIMARY KEY(owner, revision))`
        yield* sql`CREATE TABLE IF NOT EXISTS cyber_task_retry (
        owner TEXT NOT NULL, predecessor TEXT NOT NULL, successor TEXT NOT NULL, reason TEXT NOT NULL,
        effect_state TEXT NOT NULL, authorization TEXT NOT NULL, reconciliation TEXT NOT NULL,
        PRIMARY KEY(owner, predecessor), UNIQUE(owner, successor),
        FOREIGN KEY(owner, predecessor) REFERENCES cyber_task(owner, key),
        FOREIGN KEY(owner, successor) REFERENCES cyber_task(owner, key))`
        // Earlier confirmation recorded traceability only; preserve its evidence as a candidate.
        yield* sql`UPDATE finding SET status = 'candidate', revision = revision + 1
        WHERE status = 'confirmed' AND NOT EXISTS (SELECT 1 FROM finding_validation v WHERE v.owner = finding.owner AND v.finding = finding.id)`
        yield* sql`PRAGMA user_version = 5`
      }),
    ),
  },
  {
    version: 6,
    up: sql.withTransaction(
      Effect.gen(function* () {
        // Charge the whole job allowance before network access. Never refund on crashes or cancellation.
        yield* sql`CREATE TABLE IF NOT EXISTS harness_request (sha256 TEXT PRIMARY KEY, content TEXT NOT NULL)`
        yield* sql`CREATE TABLE IF NOT EXISTS harness_attempt (
        id TEXT PRIMARY KEY, owner TEXT NOT NULL, session TEXT NOT NULL, message TEXT NOT NULL, logical_step INTEGER,
        started_at INTEGER NOT NULL, finished_at INTEGER, status TEXT NOT NULL,
        request_sha256 TEXT NOT NULL REFERENCES harness_request(sha256), result TEXT)`
        yield* sql`CREATE INDEX IF NOT EXISTS harness_attempt_session ON harness_attempt(session, started_at, id)`
        yield* sql`PRAGMA user_version = 6`
      }),
    ),
  },
  {
    version: 7,
    up: sql.withTransaction(
      Effect.gen(function* () {
        // Decisions are append-only. The application has no update or delete path, and the trigger refuses updates.
        yield* sql`CREATE TABLE IF NOT EXISTS cyber_decision (
        seq INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, session TEXT NOT NULL, agent TEXT NOT NULL,
        tool TEXT NOT NULL, mode TEXT NOT NULL, risk TEXT, decision TEXT NOT NULL CHECK (decision IN ('allow', 'deny')),
        reason TEXT NOT NULL, target TEXT, created_at INTEGER NOT NULL)`
        yield* sql`CREATE INDEX IF NOT EXISTS cyber_decision_owner ON cyber_decision(owner, seq)`
        yield* sql`CREATE TRIGGER IF NOT EXISTS cyber_decision_append_only BEFORE UPDATE ON cyber_decision
        BEGIN SELECT RAISE(ABORT, 'cyber decisions are append-only'); END`
        yield* sql`PRAGMA user_version = 7`
      }),
    ),
  },
  {
    version: 8,
    up: sql.withTransaction(
      Effect.gen(function* () {
        // Each retest execution is linked to the finding it re-checked. Retests never change the finding status.
        yield* sql`CREATE TABLE IF NOT EXISTS finding_retest (
        owner TEXT NOT NULL, finding TEXT NOT NULL, execution TEXT NOT NULL, created_at INTEGER NOT NULL,
        PRIMARY KEY(owner, execution))`
        yield* sql`CREATE INDEX IF NOT EXISTS finding_retest_finding ON finding_retest(owner, finding, created_at)`
        yield* sql`PRAGMA user_version = 8`
      }),
    ),
  },
  {
    version: 9,
    up: sql.withTransaction(
      Effect.gen(function* () {
        // Operator approvals for one R2 action on one target. An approval is honoured only until it expires.
        yield* sql`CREATE TABLE IF NOT EXISTS validation_approval (
        owner TEXT NOT NULL, id TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
        approver TEXT NOT NULL, approved_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
        PRIMARY KEY(owner, id))`
        yield* sql`CREATE INDEX IF NOT EXISTS validation_approval_subject ON validation_approval(owner, action, target, expires_at)`
        yield* sql`PRAGMA user_version = 9`
      }),
    ),
  },
  {
    version: 10,
    up: sql.withTransaction(
      Effect.gen(function* () {
        // Credentials are sealed before they reach this table, so a database copy holds no plaintext. Leases are
        // append-only, like decisions, and never hold a value.
        yield* sql`CREATE TABLE IF NOT EXISTS engagement_credential (
        owner TEXT NOT NULL, label TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('directory_bind', 'cloud_key')),
        expires_at INTEGER NOT NULL, revoked_at INTEGER, nonce TEXT NOT NULL, ciphertext TEXT NOT NULL,
        created_at INTEGER NOT NULL, PRIMARY KEY(owner, label))`
        yield* sql`CREATE TABLE IF NOT EXISTS cyber_credential_lease (
        seq INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, label TEXT NOT NULL, action TEXT NOT NULL,
        target TEXT, execution TEXT, outcome TEXT NOT NULL CHECK (outcome IN ('granted', 'refused')),
        reason TEXT NOT NULL, created_at INTEGER NOT NULL)`
        yield* sql`CREATE INDEX IF NOT EXISTS cyber_credential_lease_owner ON cyber_credential_lease(owner, seq)`
        yield* sql`CREATE TRIGGER IF NOT EXISTS cyber_credential_lease_append_only BEFORE UPDATE ON cyber_credential_lease
        BEGIN SELECT RAISE(ABORT, 'credential leases are append-only'); END`
        yield* sql`PRAGMA user_version = 10`
      }),
    ),
  },
  {
    // SQLite cannot widen a CHECK constraint in place, so the table is rebuilt. Rows keep their sealed values.
    version: 11,
    up: sql.withTransaction(
      Effect.gen(function* () {
        yield* sql`CREATE TABLE engagement_credential_v11 (
        owner TEXT NOT NULL, label TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('directory_bind', 'cloud_key', 'database_login')),
        expires_at INTEGER NOT NULL, revoked_at INTEGER, nonce TEXT NOT NULL, ciphertext TEXT NOT NULL,
        created_at INTEGER NOT NULL, PRIMARY KEY(owner, label))`
        yield* sql`INSERT INTO engagement_credential_v11 SELECT * FROM engagement_credential`
        yield* sql`DROP TABLE engagement_credential`
        yield* sql`ALTER TABLE engagement_credential_v11 RENAME TO engagement_credential`
        yield* sql`PRAGMA user_version = 11`
      }),
    ),
  },
  {
    // host_login (OC-302) joins the kinds the credential table accepts. Same rebuild as version 11.
    version: 12,
    up: sql.withTransaction(
      Effect.gen(function* () {
        yield* sql`CREATE TABLE engagement_credential_v12 (
        owner TEXT NOT NULL, label TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('directory_bind', 'cloud_key', 'database_login', 'host_login')),
        expires_at INTEGER NOT NULL, revoked_at INTEGER, nonce TEXT NOT NULL, ciphertext TEXT NOT NULL,
        created_at INTEGER NOT NULL, PRIMARY KEY(owner, label))`
        yield* sql`INSERT INTO engagement_credential_v12 SELECT * FROM engagement_credential`
        yield* sql`DROP TABLE engagement_credential`
        yield* sql`ALTER TABLE engagement_credential_v12 RENAME TO engagement_credential`
        yield* sql`PRAGMA user_version = 12`
      }),
    ),
  },
  {
    // ForkCyberCredentials.Kind validates kinds at the Effect Schema boundary, so the table only
    // requires a non-empty kind. Same rebuild as versions 11 and 12, preserving every sealed row.
    version: 13,
    up: sql.withTransaction(
      Effect.gen(function* () {
        yield* sql`CREATE TABLE engagement_credential_v13 (
        owner TEXT NOT NULL, label TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (length(kind) > 0),
        expires_at INTEGER NOT NULL, revoked_at INTEGER, nonce TEXT NOT NULL, ciphertext TEXT NOT NULL,
        created_at INTEGER NOT NULL, PRIMARY KEY(owner, label))`
        yield* sql`INSERT INTO engagement_credential_v13 SELECT * FROM engagement_credential`
        yield* sql`DROP TABLE engagement_credential`
        yield* sql`ALTER TABLE engagement_credential_v13 RENAME TO engagement_credential`
        yield* sql`PRAGMA user_version = 13`
      }),
    ),
  },
  {
    // Attack Surface Graph (coverage-runtime.md section 4.3). Assets and inputs merge by their deterministic
    // identity; ingests and gaps are append-only history. No SQL newer than SQLite 3.39.4 is used.
    version: 14,
    up: sql.withTransaction(
      Effect.gen(function* () {
        yield* sql`CREATE TABLE IF NOT EXISTS surface_asset (
        id TEXT PRIMARY KEY, owner TEXT NOT NULL, kind TEXT NOT NULL, locator TEXT NOT NULL,
        label TEXT NOT NULL, provenance TEXT NOT NULL, confidence TEXT NOT NULL,
        first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, attributes TEXT NOT NULL,
        UNIQUE(owner, id), UNIQUE(owner, kind, locator))`
        yield* sql`CREATE INDEX IF NOT EXISTS surface_asset_kind ON surface_asset(owner, kind)`
        yield* sql`CREATE INDEX IF NOT EXISTS surface_asset_confidence ON surface_asset(owner, confidence)`
        yield* sql`CREATE TABLE IF NOT EXISTS surface_input (
        id TEXT PRIMARY KEY, owner TEXT NOT NULL, asset TEXT NOT NULL, location TEXT NOT NULL,
        name TEXT NOT NULL, type TEXT NOT NULL, constraints TEXT NOT NULL, required INTEGER NOT NULL,
        auth TEXT NOT NULL, ownership TEXT NOT NULL, sink TEXT NOT NULL, canonicalization TEXT NOT NULL,
        provenance TEXT NOT NULL, confidence TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
        UNIQUE(owner, asset, location, name), UNIQUE(owner, id),
        FOREIGN KEY(owner, asset) REFERENCES surface_asset(owner, id))`
        yield* sql`CREATE INDEX IF NOT EXISTS surface_input_asset ON surface_input(owner, asset)`
        yield* sql`CREATE INDEX IF NOT EXISTS surface_input_confidence ON surface_input(owner, confidence)`
        yield* sql`CREATE TABLE IF NOT EXISTS surface_edge (
        owner TEXT NOT NULL, from_asset TEXT NOT NULL, to_asset TEXT NOT NULL, kind TEXT NOT NULL,
        provenance TEXT NOT NULL, confidence TEXT NOT NULL,
        PRIMARY KEY(owner, from_asset, to_asset, kind),
        FOREIGN KEY(owner, from_asset) REFERENCES surface_asset(owner, id),
        FOREIGN KEY(owner, to_asset) REFERENCES surface_asset(owner, id))`
        yield* sql`CREATE INDEX IF NOT EXISTS surface_edge_from ON surface_edge(owner, from_asset, kind)`
        yield* sql`CREATE INDEX IF NOT EXISTS surface_edge_to ON surface_edge(owner, to_asset, kind)`
        yield* sql`CREATE TABLE IF NOT EXISTS surface_ingest (
        seq INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, execution TEXT NOT NULL,
        source TEXT NOT NULL, artifact TEXT, sha256 TEXT NOT NULL, bytes INTEGER NOT NULL,
        counts TEXT NOT NULL, created_at INTEGER NOT NULL)`
        yield* sql`CREATE INDEX IF NOT EXISTS surface_ingest_owner ON surface_ingest(owner, seq)`
        yield* sql`CREATE TRIGGER IF NOT EXISTS surface_ingest_append_only BEFORE UPDATE ON surface_ingest
        BEGIN SELECT RAISE(ABORT, 'surface ingests are append-only'); END`
        yield* sql`CREATE TABLE IF NOT EXISTS surface_gap (
        seq INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, source TEXT NOT NULL, asset TEXT,
        reason TEXT NOT NULL, blocker TEXT NOT NULL, next_action TEXT NOT NULL, created_at INTEGER NOT NULL)`
        yield* sql`CREATE INDEX IF NOT EXISTS surface_gap_owner ON surface_gap(owner, seq)`
        yield* sql`CREATE INDEX IF NOT EXISTS surface_gap_source ON surface_gap(owner, source, seq)`
        yield* sql`CREATE TRIGGER IF NOT EXISTS surface_gap_append_only BEFORE UPDATE ON surface_gap
        BEGIN SELECT RAISE(ABORT, 'surface gaps are append-only'); END`
        yield* sql`PRAGMA user_version = 14`
      }),
    ),
  },
  {
    // Obligation compiler and coverage (coverage-runtime.md sections 4.2 and 4.5; A2). Rule packs are global,
    // reviewed manifests; obligations are owner-scoped and derive their state from cyber_task and its evidence.
    // coverage_unknown is append-only history, and coverage_cell is a derived view. No SQL newer than 3.39.4.
    version: 15,
    up: sql.withTransaction(
      Effect.gen(function* () {
        yield* sql`CREATE TABLE IF NOT EXISTS rule_pack (
        id TEXT NOT NULL, version INTEGER NOT NULL, sha256 TEXT NOT NULL, manifest TEXT NOT NULL,
        reviewed_by TEXT NOT NULL, reviewed_at TEXT NOT NULL, created_at INTEGER NOT NULL,
        PRIMARY KEY(id, version))`
        yield* sql`CREATE TABLE IF NOT EXISTS obligation (
        id TEXT PRIMARY KEY, owner TEXT NOT NULL, asset TEXT NOT NULL,
        rule_id TEXT NOT NULL, rule_version INTEGER NOT NULL, rule TEXT NOT NULL,
        class TEXT NOT NULL, oracle TEXT NOT NULL, risk TEXT NOT NULL, phase TEXT NOT NULL,
        priority INTEGER NOT NULL, equivalence_key TEXT NOT NULL, hypothesis TEXT NOT NULL,
        procedure TEXT NOT NULL, created_at INTEGER NOT NULL, superseded_at INTEGER,
        UNIQUE(owner, id),
        FOREIGN KEY(owner, asset) REFERENCES surface_asset(owner, id),
        FOREIGN KEY(rule_id, rule_version) REFERENCES rule_pack(id, version))`
        yield* sql`CREATE INDEX IF NOT EXISTS obligation_owner ON obligation(owner, priority, id)`
        yield* sql`CREATE INDEX IF NOT EXISTS obligation_asset ON obligation(owner, asset, class)`
        yield* sql`CREATE INDEX IF NOT EXISTS obligation_rule ON obligation(rule_id, rule_version)`
        yield* sql`CREATE TABLE IF NOT EXISTS obligation_input (
        owner TEXT NOT NULL, obligation TEXT NOT NULL, input TEXT NOT NULL,
        PRIMARY KEY(owner, obligation, input),
        FOREIGN KEY(owner, obligation) REFERENCES obligation(owner, id),
        FOREIGN KEY(owner, input) REFERENCES surface_input(owner, id))`
        yield* sql`CREATE INDEX IF NOT EXISTS obligation_input_input ON obligation_input(owner, input)`
        yield* sql`CREATE TABLE IF NOT EXISTS coverage_unknown (
        seq INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, obligation TEXT, asset TEXT,
        class TEXT NOT NULL,
        reason TEXT NOT NULL CHECK(reason IN ('not_started', 'blocked', 'inconclusive', 'control_failure')),
        blocker TEXT NOT NULL, next_action TEXT NOT NULL,
        source TEXT NOT NULL CHECK(source IN ('compiler', 'execution')), created_at INTEGER NOT NULL,
        UNIQUE(owner, obligation, reason, blocker),
        FOREIGN KEY(owner, obligation) REFERENCES obligation(owner, id),
        FOREIGN KEY(owner, asset) REFERENCES surface_asset(owner, id))`
        yield* sql`CREATE INDEX IF NOT EXISTS coverage_unknown_owner ON coverage_unknown(owner, seq)`
        yield* sql`CREATE INDEX IF NOT EXISTS coverage_unknown_obligation ON coverage_unknown(owner, obligation)`
        // NULL columns are distinct in a UNIQUE table constraint, so IFNULL makes control-failure unknowns idempotent.
        yield* sql`CREATE UNIQUE INDEX IF NOT EXISTS coverage_unknown_dedupe
        ON coverage_unknown(owner, IFNULL(obligation, ''), reason, blocker)`
        yield* sql`CREATE TRIGGER IF NOT EXISTS coverage_unknown_append_only BEFORE UPDATE ON coverage_unknown
        BEGIN SELECT RAISE(ABORT, 'coverage unknowns are append-only'); END`
        // A cell is derived: tested means the oracle returned supported, refuted or observed with evidence.
        // unknown includes planned, claimed, running, blocked and inconclusive obligations.
        yield* sql`CREATE VIEW IF NOT EXISTS coverage_cell AS
        SELECT o.owner AS owner, o.asset AS asset, o.class AS class, COUNT(*) AS applicable,
          SUM(CASE WHEN t.status = 'completed' AND t.outcome IN ('supported', 'refuted', 'observed') THEN 1 ELSE 0 END) AS tested,
          SUM(CASE WHEN t.status = 'completed' AND t.outcome = 'supported' THEN 1 ELSE 0 END) AS supported,
          SUM(CASE WHEN t.status = 'completed' AND t.outcome = 'refuted' THEN 1 ELSE 0 END) AS refuted,
          SUM(CASE WHEN t.status = 'completed' AND t.outcome = 'observed' THEN 1 ELSE 0 END) AS observed,
          SUM(CASE WHEN t.status = 'completed' AND t.outcome = 'inconclusive' THEN 1 ELSE 0 END) AS inconclusive,
          SUM(CASE WHEN t.status = 'blocked' THEN 1 ELSE 0 END) AS blocked,
          SUM(CASE WHEN t.status IS NULL OR t.status = 'pending' OR t.status = 'active' THEN 1 ELSE 0 END) AS not_started,
          SUM(CASE WHEN t.status IS NULL OR t.status IN ('pending', 'active', 'blocked')
            OR (t.status = 'completed' AND (t.outcome IS NULL OR t.outcome NOT IN ('supported', 'refuted', 'observed')))
            THEN 1 ELSE 0 END) AS unknown
        FROM obligation o
        LEFT JOIN cyber_task t ON t.owner = o.owner AND t.key = 'obligation:' || o.id
        WHERE o.superseded_at IS NULL
        GROUP BY o.owner, o.asset, o.class`
        yield* sql`PRAGMA user_version = 15`
      }),
    ),
  },
  {
    // Model roles, variant analysis, chains and the critic (coverage-runtime.md sections 4.7 and 4.8; A4).
    // Reviews bind to a store-computed subject, chains to ordered finding rows, and variants to compiled
    // obligations. All SQL stays within SQLite 3.39.4.
    version: 16,
    up: sql.withTransaction(
      Effect.gen(function* () {
        yield* sql`CREATE TABLE IF NOT EXISTS finding_review (
        owner TEXT NOT NULL, finding TEXT NOT NULL, subject TEXT NOT NULL,
        verdict TEXT NOT NULL CHECK(verdict IN ('support', 'refute', 'inconclusive')),
        reasons TEXT NOT NULL, control TEXT NOT NULL, control_evidence TEXT NOT NULL,
        reviewer_session TEXT NOT NULL, reviewer_agent TEXT NOT NULL, created_at INTEGER NOT NULL,
        PRIMARY KEY(owner, finding, subject, reviewer_session),
        FOREIGN KEY(owner, finding) REFERENCES finding(owner, id))`
        yield* sql`CREATE INDEX IF NOT EXISTS finding_review_finding ON finding_review(owner, finding, created_at)`
        yield* sql`CREATE TABLE IF NOT EXISTS finding_condition (
        owner TEXT NOT NULL, finding TEXT NOT NULL,
        kind TEXT NOT NULL CHECK(kind IN ('precondition', 'postcondition')),
        predicate TEXT NOT NULL, PRIMARY KEY(owner, finding, kind, predicate),
        FOREIGN KEY(owner, finding) REFERENCES finding(owner, id))`
        yield* sql`CREATE INDEX IF NOT EXISTS finding_condition_finding ON finding_condition(owner, finding, kind)`
        yield* sql`CREATE TABLE IF NOT EXISTS finding_variant (
        owner TEXT NOT NULL, finding TEXT NOT NULL, obligation TEXT NOT NULL, rule_id TEXT NOT NULL,
        class TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY(owner, finding, obligation),
        FOREIGN KEY(owner, finding) REFERENCES finding(owner, id),
        FOREIGN KEY(owner, obligation) REFERENCES obligation(owner, id))`
        yield* sql`CREATE TABLE IF NOT EXISTS finding_chain (
        owner TEXT NOT NULL, id TEXT NOT NULL, title TEXT NOT NULL, created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL, PRIMARY KEY(owner, id))`
        yield* sql`CREATE TABLE IF NOT EXISTS finding_chain_link (
        owner TEXT NOT NULL, chain TEXT NOT NULL, from_finding TEXT NOT NULL, to_finding TEXT NOT NULL,
        evidence TEXT NOT NULL, note TEXT NOT NULL, created_at INTEGER NOT NULL,
        PRIMARY KEY(owner, chain, from_finding, to_finding),
        FOREIGN KEY(owner, chain) REFERENCES finding_chain(owner, id),
        FOREIGN KEY(owner, from_finding) REFERENCES finding(owner, id),
        FOREIGN KEY(owner, to_finding) REFERENCES finding(owner, id))`
        yield* sql`CREATE INDEX IF NOT EXISTS finding_chain_link_chain ON finding_chain_link(owner, chain, created_at)`
        yield* sql`PRAGMA user_version = 16`
      }),
    ),
  },
  {
    // Optional finding triage metadata. It stays separate so the finding row and its revision contract do not change.
    version: 17,
    up: sql.withTransaction(
      Effect.gen(function* () {
        yield* sql`CREATE TABLE IF NOT EXISTS finding_metadata (
        owner TEXT NOT NULL, finding TEXT NOT NULL, severity TEXT, cwe TEXT, cvss TEXT, cvss_score REAL,
        confidence REAL, dedupe_key TEXT, remediation TEXT, references_json TEXT,
        PRIMARY KEY(owner, finding), FOREIGN KEY(owner, finding) REFERENCES finding(owner, id))`
        yield* sql`CREATE INDEX IF NOT EXISTS finding_metadata_severity ON finding_metadata(owner, severity)`
        yield* sql`PRAGMA user_version = 17`
      }),
    ),
  },
  {
    // OAST correlation tokens and recorded callbacks. The listener records a callback through the repository,
    // never through the model-facing tool.
    version: 18,
    up: ForkCyberInteract.migrate(sql, 18),
  },
  {
    // Sealed web identity state for sequence. The binding includes the origin, so a copied row does not open.
    version: 19,
    up: ForkCyberStoreWebSession.migrate(sql, 19),
  },
  {
    // Engagement proposals and structured note metadata. Both are separate additive tables: approved scope lives in
    // engagement and engagement_approval, and notes keep their original content and origin. Older binaries ignore both.
    version: 20,
    up: sql.withTransaction(
      Effect.gen(function* () {
        yield* sql`CREATE TABLE IF NOT EXISTS note_metadata (
        owner TEXT NOT NULL, origin TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'observation', references_json TEXT,
        PRIMARY KEY(owner, origin))`
        yield* sql`CREATE TABLE IF NOT EXISTS engagement_proposal (
        owner TEXT PRIMARY KEY, base_revision INTEGER NOT NULL, manifest TEXT NOT NULL,
        sha256 TEXT NOT NULL, created_at INTEGER NOT NULL, session TEXT NOT NULL, agent TEXT NOT NULL)`
        yield* sql`PRAGMA user_version = 20`
      }),
    ),
  },
]
