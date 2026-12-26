export * as ForkCyberStoreArchive from "./store-archive.js"

import { Effect } from "effect"
import { SqlClient } from "effect/sql"
import type { SqlError } from "effect/sql/SqlError"

type Dependencies = {
  digest: (bytes: Uint8Array) => string
  manifest: (owner: string) => Effect.Effect<ReadonlyArray<{ revision: number; manifest: string }>, SqlError>
}

export function make(sql: SqlClient.SqlClient, dependencies: Dependencies) {
  const exportArchive = (owner: string) =>
    sql.withTransaction(
      Effect.gen(function* () {
        const artifacts = yield* sql<{
          id: string
          data: string
          sha256: string
          bytes: number
        }>`SELECT * FROM artifact WHERE owner = ${owner} ORDER BY id`
        for (const artifact of artifacts) {
          const bytes = Buffer.from(artifact.data, "base64")
          if (bytes.byteLength !== artifact.bytes || dependencies.digest(bytes) !== artifact.sha256)
            return yield* Effect.fail(new Error(`Artifact integrity check failed: ${artifact.id}`))
        }
        return {
          format: "opencyber-archive-v2",
          owner,
          exported_at: Date.now(),
          engagement: yield* dependencies.manifest(owner),
          approvals: yield* sql`SELECT * FROM engagement_approval WHERE owner = ${owner} ORDER BY revision`,
          engagement_proposal: yield* sql`SELECT * FROM engagement_proposal WHERE owner = ${owner}`,
          notes: yield* sql`SELECT n.seq, n.owner, n.origin, n.content, n.created_at,
            COALESCE(m.kind, 'observation') AS kind, m.references_json
            FROM note n LEFT JOIN note_metadata m ON m.owner = n.owner AND m.origin = n.origin
            WHERE n.owner = ${owner} ORDER BY n.seq`,
          note_metadata: yield* sql`SELECT * FROM note_metadata WHERE owner = ${owner} ORDER BY origin`,
          executions: yield* sql`SELECT * FROM execution WHERE owner = ${owner} ORDER BY started_at, id`,
          artifacts,
          findings: yield* sql`SELECT * FROM finding WHERE owner = ${owner} ORDER BY id`,
          finding_metadata: yield* sql`SELECT * FROM finding_metadata WHERE owner = ${owner} ORDER BY finding`,
          evidence: yield* sql`SELECT * FROM finding_evidence WHERE owner = ${owner} ORDER BY finding, artifact`,
          finding_validation: yield* sql`SELECT * FROM finding_validation WHERE owner = ${owner} ORDER BY finding`,
          finding_reviews: yield* sql`SELECT * FROM finding_review WHERE owner = ${owner} ORDER BY finding, created_at, reviewer_session`,
          finding_conditions:
            yield* sql`SELECT * FROM finding_condition WHERE owner = ${owner} ORDER BY finding, kind, predicate`,
          finding_variants:
            yield* sql`SELECT * FROM finding_variant WHERE owner = ${owner} ORDER BY finding, obligation`,
          finding_chains: yield* sql`SELECT * FROM finding_chain WHERE owner = ${owner} ORDER BY created_at, id`,
          finding_chain_links:
            yield* sql`SELECT * FROM finding_chain_link WHERE owner = ${owner} ORDER BY chain, created_at`,
          task_retries: yield* sql`SELECT * FROM cyber_task_retry WHERE owner = ${owner} ORDER BY predecessor`,
          tasks: yield* sql`SELECT * FROM cyber_task WHERE owner = ${owner} ORDER BY key`,
          task_executions:
            yield* sql`SELECT * FROM cyber_task_execution WHERE owner = ${owner} ORDER BY task, execution`,
          task_evidence: yield* sql`SELECT * FROM cyber_task_evidence WHERE owner = ${owner} ORDER BY task, artifact`,
          surface_assets: yield* sql`SELECT * FROM surface_asset WHERE owner = ${owner} ORDER BY id`,
          surface_inputs: yield* sql`SELECT * FROM surface_input WHERE owner = ${owner} ORDER BY asset, location, name`,
          surface_edges: yield* sql`SELECT * FROM surface_edge WHERE owner = ${owner} ORDER BY from_asset, to_asset, kind`,
          surface_ingests: yield* sql`SELECT * FROM surface_ingest WHERE owner = ${owner} ORDER BY seq`,
          surface_gaps: yield* sql`SELECT * FROM surface_gap WHERE owner = ${owner} ORDER BY seq`,
          rule_packs: yield* sql`SELECT * FROM rule_pack ORDER BY id, version`,
          obligations: yield* sql`SELECT * FROM obligation WHERE owner = ${owner} ORDER BY id`,
          obligation_inputs:
            yield* sql`SELECT * FROM obligation_input WHERE owner = ${owner} ORDER BY obligation, input`,
          coverage_unknowns: yield* sql`SELECT * FROM coverage_unknown WHERE owner = ${owner} ORDER BY seq`,
          interact_tokens: yield* sql`SELECT * FROM interact_token WHERE owner = ${owner} ORDER BY created_at, id`,
          interact_callbacks: yield* sql`SELECT * FROM interact_callback WHERE owner = ${owner} ORDER BY seq`,
          web_sessions: yield* sql`SELECT * FROM web_session WHERE owner = ${owner} ORDER BY label`,
          network_budget: yield* sql`SELECT * FROM network_budget WHERE owner = ${owner}`,
        }
      }),
    )
  const analysisArchive = (owner: string, sessions?: readonly string[]) =>
    sql.withTransaction(
      Effect.gen(function* () {
        const selected = sessions ? JSON.stringify(sessions) : null
        const artifacts = yield* sql`SELECT a.id, a.execution, a.kind, a.media_type, a.sha256, a.bytes FROM artifact a
          JOIN execution e ON e.owner = a.owner AND e.id = a.execution WHERE a.owner = ${owner}
          AND (${selected} IS NULL OR e.session IN (SELECT value FROM json_each(${selected}))) ORDER BY a.id`
        return {
          format: "opencyber-analysis-evidence-v1",
          owner,
          selected_sessions: sessions ?? null,
          engagement: yield* dependencies.manifest(owner),
          executions: yield* sql`SELECT * FROM execution WHERE owner = ${owner}
            AND (${selected} IS NULL OR session IN (SELECT value FROM json_each(${selected}))) ORDER BY started_at, id`,
          artifacts,
          artifact_bytes:
            "Original bytes remain in the private archive. evidence returns redacted previews; cyber_artifacts analyzes original bytes by ID without exposing secret values.",
          notes: yield* sql`SELECT n.seq, n.owner, n.origin, n.content, n.created_at,
            COALESCE(m.kind, 'observation') AS kind, m.references_json
            FROM note n LEFT JOIN note_metadata m ON m.owner = n.owner AND m.origin = n.origin
            WHERE n.owner = ${owner} ORDER BY n.seq`,
          note_metadata: yield* sql`SELECT * FROM note_metadata WHERE owner = ${owner} ORDER BY origin`,
          engagement_proposal: yield* sql`SELECT * FROM engagement_proposal WHERE owner = ${owner}`,
          tasks: yield* sql`SELECT * FROM cyber_task WHERE owner = ${owner}
            AND (${selected} IS NULL OR ${owner} IN (SELECT value FROM json_each(${selected}))
              OR session IN (SELECT value FROM json_each(${selected}))) ORDER BY key`,
          task_evidence: yield* sql`SELECT t.* FROM cyber_task_evidence t
            JOIN cyber_task c ON c.owner = t.owner AND c.key = t.task WHERE t.owner = ${owner}
            AND (${selected} IS NULL OR ${owner} IN (SELECT value FROM json_each(${selected}))
              OR c.session IN (SELECT value FROM json_each(${selected}))) ORDER BY t.task, t.artifact`,
          task_retries: yield* sql`SELECT r.* FROM cyber_task_retry r WHERE r.owner = ${owner}
            AND (${selected} IS NULL OR ${owner} IN (SELECT value FROM json_each(${selected}))
              OR EXISTS (SELECT 1 FROM cyber_task c WHERE c.owner = r.owner
              AND c.key IN (r.predecessor,r.successor) AND c.session IN (SELECT value FROM json_each(${selected}))))
            ORDER BY r.predecessor`,
          findings: yield* sql`SELECT f.* FROM finding f WHERE f.owner = ${owner}
            AND (${selected} IS NULL OR ${owner} IN (SELECT value FROM json_each(${selected}))
              OR EXISTS (SELECT 1 FROM finding_evidence t
              JOIN artifact a ON a.owner = t.owner AND a.id = t.artifact
              JOIN execution e ON e.owner = a.owner AND e.id = a.execution
              WHERE t.owner = f.owner AND t.finding = f.id AND e.session IN (SELECT value FROM json_each(${selected}))))
            ORDER BY f.id`,
          finding_metadata: yield* sql`SELECT * FROM finding_metadata WHERE owner = ${owner} ORDER BY finding`,
          // The attack surface graph is engagement-level shared context, like scope and notes. A session filter
          // never narrows it; its rows carry no artifact bytes beyond the source artifact ID.
          surface_assets: yield* sql`SELECT * FROM surface_asset WHERE owner = ${owner} ORDER BY id`,
          surface_inputs: yield* sql`SELECT * FROM surface_input WHERE owner = ${owner} ORDER BY asset, location, name`,
          surface_edges: yield* sql`SELECT * FROM surface_edge WHERE owner = ${owner} ORDER BY from_asset, to_asset, kind`,
          surface_ingests: yield* sql`SELECT * FROM surface_ingest WHERE owner = ${owner} ORDER BY seq`,
          surface_gaps: yield* sql`SELECT * FROM surface_gap WHERE owner = ${owner} ORDER BY seq`,
          rule_packs: yield* sql`SELECT * FROM rule_pack ORDER BY id, version`,
          obligations: yield* sql`SELECT * FROM obligation WHERE owner = ${owner} ORDER BY id`,
          obligation_inputs:
            yield* sql`SELECT * FROM obligation_input WHERE owner = ${owner} ORDER BY obligation, input`,
          coverage_unknowns: yield* sql`SELECT * FROM coverage_unknown WHERE owner = ${owner} ORDER BY seq`,
          interact_tokens: yield* sql`SELECT * FROM interact_token WHERE owner = ${owner} ORDER BY created_at, id`,
          interact_callbacks: yield* sql`SELECT * FROM interact_callback WHERE owner = ${owner} ORDER BY seq`,
          web_sessions: yield* sql`SELECT * FROM web_session WHERE owner = ${owner} ORDER BY label`,
          network_budget: yield* sql`SELECT * FROM network_budget WHERE owner = ${owner}`,
          shared_context:
            "Engagement scope, notes, network budgets, the attack surface graph and compiled obligations belong to the top-level engagement.",
        }
      }),
    )
  const purge = (owner: string) =>
    sql.withTransaction(
      Effect.gen(function* () {
        yield* sql`INSERT INTO legacy_tombstone VALUES (${owner}) ON CONFLICT DO NOTHING`
        // Advice rows reference findings and obligations, so they go before both.
        yield* sql`DELETE FROM finding_chain_link WHERE owner = ${owner}`
        yield* sql`DELETE FROM finding_chain WHERE owner = ${owner}`
        yield* sql`DELETE FROM finding_variant WHERE owner = ${owner}`
        yield* sql`DELETE FROM finding_review WHERE owner = ${owner}`
        yield* sql`DELETE FROM finding_condition WHERE owner = ${owner}`
        // Obligations and their unknowns must go before the surface assets and task rows they reference.
        yield* sql`DELETE FROM coverage_unknown WHERE owner = ${owner}`
        yield* sql`DELETE FROM obligation_input WHERE owner = ${owner}`
        yield* sql`DELETE FROM obligation WHERE owner = ${owner}`
        yield* sql`DELETE FROM surface_edge WHERE owner = ${owner}`
        yield* sql`DELETE FROM surface_input WHERE owner = ${owner}`
        yield* sql`DELETE FROM surface_asset WHERE owner = ${owner}`
        yield* sql`DELETE FROM surface_gap WHERE owner = ${owner}`
        yield* sql`DELETE FROM surface_ingest WHERE owner = ${owner}`
        yield* sql`DELETE FROM cyber_decision WHERE owner = ${owner}`
        yield* sql`DELETE FROM validation_approval WHERE owner = ${owner}`
        yield* sql`DELETE FROM finding_retest WHERE owner = ${owner}`
        yield* sql`DELETE FROM finding_evidence WHERE owner = ${owner}`
        yield* sql`DELETE FROM finding_validation WHERE owner = ${owner}`
        yield* sql`DELETE FROM finding_metadata WHERE owner = ${owner}`
        yield* sql`DELETE FROM finding WHERE owner = ${owner}`
        yield* sql`DELETE FROM cyber_task_evidence WHERE owner = ${owner}`
        yield* sql`DELETE FROM cyber_task_execution WHERE owner = ${owner}`
        yield* sql`DELETE FROM cyber_task_retry WHERE owner = ${owner}`
        yield* sql`DELETE FROM cyber_task WHERE owner = ${owner}`
        yield* sql`DELETE FROM interact_callback WHERE owner = ${owner}`
        yield* sql`DELETE FROM interact_token WHERE owner = ${owner}`
        yield* sql`DELETE FROM web_session WHERE owner = ${owner}`
        yield* sql`DELETE FROM artifact WHERE owner = ${owner}`
        yield* sql`DELETE FROM execution WHERE owner = ${owner}`
        yield* sql`DELETE FROM note_metadata WHERE owner = ${owner}`
        yield* sql`DELETE FROM note WHERE owner = ${owner}`
        yield* sql`DELETE FROM engagement_proposal WHERE owner = ${owner}`
        yield* sql`DELETE FROM engagement WHERE owner = ${owner}`
        yield* sql`DELETE FROM engagement_approval WHERE owner = ${owner}`
        yield* sql`DELETE FROM engagement_credential WHERE owner = ${owner}`
        yield* sql`DELETE FROM cyber_credential_lease WHERE owner = ${owner}`
        yield* sql`DELETE FROM http_budget WHERE owner = ${owner}`
        yield* sql`DELETE FROM network_budget WHERE owner = ${owner}`
        yield* sql`DELETE FROM harness_attempt WHERE owner = ${owner}`
        yield* sql`DELETE FROM harness_request WHERE NOT EXISTS (SELECT 1 FROM harness_attempt WHERE request_sha256 = harness_request.sha256)`
      }),
    )
  return { exportArchive, analysisArchive, purge }
}
