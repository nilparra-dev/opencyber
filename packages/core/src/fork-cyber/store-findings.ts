export * as ForkCyberStoreFindings from "./store-findings.js"

import { Effect, Option, Schema } from "effect"
import { SqlClient } from "effect/sql"
import type { SqlError } from "effect/sql/SqlError"
import { ForkCyberAdvice } from "./advice.js"
import { ForkCyberCoordination } from "./coordination.js"
import { ForkCyberDiagnostics } from "./diagnostics.js"
import { ForkCyberFindings } from "./findings.js"
import { ForkCyberPagination } from "./pagination.js"
import { ForkCyberRedaction } from "./redaction.js"
import { ForkCyberRoles } from "./roles.js"
import { ForkCyberSqlTables } from "./sql-tables.js"
import { ForkCyberToolNames } from "./tool-names.js"

type ExecutionPage = {
  items: Array<{
    id: string
    session: string
    tool: string
    agent: string
    status: string
    started_at: number
    finished_at: number | null
    operation_class: string
    termination: string | null
    completion_evidence: ReadonlyArray<string>
    provenance?: string
  }>
  offset: number
  limit: number
  has_more: boolean
  next_offset: number | null
}

type Dependencies = {
  coordination: ReturnType<typeof ForkCyberCoordination.make>
  readArtifact: (owner: string, id: string) => Effect.Effect<{ bytes: Uint8Array }, Error | SqlError>
  executionsPage: (owner: string, input: { offset?: number }) => Effect.Effect<ExecutionPage, SqlError>
  // The critic gate belongs to the store: confirmation is refused until an independent support review exists for
  // the exact finding revision, validation and evidence ids.
  assertConfirmable: (
    owner: string,
    input: {
      finding: string
      revision: number
      validation: ForkCyberFindings.Validation
      evidence: readonly string[]
      validationSession?: string | null
    },
  ) => Effect.Effect<void, Error>
}

type ResolvedValidation = {
  readonly details: ForkCyberFindings.StoredValidation | ForkCyberFindings.Validation
  readonly session: string
  readonly agent: string
  readonly result: ForkCyberFindings.ValidationResult
  readonly executions: readonly string[]
  readonly revision: number
}

export function make(sql: SqlClient.SqlClient, dependencies: Dependencies) {
  const validationFailure = (
    operation: string,
    message: string,
    recovery: string,
    details?: typeof Schema.Json.Type,
  ) =>
    new ForkCyberDiagnostics.Failure({
      category: "evidence",
      operation,
      message,
      target_started: false,
      effects: "not_started",
      recovery,
      ...(details === undefined ? {} : { details }),
    })

  const storedValidation = (owner: string, finding: string) =>
    sql<{ details: string }>`SELECT details FROM finding_validation WHERE owner = ${owner} AND finding = ${finding}`.pipe(
      Effect.map((rows) =>
        rows[0] === undefined
          ? Option.none<ForkCyberFindings.StoredValidation>()
          : Schema.decodeUnknownOption(Schema.fromJsonString(ForkCyberFindings.StoredValidation))(rows[0].details),
      ),
    )

  // Validation is a first-class record tied to the candidate. A legacy task reference remains accepted, but a
  // new record derives its author from completed executions and stores its revision, result and execution ids.
  const resolveValidation = Effect.fnUntraced(function* (input: {
    readonly owner: string
    readonly finding: string
    readonly status: "candidate" | "confirmed"
    readonly revision: number
    readonly validatedRevision: number
    readonly evidence: readonly string[]
    readonly validation: ForkCyberFindings.Validation
    readonly operation: string
  }) {
    const { owner, finding, validation } = input
    if (validation.task !== undefined) {
      const task = yield* sql<{
        key: string
        session: string
        agent: string
      }>`SELECT key, session, agent FROM cyber_task WHERE owner = ${owner} AND key = ${validation.task}
        AND phase = 'cyber-validate' AND status = 'completed' AND outcome = 'supported' AND asset = ${validation.asset}`
      if (!task.length)
        return yield* Effect.fail(
          new ForkCyberDiagnostics.Failure({
            category: "evidence",
            operation: input.operation,
            message:
              input.status === "confirmed"
                ? "Confirmation requires a completed, supported validation task for this asset"
                : "Validation requires a completed, supported validation task for this asset",
            target_started: false,
            effects: "not_started",
            recovery:
              "Retain the candidate until a supported findings validation with impact confirms its hypothesis.",
            details: {
              task: validation.task,
              asset: validation.asset,
              expected_phase: "cyber-validate",
            },
          }),
        )
      if (validation.result !== undefined && validation.result !== "supported")
        return yield* Effect.fail(
          validationFailure(
            input.operation,
            "A task-backed validation record must have a supported result",
            "Record a new validation referencing completed executions directly, or use a supported validation task.",
            { finding, task: validation.task, result: validation.result },
          ),
        )
      const eligible = yield* dependencies.coordination.validationEvidence(owner, validation.task)
      for (const id of new Set(input.evidence)) {
        if (eligible.some((artifact) => artifact.id === id)) continue
        const actual = yield* sql<{
          agent: string
          session: string
          task: string | null
        }>`SELECT e.agent, e.session, t.task FROM artifact a
          JOIN execution e ON e.owner = a.owner AND e.id = a.execution
          LEFT JOIN cyber_task_execution t ON t.owner = e.owner AND t.execution = e.id
          WHERE a.owner = ${owner} AND a.id = ${id}`
        return yield* Effect.fail(
          new ForkCyberDiagnostics.Failure({
            category: "evidence",
            operation: input.operation,
            message: "Confirmation evidence does not match the validation task's authorized session and executor",
            target_started: false,
            effects: "not_started",
            recovery:
              "Use this task's accepted completed outputs from its recorded executor. Keep the candidate if provenance differs; do not relabel evidence or repeat target requests to repair provenance.",
            details: {
              task: validation.task,
              artifact: id,
              expected_agent: task[0]!.agent,
              registered_agent: actual[0]?.agent ?? null,
              expected_session: task[0]!.session,
              registered_session: actual[0]?.session ?? null,
              registered_task: actual[0]?.task ?? null,
              confirmation_evidence: eligible.map((artifact) => artifact.id),
            },
          }),
        )
      }
      return {
        details: validation,
        session: task[0]!.session,
        agent: task[0]!.agent,
        result: "supported" as const,
        executions: [] as string[],
        revision: input.validatedRevision,
      }
    }

    const result = validation.result ?? "supported"
    if (input.status === "confirmed" && result !== "supported")
      return yield* Effect.fail(
        validationFailure(
          input.operation,
          "Confirmation requires a supported validation result",
          "Keep the candidate until validation demonstrates the claim. A refuted, inconclusive or observed result cannot confirm a finding.",
          { finding, result },
        ),
      )
    const evidence = [...new Set(input.evidence)]
    if (evidence.length === 0)
      return yield* Effect.fail(
        validationFailure(
          input.operation,
          "Validation requires completed output evidence references",
          "Record completed output artifacts from this engagement as the candidate evidence, then record or confirm the validation.",
          { finding },
        ),
      )
    const evidenceRows: Array<{
      readonly artifact: string
      readonly execution: string
      readonly session: string
      readonly agent: string
    }> = []
    for (const id of evidence) {
      const rows = yield* sql<{
        artifact: string
        execution: string
        session: string
        agent: string
        kind: string
        status: string
      }>`SELECT a.id AS artifact, e.id AS execution, e.session, e.agent, a.kind, e.status
        FROM artifact a JOIN execution e ON e.owner = a.owner AND e.id = a.execution
        WHERE a.owner = ${owner} AND a.id = ${id}`
      const row = rows[0]
      if (!row || row.kind !== "output" || row.status !== "completed")
        return yield* Effect.fail(
          validationFailure(
            input.operation,
            "Validation evidence must be a completed output from this engagement",
            "Reference completed output artifacts recorded in this engagement. Do not use another audit's records or incomplete executions.",
            {
              finding,
              artifact: id,
              kind: row?.kind ?? null,
              status: row?.status ?? null,
              registered_session: row?.session ?? null,
              registered_agent: row?.agent ?? null,
            },
          ),
        )
      evidenceRows.push({
        artifact: row.artifact,
        execution: row.execution,
        session: row.session,
        agent: row.agent,
      })
    }
    const executionIds = [
      ...new Set(validation.executions ?? evidenceRows.map((row) => row.execution)),
    ]
    if (validation.executions !== undefined) {
      for (const row of evidenceRows) {
        if (executionIds.includes(row.execution)) continue
        return yield* Effect.fail(
          validationFailure(
            input.operation,
            "Validation evidence is not an output of the referenced validation executions",
            "Reference executions that produced the evidence artifacts, or omit executions to derive them from the evidence.",
            {
              finding,
              artifact: row.artifact,
              execution: row.execution,
              validation_executions: executionIds,
            },
          ),
        )
      }
    }
    const executionRows: Array<{
      readonly id: string
      readonly session: string
      readonly agent: string
    }> = []
    for (const id of executionIds) {
      const rows = yield* sql<{
        id: string
        session: string
        agent: string
        status: string
      }>`SELECT id, session, agent, status FROM execution WHERE owner = ${owner} AND id = ${id}`
      const row = rows[0]
      if (!row)
        return yield* Effect.fail(
          validationFailure(
            input.operation,
            "Validation execution is missing or belongs to another engagement",
            "Reference executions already recorded for this engagement. Never reuse another audit's executions or invent execution ids.",
            { finding, execution: id },
          ),
        )
      if (row.status !== "completed")
        return yield* Effect.fail(
          validationFailure(
            input.operation,
            "Validation execution is not completed",
            "Reference completed validation executions and their accepted output evidence.",
            { finding, execution: id, status: row.status },
          ),
        )
      if (!ForkCyberRoles.canClaim({ owner, session: row.session, agent: row.agent }, "cyber-validate"))
        return yield* Effect.fail(
          validationFailure(
            input.operation,
            "Validation execution author is not authorized for validation",
            "Use a validation execution recorded by the top-level primary or the validation phase role, within this engagement.",
            { finding, execution: id, session: row.session, agent: row.agent },
          ),
        )
      executionRows.push({ id: row.id, session: row.session, agent: row.agent })
    }
    const authors = new Set(executionRows.map((row) => `${row.session}\u0000${row.agent}`))
    if (authors.size !== 1)
      return yield* Effect.fail(
        validationFailure(
          input.operation,
          "Validation executions must share one author session and agent",
          "Record validation executions from one authorized validator identity; separate unrelated executions into another validation.",
          {
            finding,
            authors: executionRows.map((row) => ({ execution: row.id, session: row.session, agent: row.agent })),
          },
        ),
      )
    const author = executionRows[0]!
    const record: ForkCyberFindings.ValidationRecord = {
      author: { session: author.session, agent: author.agent },
      revision: input.validatedRevision,
      result,
      executions: executionIds,
      evidence: [...evidence].sort(),
    }
    const details: ForkCyberFindings.StoredValidation = { ...validation, record }
    return {
      details,
      session: author.session,
      agent: author.agent,
      result,
      executions: executionIds,
      revision: input.validatedRevision,
    }
  })

  const verifyStoredValidation = Effect.fnUntraced(function* (input: {
    readonly owner: string
    readonly finding: string
    readonly revision: number
    readonly evidence: readonly string[]
    readonly stored: ForkCyberFindings.StoredValidation
  }) {
    const record = input.stored.record
    if (!record)
      return yield* Effect.fail(
        validationFailure(
          "findings.confirm",
          "Confirmation requires a recorded validation for this candidate",
          "Record validation with findings.validate or include validation when confirming, then retry.",
          { finding: input.finding, revision: input.revision },
        ),
      )
    const validation = ForkCyberFindings.stripRecord(input.stored)
    if (record.revision !== input.revision)
      return yield* Effect.fail(
        validationFailure(
          "findings.confirm",
          "Recorded validation belongs to another candidate revision",
          "Read the finding and record validation for the current candidate revision before confirming.",
          { finding: input.finding, revision: input.revision, validation_revision: record.revision },
        ),
      )
    if (record.result !== (validation.result ?? "supported"))
      return yield* Effect.fail(
        validationFailure(
          "findings.confirm",
          "Recorded validation result does not match its validation content",
          "Record validation again from the current validation fields and completed executions.",
          { finding: input.finding, recorded_result: record.result, declared_result: validation.result ?? "supported" },
        ),
      )
    if (record.result !== "supported")
      return yield* Effect.fail(
        validationFailure(
          "findings.confirm",
          "Confirmation requires a supported validation result",
          "Keep the candidate until validation demonstrates the claim. A refuted, inconclusive or observed result cannot confirm a finding.",
          { finding: input.finding, result: record.result },
        ),
      )
    const evidence = [...new Set(input.evidence)].sort()
    if (JSON.stringify(evidence) !== JSON.stringify([...record.evidence].sort()))
      return yield* Effect.fail(
        validationFailure(
          "findings.confirm",
          "Confirmation evidence does not match the recorded validation evidence",
          "Use the exact completed evidence referenced by the recorded validation, or record a new validation for changed evidence.",
          { finding: input.finding, recorded_evidence: record.evidence, confirmation_evidence: evidence },
        ),
      )
    if (
      validation.executions !== undefined &&
      JSON.stringify([...new Set(validation.executions)].sort()) !== JSON.stringify([...record.executions].sort())
    )
      return yield* Effect.fail(
        validationFailure(
          "findings.confirm",
          "Recorded validation executions do not match its validation content",
          "Record validation again from the current validation fields and executions.",
          { finding: input.finding, recorded_executions: record.executions, declared_executions: validation.executions },
        ),
      )
    const resolved = yield* resolveValidation({
      owner: input.owner,
      finding: input.finding,
      status: "confirmed",
      revision: input.revision,
      validatedRevision: record.revision,
      evidence: input.evidence,
      validation: { ...validation, executions: record.executions, result: record.result },
      operation: "findings.confirm",
    })
    const provenanceMatches =
      resolved.session === record.author.session &&
      resolved.agent === record.author.agent &&
      resolved.result === record.result &&
      JSON.stringify([...resolved.executions].sort()) === JSON.stringify([...record.executions].sort())
    if (!provenanceMatches)
      return yield* Effect.fail(
        validationFailure(
          "findings.confirm",
          "Recorded validation provenance does not match its executions",
          "Record validation again from the current recorded executions and fields.",
          {
            finding: input.finding,
            recorded: record,
            resolved: {
              session: resolved.session,
              agent: resolved.agent,
              result: resolved.result,
              executions: resolved.executions,
            },
          },
        ),
      )
    return { ...resolved, details: input.stored }
  })

  const finding = (
    owner: string,
    input: {
      id: string
      revision: number
      title: string
      status: "candidate" | "confirmed" | "discarded"
      rationale: string
      evidence: readonly string[]
      validation?: ForkCyberFindings.Validation
      metadata?: ForkCyberFindings.Metadata
    },
  ) =>
    sql.withTransaction(
      Effect.gen(function* () {
        const stored =
          input.status === "confirmed" && input.validation === undefined
            ? yield* storedValidation(owner, input.id)
            : Option.none<ForkCyberFindings.StoredValidation>()
        const requested =
          input.validation === undefined
            ? undefined
            : ForkCyberFindings.stripRecord(input.validation as ForkCyberFindings.StoredValidation)
        const effective =
          requested ?? (Option.isSome(stored) ? ForkCyberFindings.stripRecord(stored.value) : undefined)
        if (input.status === "confirmed" && input.evidence.length === 0)
          return yield* Effect.fail(
            new ForkCyberDiagnostics.Failure({
              category: "evidence",
              operation: "findings.confirm",
              message: "Confirmed findings require evidence references",
              target_started: false,
              effects: "not_started",
              recovery: "Keep the candidate and use accepted completed outputs from its validation.",
              details: { finding: input.id, task: effective?.task ?? null },
            }),
          )
        if (input.status === "confirmed" && (!effective || input.revision === 0))
          return yield* Effect.fail(
            new ForkCyberDiagnostics.Failure({
              category: "evidence",
              operation: "findings.confirm",
              message: "Confirmation requires a prior candidate and an explicit validation record",
              target_started: false,
              effects: "not_started",
              recovery:
                "Create a candidate, record its validation against already recorded executions (findings.validate) or include validation, and reference the resulting evidence before confirming.",
              details: { finding: input.id, task: effective?.task ?? null },
            }),
          )
        if (input.status === "confirmed" && !effective?.impact)
          return yield* Effect.fail(
            new ForkCyberDiagnostics.Failure({
              category: "evidence",
              operation: "findings.confirm",
              message: "Confirmation requires demonstrated security impact in validation.impact",
              target_started: false,
              effects: "not_started",
              recovery:
                "Keep the candidate while impact is unverified. Record only impact supported by the linked outputs and healthy controls; public-resource CORS headers alone do not prove protected cross-origin access.",
              details: { finding: input.id, task: effective?.task ?? null },
            }),
          )
        const changed =
          input.revision === 0
            ? yield* sql`INSERT INTO finding VALUES (${input.id}, ${owner}, 1, ${input.title}, ${input.status}, ${input.rationale}, ${Date.now()}) ON CONFLICT DO NOTHING RETURNING id`
            : yield* sql`UPDATE finding SET revision = revision + 1, title = ${input.title}, status = ${input.status}, rationale = ${input.rationale}, updated_at = ${Date.now()} WHERE owner = ${owner} AND id = ${input.id} AND revision = ${input.revision} AND (${input.status} != 'confirmed' OR status = 'candidate') RETURNING id`
        if (changed.length !== 1)
          return yield* Effect.fail(
            new ForkCyberDiagnostics.Failure({
              category: "revision",
              operation: "findings.write",
              message: "Finding changed concurrently, is not a candidate, or does not belong to this engagement",
              target_started: false,
              effects: "not_started",
              recovery: "Read findings and use the current revision and state from this engagement before writing.",
              details: { finding: input.id, revision: input.revision },
            }),
          )
        yield* sql`DELETE FROM finding_evidence WHERE owner = ${owner} AND finding = ${input.id}`
        yield* sql`DELETE FROM finding_validation WHERE owner = ${owner} AND finding = ${input.id}`
        // A candidate revision/evidence/validation change invalidates earlier reviewer decisions.
        if (input.status !== "confirmed")
          yield* sql`DELETE FROM finding_review WHERE owner = ${owner} AND finding = ${input.id}`
        if (input.metadata)
          yield* sql`INSERT INTO finding_metadata (owner, finding, severity, cwe, cvss, cvss_score, confidence, dedupe_key, remediation, references_json)
            VALUES (${owner}, ${input.id}, ${input.metadata.severity ?? null}, ${input.metadata.cwe ?? null}, ${input.metadata.cvss ?? null},
              ${input.metadata.cvss_score ?? null}, ${input.metadata.confidence ?? null}, ${input.metadata.dedupe_key ?? null},
              ${input.metadata.remediation ?? null}, ${input.metadata.references ? JSON.stringify(input.metadata.references) : null})
            ON CONFLICT(owner, finding) DO UPDATE SET severity = excluded.severity, cwe = excluded.cwe, cvss = excluded.cvss,
              cvss_score = excluded.cvss_score, confidence = excluded.confidence, dedupe_key = excluded.dedupe_key,
              remediation = excluded.remediation, references_json = excluded.references_json`
        let recorded:
          | (ResolvedValidation & {
              readonly details: ForkCyberFindings.StoredValidation | ForkCyberFindings.Validation
              readonly validation: ForkCyberFindings.Validation
            })
          | undefined
        if (input.status === "candidate" && requested) {
          const resolved = yield* resolveValidation({
            owner,
            finding: input.id,
            status: "candidate",
            revision: input.revision,
            validatedRevision: input.revision + 1,
            evidence: input.evidence,
            validation: requested,
            operation: "findings.write",
          })
          recorded = { ...resolved, validation: requested }
        } else if (input.status === "confirmed" && effective) {
          if (requested !== undefined) {
            const resolved = yield* resolveValidation({
              owner,
              finding: input.id,
              status: "confirmed",
              revision: input.revision,
              validatedRevision: input.revision,
              evidence: input.evidence,
              validation: requested,
              operation: "findings.confirm",
            })
            recorded = { ...resolved, validation: requested }
          } else if (Option.isSome(stored)) {
            const saved = stored.value
            if (saved.record) {
              const resolved = yield* verifyStoredValidation({
                owner,
                finding: input.id,
                revision: input.revision,
                evidence: input.evidence,
                stored: saved,
              })
              recorded = { ...resolved, validation: ForkCyberFindings.stripRecord(saved) }
            } else if (effective.task !== undefined) {
              const resolved = yield* resolveValidation({
                owner,
                finding: input.id,
                status: "confirmed",
                revision: input.revision,
                validatedRevision: input.revision,
                evidence: input.evidence,
                validation: effective,
                operation: "findings.confirm",
              })
              recorded = { ...resolved, details: saved, validation: effective }
            } else {
              return yield* Effect.fail(
                validationFailure(
                  "findings.confirm",
                  "Confirmation requires a recorded validation for this candidate",
                  "Record validation with findings.validate or include validation when confirming, then retry.",
                  { finding: input.id, revision: input.revision },
                ),
              )
            }
          }
        }
        if (recorded) {
          if (input.status === "confirmed")
            yield* dependencies.assertConfirmable(owner, {
              finding: input.id,
              revision: input.revision,
              validation: recorded.validation,
              evidence: input.evidence,
              validationSession: recorded.session,
            })
          yield* sql`INSERT INTO finding_validation VALUES (${owner}, ${input.id}, ${JSON.stringify(recorded.details)})`
        }
        for (const id of new Set(input.evidence)) {
          const inserted =
            yield* sql`INSERT INTO finding_evidence SELECT ${owner}, ${input.id}, a.id FROM artifact a JOIN execution e ON e.id = a.execution AND e.owner = a.owner WHERE a.owner = ${owner} AND a.id = ${id} AND (${input.status} != 'confirmed' OR (e.status = 'completed' AND a.kind = 'output')) RETURNING artifact`
          if (inserted.length !== 1)
            return yield* Effect.fail(
              new ForkCyberDiagnostics.Failure({
                category: "evidence",
                operation: "findings.write",
                message: "Evidence is missing, belongs to another engagement, or is not a completed execution output",
                target_started: false,
                effects: "not_started",
                recovery:
                  "Read evidence and reference this engagement's recorded artifacts. Confirmation requires accepted completed validation outputs.",
                details: { finding: input.id, artifact: id, task: effective?.task ?? null },
              }),
            )
        }
      }),
    )

  const validate = Effect.fn("ForkCyberStoreFindings.validate")(function* (
    owner: string,
    input: { finding: string; revision: number; validation: ForkCyberFindings.Validation },
  ) {
    return yield* sql.withTransaction(
      Effect.gen(function* () {
        const rows = yield* sql<{ status: string; revision: number }>`SELECT status, revision FROM finding
          WHERE owner = ${owner} AND id = ${input.finding}`
        if (!rows[0])
          return yield* Effect.fail(
            validationFailure(
              "findings.validate",
              "Finding not found in this engagement",
              "Read findings and record validation for a candidate from this engagement.",
              { finding: input.finding, revision: input.revision },
            ),
          )
        if (rows[0].revision !== input.revision)
          return yield* Effect.fail(
            new ForkCyberDiagnostics.Failure({
              category: "revision",
              operation: "findings.validate",
              message: "Finding revision is stale",
              target_started: false,
              effects: "not_started",
              recovery: "Read findings and record validation against the current candidate revision.",
              details: { finding: input.finding, revision: input.revision, current_revision: rows[0].revision },
            }),
          )
        if (rows[0].status !== "candidate")
          return yield* Effect.fail(
            validationFailure(
              "findings.validate",
              "Validation can only be recorded for a candidate finding",
              "Record validation while the finding is a candidate; confirmed and discarded findings are not revalidated here.",
              { finding: input.finding, status: rows[0].status },
            ),
          )
        const evidence = (
          yield* sql<{ artifact: string }>`SELECT artifact FROM finding_evidence
            WHERE owner = ${owner} AND finding = ${input.finding} ORDER BY artifact`
        ).map((row) => row.artifact)
        const previous = yield* storedValidation(owner, input.finding)
        const validation = ForkCyberFindings.stripRecord(
          input.validation as ForkCyberFindings.StoredValidation,
        )
        const resolved = yield* resolveValidation({
          owner,
          finding: input.finding,
          status: "candidate",
          revision: input.revision,
          validatedRevision: input.revision,
          evidence,
          validation,
          operation: "findings.validate",
        })
        const unchanged =
          Option.isSome(previous) && JSON.stringify(previous.value) === JSON.stringify(resolved.details)
        yield* sql`INSERT INTO finding_validation VALUES (${owner}, ${input.finding}, ${JSON.stringify(resolved.details)})
          ON CONFLICT(owner, finding) DO UPDATE SET details = excluded.details`
        if (!unchanged)
          yield* sql`DELETE FROM finding_review WHERE owner = ${owner} AND finding = ${input.finding}`
        return { finding: input.finding, revision: input.revision, validation: resolved.details }
      }),
    )
  })

  const findings = (owner: string, offset = 0) =>
    sql`SELECT f.*, m.severity, m.cwe, m.cvss, m.cvss_score, m.confidence, m.dedupe_key, m.remediation, m.references_json,
    (SELECT details FROM finding_validation WHERE owner = f.owner AND finding = f.id) AS validation, (SELECT json_group_array(artifact) FROM finding_evidence WHERE owner = f.owner AND finding = f.id) AS evidence,
    (SELECT json_object('subject', r.subject, 'verdict', r.verdict, 'reasons', r.reasons, 'control', r.control,
      'control_evidence', r.control_evidence, 'reviewer_session', r.reviewer_session, 'reviewer_agent', r.reviewer_agent,
      'created_at', r.created_at)
      FROM finding_review r WHERE r.owner = f.owner AND r.finding = f.id
      ORDER BY r.created_at DESC, r.reviewer_session LIMIT 1) AS review,
    (SELECT COALESCE(json_group_array(predicate), '[]') FROM (SELECT predicate FROM finding_condition c
      WHERE c.owner = f.owner AND c.finding = f.id AND c.kind = 'precondition' ORDER BY predicate)) AS preconditions,
    (SELECT COALESCE(json_group_array(predicate), '[]') FROM (SELECT predicate FROM finding_condition c
      WHERE c.owner = f.owner AND c.finding = f.id AND c.kind = 'postcondition' ORDER BY predicate)) AS postconditions
    FROM finding f LEFT JOIN finding_metadata m ON m.owner = f.owner AND m.finding = f.id
    WHERE f.owner = ${owner} ORDER BY f.updated_at, f.id LIMIT 25 OFFSET ${offset}`
  const findingsPage = (owner: string, offset = 0) =>
    sql`SELECT f.*, m.severity, m.cwe, m.cvss, m.cvss_score, m.confidence, m.dedupe_key, m.remediation, m.references_json,
    (SELECT details FROM finding_validation WHERE owner = f.owner AND finding = f.id) AS validation,
    (SELECT json_group_array(artifact) FROM finding_evidence WHERE owner = f.owner AND finding = f.id) AS evidence,
    (SELECT json_object('subject', r.subject, 'verdict', r.verdict, 'reasons', r.reasons, 'control', r.control,
      'control_evidence', r.control_evidence, 'reviewer_session', r.reviewer_session, 'reviewer_agent', r.reviewer_agent,
      'created_at', r.created_at)
      FROM finding_review r WHERE r.owner = f.owner AND r.finding = f.id
      ORDER BY r.created_at DESC, r.reviewer_session LIMIT 1) AS review,
    (SELECT COALESCE(json_group_array(predicate), '[]') FROM (SELECT predicate FROM finding_condition c
      WHERE c.owner = f.owner AND c.finding = f.id AND c.kind = 'precondition' ORDER BY predicate)) AS preconditions,
    (SELECT COALESCE(json_group_array(predicate), '[]') FROM (SELECT predicate FROM finding_condition c
      WHERE c.owner = f.owner AND c.finding = f.id AND c.kind = 'postcondition' ORDER BY predicate)) AS postconditions
    FROM finding f LEFT JOIN finding_metadata m ON m.owner = f.owner AND m.finding = f.id
    WHERE f.owner = ${owner} ORDER BY f.updated_at, f.id LIMIT 26 OFFSET ${offset}`.pipe(
      Effect.map((rows) => ForkCyberPagination.page(rows, offset)),
    )
  // A5 confirmed-reviews aggregate. The confirmation gate already refuses a confirmed finding without an
  // independent support review for its exact subject; this read-only projection makes that guarantee visible in
  // the report and lets the coverage gate fail if stored data ever contradicts it.
  const reviewCoverage = Effect.fn("ForkCyberStoreFindings.reviewCoverage")(function* (owner: string) {
    const tables = yield* ForkCyberSqlTables.present(sql, ["cyber_task"])
    const confirmed =
      tables.cyber_task === true
        ? yield* sql<{
            id: string
            revision: number
            validation: string | null
            evidence: string
            validation_session: string | null
          }>`SELECT f.id, f.revision, v.details AS validation,
      (SELECT COALESCE(json_group_array(artifact), '[]') FROM finding_evidence
        WHERE owner = f.owner AND finding = f.id) AS evidence,
      COALESCE(t.session, json_extract(v.details, '$.record.author.session')) AS validation_session
      FROM finding f
      LEFT JOIN finding_validation v ON v.owner = f.owner AND v.finding = f.id
      LEFT JOIN cyber_task t ON t.owner = f.owner AND t.key = json_extract(v.details, '$.task')
      WHERE f.owner = ${owner} AND f.status = 'confirmed' ORDER BY f.id`
        : yield* sql<{
            id: string
            revision: number
            validation: string | null
            evidence: string
            validation_session: string | null
          }>`SELECT f.id, f.revision, v.details AS validation,
      (SELECT COALESCE(json_group_array(artifact), '[]') FROM finding_evidence
        WHERE owner = f.owner AND finding = f.id) AS evidence,
      json_extract(v.details, '$.record.author.session') AS validation_session
      FROM finding f
      LEFT JOIN finding_validation v ON v.owner = f.owner AND v.finding = f.id
      WHERE f.owner = ${owner} AND f.status = 'confirmed' ORDER BY f.id`
    const reviews = yield* sql<{
      finding: string
      subject: string
      verdict: string
      reviewer_session: string
    }>`SELECT finding, subject, verdict, reviewer_session FROM finding_review
      WHERE owner = ${owner} ORDER BY finding, created_at, reviewer_session`
    const supports = new Map<string, Set<string>>()
    for (const review of reviews) {
      if (review.verdict !== "support") continue
      const key = review.finding + "\u0000" + review.subject
      const sessions = supports.get(key) ?? new Set<string>()
      sessions.add(review.reviewer_session)
      supports.set(key, sessions)
    }
    const missing: Array<{ finding: string; revision: number; reason: string }> = []
    for (const finding of confirmed) {
      const storedValidation =
        finding.validation === null
          ? Option.none<ForkCyberFindings.StoredValidation>()
          : Schema.decodeUnknownOption(Schema.fromJsonString(ForkCyberFindings.StoredValidation))(
              finding.validation,
            )
      const validation = Option.isSome(storedValidation)
        ? ForkCyberFindings.stripRecord(storedValidation.value)
        : null
      const evidence = Option.getOrElse(
        Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Array(Schema.String)))(finding.evidence),
        () => [] as Array<string>,
      )
      // A confirmation is an update from a candidate revision. The critic reviewed the candidate revision that
      // the confirmation wrote from, so the confirmed row is one revision later.
      const subject = ForkCyberAdvice.subject({
        finding: finding.id,
        revision: finding.revision - 1,
        validation,
        evidence,
      })
      const sessions = supports.get(finding.id + "\u0000" + subject)
      const independent =
        finding.validation_session !== null &&
        sessions !== undefined &&
        [...sessions].some((session) => session !== finding.validation_session)
      if (independent) continue
      missing.push({
        finding: finding.id,
        revision: finding.revision,
        reason:
          finding.validation_session === null
            ? "The confirmed finding has no recorded validation task session"
            : "No independent support review matches the revision, validation and evidence it confirmed",
      })
    }
    return {
      confirmed: confirmed.length,
      independently_supported: confirmed.length - missing.length,
      missing_count: missing.length,
      missing: missing.slice(0, 25),
    }
  })
  const report = Effect.fn(function* (owner: string, offset = 0) {
    const tables = yield* ForkCyberSqlTables.present(sql, [
      "cyber_task",
      "cyber_task_execution",
      "cyber_task_evidence",
      "cyber_task_retry",
    ])
    const hasTaskTables = tables.cyber_task && tables.cyber_task_execution && tables.cyber_task_evidence
    const taskCount =
      tables.cyber_task === true
        ? Number(
            (
              yield* sql<{ count: number }>`SELECT COUNT(*) AS count FROM cyber_task WHERE owner = ${owner}`
            )[0]?.count ?? 0,
          )
        : 0
    // Historical coverage exists only when this engagement recorded task rows. An empty or missing coverage
    // history is reported as not evaluated, never as complete coverage.
    const coverageEvaluated = hasTaskTables && taskCount > 0
    const tasks =
      tables.cyber_task === true
        ? yield* sql`SELECT status, count(*) AS count FROM cyber_task WHERE owner = ${owner} GROUP BY status`
        : []
    const operations = yield* sql<{
      tool: string
      status: string
      termination: string | null
      operation_class: string
      count: number
    }>`SELECT tool, status, json_extract(provenance, '$.termination') AS termination,
      COALESCE(json_extract(provenance, '$.operation_class'), 'unknown') AS operation_class, count(*) AS count
      FROM execution WHERE owner = ${owner} GROUP BY tool, status, termination, operation_class`
    const findings = yield* sql`SELECT status, count(*) AS count FROM finding WHERE owner = ${owner} GROUP BY status`
    const findingsBySeverity = yield* sql`SELECT COALESCE(m.severity, 'unclassified') AS severity, count(*) AS count
      FROM finding f LEFT JOIN finding_metadata m ON m.owner = f.owner AND m.finding = f.id
      WHERE f.owner = ${owner} GROUP BY COALESCE(m.severity, 'unclassified') ORDER BY severity`
    const retries =
      tables.cyber_task === true && tables.cyber_task_retry === true
        ? yield* sql`SELECT r.predecessor, p.status AS predecessor_status, r.successor, s.status AS successor_status, r.reason
      FROM cyber_task_retry r JOIN cyber_task p ON p.owner = r.owner AND p.key = r.predecessor
      JOIN cyber_task s ON s.owner = r.owner AND s.key = r.successor WHERE r.owner = ${owner}`
        : []
    const outputs =
      tables.cyber_task_execution === true
        ? yield* sql<{
            id: string
            execution: string
            tool: string
            bytes: number
            sha256: string
            task: string | null
          }>`SELECT a.id, a.execution, e.tool, a.bytes, a.sha256, t.task
      FROM artifact a JOIN execution e ON e.owner = a.owner AND e.id = a.execution
      LEFT JOIN cyber_task_execution t ON t.owner = e.owner AND t.execution = e.id
      WHERE a.owner = ${owner} AND a.kind = 'output' AND e.status = 'completed'
      ORDER BY e.started_at, a.id LIMIT 26 OFFSET ${offset}`
        : yield* sql<{
            id: string
            execution: string
            tool: string
            bytes: number
            sha256: string
            task: string | null
          }>`SELECT a.id, a.execution, e.tool, a.bytes, a.sha256, NULL AS task
      FROM artifact a JOIN execution e ON e.owner = a.owner AND e.id = a.execution
      WHERE a.owner = ${owner} AND a.kind = 'output' AND e.status = 'completed'
      ORDER BY e.started_at, a.id LIMIT 26 OFFSET ${offset}`
    const observations = yield* Effect.forEach(outputs.slice(0, 25), (row) =>
      Effect.gen(function* () {
        if (row.bytes > 65536) return { ...row, state: "detail_required", properties: null }
        const artifact = yield* dependencies.readArtifact(owner, row.id)
        const payload = Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Record(Schema.String, Schema.Json)))(
          artifact.bytes.toString(),
        )
        if (Option.isNone(payload)) return { ...row, state: "detail_required", properties: null }
        const capture = Schema.decodeUnknownOption(Schema.Record(Schema.String, Schema.Json))(payload.value.capture)
        const value = Option.isSome(capture) ? capture.value : payload.value
        // Only producer-owned technical fields enter the compact projection; raw bytes remain behind the ID.
        const fields = new Set([
          "format",
          "module",
          "protocol",
          "target",
          "host",
          "url",
          "port",
          "family",
          "address",
          "resolved_addresses",
          "status",
          "scanned_ports",
          "ports",
          "extra_ports",
          "unreported_ports",
          "sha256",
          "bytes",
          "response_body",
          "capture_truncated",
          "identity",
          "files",
          "report",
          "versions",
          "chain",
          "hostname",
          "trust_source",
          "trust_verified",
          "sni",
          "cipher_coverage",
          "certificate_time_valid",
          "query",
          "records",
          "ttl",
          "resolver",
          "detector_version",
          "patterns",
          "coverage",
          "graph",
          "uncaptured_assets",
          "unresolved_imports",
          "input_batches",
          "network_requests",
          "cases",
          "healthy_control_passed",
          "candidate_reproduced",
          "dimensions",
          "browser_configuration",
          "limits",
          "limitations",
        ])
        return {
          ...row,
          ...ForkCyberToolNames.present(row.tool),
          state: "recorded",
          properties: ForkCyberRedaction.json(
            Object.fromEntries(Object.entries(value).filter(([key]) => fields.has(key))),
          ),
        }
      }),
    )
    const mergedOperations = new Map<
      string,
      {
        tool: string
        legacy_tools: string[]
        status: string
        termination: string | null
        operation_class: string
        count: number
      }
    >()
    for (const row of operations) {
      const presented = ForkCyberToolNames.present(row.tool)
      const key = JSON.stringify([presented.tool, row.status, row.termination, row.operation_class])
      const existing = mergedOperations.get(key)
      if (existing) {
        existing.count += Number(row.count)
        if (presented.legacy_tool) existing.legacy_tools.push(presented.legacy_tool)
        continue
      }
      mergedOperations.set(key, {
        tool: presented.tool,
        legacy_tools: presented.legacy_tool ? [presented.legacy_tool] : [],
        status: row.status,
        termination: row.termination,
        operation_class: row.operation_class,
        count: Number(row.count),
      })
    }
    const canonicalOperations = [...mergedOperations.values()]
      .map(({ legacy_tools, ...row }) =>
        legacy_tools.length > 0 ? { ...row, legacy_tools: [...new Set(legacy_tools)].sort() } : row,
      )
      .sort(
        (left, right) =>
          left.tool.localeCompare(right.tool) ||
          left.status.localeCompare(right.status) ||
          String(left.termination).localeCompare(String(right.termination)) ||
          left.operation_class.localeCompare(right.operation_class),
      )
    const unattachedRows =
      tables.cyber_task_execution === true
        ? yield* sql<{ tool: string; count: number }>`SELECT e.tool AS tool, COUNT(*) AS count
          FROM execution e
          LEFT JOIN cyber_task_execution t ON t.owner = e.owner AND t.execution = e.id
          WHERE e.owner = ${owner} AND t.execution IS NULL AND e.status = 'completed'
          GROUP BY e.tool ORDER BY e.tool`
        : yield* sql<{ tool: string; count: number }>`SELECT e.tool AS tool, COUNT(*) AS count
          FROM execution e WHERE e.owner = ${owner} AND e.status = 'completed'
          GROUP BY e.tool ORDER BY e.tool`
    const unattached = new Map<string, { count: number; legacy: Set<string> }>()
    for (const row of unattachedRows) {
      const presented = ForkCyberToolNames.present(row.tool)
      const entry = unattached.get(presented.tool) ?? { count: 0, legacy: new Set<string>() }
      entry.count += Number(row.count)
      if (presented.legacy_tool) entry.legacy.add(presented.legacy_tool)
      unattached.set(presented.tool, entry)
    }
    const legacyTools = Object.fromEntries(
      [...unattached.entries()].flatMap(([tool, entry]) => (entry.legacy.size > 0 ? [[tool, [...entry.legacy].sort()]] : [])),
    )
    return {
      format: "opencyber-report-v1",
      tasks,
      operations: canonicalOperations,
      findings,
      findings_by_severity: findingsBySeverity,
      reviews: yield* reviewCoverage(owner),
      recovered_work: retries,
      validation_coverage: hasTaskTables
        ? yield* Effect.gen(function* () {
            const validationTasks = yield* sql<{
              key: string
              status: string
              outcome: string | null
            }>`SELECT key, status, outcome FROM cyber_task WHERE owner = ${owner} AND phase = 'cyber-validate'`
            const usable = yield* Effect.forEach(validationTasks, (task) =>
              dependencies.coordination.validationEvidence(owner, task.key),
            )
            return {
              status: coverageEvaluated ? "evaluated" : "not_evaluated",
              evaluated: coverageEvaluated,
              ...(coverageEvaluated
                ? {}
                : {
                    reason:
                      "Coverage not evaluated: no historical validation task coverage is recorded for this engagement. Absence of tasks is not complete coverage.",
                  }),
              total_tasks: validationTasks.length,
              completed_tasks: validationTasks.filter((task) => task.status === "completed").length,
              supported_tasks: validationTasks.filter(
                (task) => task.status === "completed" && task.outcome === "supported",
              ).length,
              tasks_with_confirmation_evidence: usable.filter((evidence) => evidence.length > 0).length,
              supported_without_confirmation_evidence: validationTasks.filter(
                (task, index) =>
                  task.status === "completed" && task.outcome === "supported" && usable[index]!.length === 0,
              ).length,
              confirmation_evidence_count: usable.reduce((count, evidence) => count + evidence.length, 0),
              conclusion:
                "Evidence eligibility establishes provenance only; protected access, impact and severity require technical review.",
            }
          })
        : {
            status: "not_evaluated" as const,
            evaluated: false,
            reason: "Coverage not evaluated: historical validation coverage tables are not present for this engagement.",
            total_tasks: 0,
            completed_tasks: 0,
            supported_tasks: 0,
            tasks_with_confirmation_evidence: 0,
            supported_without_confirmation_evidence: 0,
            confirmation_evidence_count: 0,
            conclusion:
              "Evidence eligibility establishes provenance only; protected access, impact and severity require technical review.",
          },
      observations: { ...ForkCyberPagination.page(outputs, offset), items: observations },
      coverage: coverageEvaluated
        ? {
            ...(yield* dependencies.coordination.coveragePage(owner, offset)),
            status: "evaluated" as const,
            evaluated: true,
          }
        : {
            status: "not_evaluated" as const,
            evaluated: false,
            reason:
              taskCount > 0
                ? "Coverage not evaluated: historical task coverage tables are incomplete for this engagement."
                : "Coverage not evaluated: no historical task coverage is recorded for this engagement. Absence of tasks is not complete coverage.",
            items: [] as const,
            limit: 25,
            has_more: false,
            next_offset: null,
          },
      // Completed executions whose work never entered a task still count as tested work; when task tables are
      // absent, every completed execution is unattached. Coverage stays the optional plan, not a completeness claim.
      unattached_executions: {
        total: [...unattached.values()].reduce((total, entry) => total + entry.count, 0),
        by_tool: Object.fromEntries([...unattached.entries()].map(([tool, entry]) => [tool, entry.count])),
        ...(Object.keys(legacyTools).length > 0 ? { legacy_tools: legacyTools } : {}),
      },
      executions: yield* dependencies.executionsPage(owner, { offset }),
      finding_records: yield* findingsPage(owner, offset),
      // Historical finding relationships remain readable after the advice tools are retired. They preserve stored
      // provenance only and never change a finding, severity or scope.
      finding_conditions: yield* sql`SELECT owner, finding, kind, predicate FROM finding_condition
      WHERE owner = ${owner} ORDER BY finding, kind, predicate`,
      finding_variants: yield* sql`SELECT owner, finding, obligation, rule_id, class, created_at FROM finding_variant
      WHERE owner = ${owner} ORDER BY finding, obligation`,
      finding_chains: yield* sql`SELECT owner, id, title, created_at, updated_at FROM finding_chain
      WHERE owner = ${owner} ORDER BY created_at, id`,
      finding_chain_links: yield* sql`SELECT owner, chain, from_finding, to_finding, evidence, note, created_at
      FROM finding_chain_link WHERE owner = ${owner} ORDER BY chain, created_at`,
      limitations: [
        "Counts derive from recorded executions and tasks, not security-test counts or complete application coverage.",
        ...(coverageEvaluated
          ? []
          : [
              "Coverage not evaluated: no historical task coverage was available. An empty plan is not evidence that testing is complete.",
            ]),
        "Executions without a task link appear in unattached_executions and never in planned coverage; together they describe the recorded work.",
        "Unknown operation classes remain unknown. Preparation and source reads are not network validation.",
        "Observations preserve recorded tested endpoints and controls; untested ports, families and origin servers remain unknown. Outputs above 64 KiB require evidence detail.",
        "No matches applies to recorded input hashes and detector versions only. Pending candidates remain candidates.",
        "Completed successors do not change blocked predecessor history. Report pending runtime dimensions and missing evidence.",
        "Completed validation tasks and confirmation-eligible evidence are distinct counts. Eligibility checks provenance, not impact or severity.",
        "Interrupted executions are errors with termination:interrupted and unknown effects. They do not establish provider failure.",
        "CORS headers on public resources do not establish authenticated protected-data exposure. A 403 does not establish directory-listing configuration. A 301 does not establish safe HSTS deployment across subdomains.",
        "Finding reviews bind to an exact revision, validation and evidence subject. A support verdict is process evidence, not proof of impact; chain links record provenance, not semantic exploitation.",
      ],
    }
  })
  const recordRetest = (owner: string, finding: string, execution: string) =>
    sql`INSERT INTO finding_retest VALUES (${owner}, ${finding}, ${execution}, ${Date.now()})`

  const retests = (owner: string, finding: string) =>
    sql<{ execution: string; created_at: number }>`SELECT execution, created_at FROM finding_retest
      WHERE owner = ${owner} AND finding = ${finding} ORDER BY created_at, execution`

  const findingRecord = (owner: string, id: string) =>
    sql<{ id: string; status: string; evidence: string }>`SELECT f.id, f.status,
      (SELECT json_group_array(artifact) FROM finding_evidence WHERE owner = f.owner AND finding = f.id) AS evidence
      FROM finding f WHERE f.owner = ${owner} AND f.id = ${id}`

  const findingReviews = (owner: string) =>
    sql<{
      finding: string
      subject: string
      verdict: string
      reasons: string
      control: string
      control_evidence: string
      reviewer_session: string
      reviewer_agent: string
      created_at: number
    }>`SELECT finding, subject, verdict, reasons, control, control_evidence, reviewer_session, reviewer_agent, created_at
      FROM finding_review WHERE owner = ${owner} ORDER BY finding, created_at, reviewer_session`

  // Lightweight identity projection used to surface duplicate candidates without loading evidence payloads.
  const findingIdentities = (owner: string) =>
    sql<{ id: string; title: string; status: string; dedupe_key: string | null }>`SELECT f.id, f.title, f.status, m.dedupe_key
      FROM finding f LEFT JOIN finding_metadata m ON m.owner = f.owner AND m.finding = f.id
      WHERE f.owner = ${owner} ORDER BY f.updated_at, f.id`

  const validationAuthor = (owner: string, finding: string) =>
    sql<{ session: string | null }>`SELECT COALESCE(
        json_extract(v.details, '$.record.author.session'),
        (SELECT t.session FROM cyber_task t WHERE t.owner = v.owner AND t.key = json_extract(v.details, '$.task'))
      ) AS session
      FROM finding_validation v WHERE v.owner = ${owner} AND v.finding = ${finding}`

  return {
    finding,
    validate,
    findings,
    findingsPage,
    findingReviews,
    findingIdentities,
    validationAuthor,
    report,
    recordRetest,
    retests,
    findingRecord,
  }
}
