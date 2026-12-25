export * as ForkCyberStoreAdvice from "./store-advice.js"

import { Effect, Option, Schema } from "effect"
import type { SqlClient } from "effect/sql"
import { ForkCyberAdvice } from "./advice.js"
import { ForkCyberChains } from "./chains.js"
import { ForkCyberDiagnostics } from "./diagnostics.js"
import { ForkCyberFindings } from "./findings.js"
import { ForkCyberStoreObligations } from "./store-obligations.js"

type Obligations = ReturnType<typeof ForkCyberStoreObligations.make>

type Reviewer = { session: string; agent: string }

export type ReviewInput = {
  finding: string
  revision: number
  validation: ForkCyberFindings.Validation
  evidence: readonly string[]
  verdict: ForkCyberAdvice.Verdict
  reasons: string
  control?: string
  control_evidence?: readonly string[]
}

type ConditionInput = {
  preconditions: readonly ForkCyberChains.Predicate[]
  postconditions: readonly ForkCyberChains.Predicate[]
}

type DefineInput = {
  title: string
  nodes: readonly string[]
}

type LinkInput = {
  chain: string
  from: string
  to: string
  evidence: string
  note?: string
}

type ChainRow = {
  id: string
  title: string
  created_at: number
  updated_at: number
}

type LinkRow = {
  from_finding: string
  to_finding: string
  evidence: string
  note: string
  created_at: number
}

const StoredValidation = Schema.Struct({ task: Schema.String })
const decodeValidation = Schema.decodeUnknownOption(Schema.fromJsonString(StoredValidation))

function evidenceFailure(message: string, recovery: string, details?: typeof Schema.Json.Type) {
  return new ForkCyberDiagnostics.Failure({
    category: "evidence",
    operation: "findings.review",
    message,
    target_started: false,
    effects: "not_started",
    recovery,
    ...(details === undefined ? {} : { details }),
  })
}

function chainFailure(message: string, recovery: string, details?: typeof Schema.Json.Type) {
  return new ForkCyberDiagnostics.Failure({
    category: "evidence",
    operation: "finding_chain",
    message,
    target_started: false,
    effects: "not_started",
    recovery,
    ...(details === undefined ? {} : { details }),
  })
}

function unavailable(finding: string, revision: number, reason: string) {
  return {
    format: "opencyber-variants-v1" as const,
    available: false as const,
    finding: { id: finding, revision },
    reason,
    limitations: [
      "Variant analysis links compiled obligations only; it never sends target traffic, creates findings or confirms them.",
      "A link records that the same reviewed rule and class apply to another asset, not that the new asset is vulnerable.",
    ],
  }
}

export function make(sql: SqlClient.SqlClient, dependencies: { obligations: Obligations }) {
  // Resolve the validation author from the task reference (legacy) or from the stored internal record /
  // referenced executions. The model never supplies the author.
  const validationSessionFor = Effect.fnUntraced(function* (
    owner: string,
    finding: string,
    validation: ForkCyberFindings.Validation,
    evidence: readonly string[],
  ) {
    if (validation.task !== undefined) {
      const task = yield* sql<{ session: string | null }>`SELECT session FROM cyber_task
        WHERE owner = ${owner} AND key = ${validation.task}`
      return task[0]?.session ?? null
    }
    const stored = yield* sql<{ details: string }>`SELECT details FROM finding_validation
      WHERE owner = ${owner} AND finding = ${finding}`
    if (stored[0]) {
      const parsed = Schema.decodeUnknownOption(Schema.fromJsonString(ForkCyberFindings.StoredValidation))(
        stored[0].details,
      )
      if (Option.isSome(parsed) && parsed.value.record) return parsed.value.record.author.session
    }
    const executionIDs = new Set<string>(validation.executions ?? [])
    if (executionIDs.size === 0) {
      for (const artifact of new Set(evidence)) {
        const rows = yield* sql<{ execution: string }>`SELECT execution FROM artifact
          WHERE owner = ${owner} AND id = ${artifact}`
        if (rows[0]) executionIDs.add(rows[0].execution)
      }
    }
    const sessions = new Set<string>()
    for (const id of executionIDs) {
      const rows = yield* sql<{ session: string }>`SELECT session FROM execution
        WHERE owner = ${owner} AND id = ${id}`
      if (rows[0]) sessions.add(rows[0].session)
    }
    return sessions.size === 1 ? [...sessions][0]! : null
  })

  const review = Effect.fn("ForkCyberStoreAdvice.review")(function* (
    owner: string,
    reviewer: Reviewer,
    input: ReviewInput,
  ) {
    const control = input.control?.trim() ?? ""
    const controlEvidence = [...new Set(input.control_evidence ?? [])].sort()
    if (input.verdict === "support" && control.length === 0)
      return yield* Effect.fail(
        evidenceFailure(
          "A support review requires a healthy control",
          "Describe the healthy behavior that was checked, or record refute or inconclusive when no control exists.",
          { finding: input.finding, revision: input.revision },
        ),
      )
    const finding = yield* sql<{ revision: number; status: string }>`SELECT revision, status FROM finding
      WHERE owner = ${owner} AND id = ${input.finding}`
    if (!finding[0])
      return yield* Effect.fail(
        evidenceFailure(
          "Finding not found in this engagement",
          "Read findings and review a finding that belongs to this engagement.",
          { finding: input.finding },
        ),
      )
    if (finding[0].revision !== input.revision)
      return yield* Effect.fail(
        evidenceFailure(
          "Review revision is stale",
          "Read the finding again and review the current revision, validation and evidence together.",
          { finding: input.finding, revision: input.revision, current_revision: finding[0].revision },
        ),
      )
    const validationSession = yield* validationSessionFor(
      owner,
      input.finding,
      input.validation,
      input.evidence,
    )
    if (!validationSession)
      return yield* Effect.fail(
        evidenceFailure(
          "A review requires a recorded validation author for this candidate",
          "Record validation and its completed execution evidence first, then review the finding revision.",
          { finding: input.finding, revision: input.revision },
        ),
      )
    if (validationSession === reviewer.session)
      return yield* Effect.fail(
        evidenceFailure(
          "Reviewer session is not independent from the validation",
          "Record review with findings.review from a different session. The session that ran validation cannot support its own finding.",
          {
            finding: input.finding,
            validation_task: input.validation.task ?? null,
            validation_session: validationSession,
            reviewer_session: reviewer.session,
          },
        ),
      )
    for (const referenced of [
      ...[...new Set(input.evidence)].map((artifact) => ({ artifact, control: false })),
      ...controlEvidence.map((artifact) => ({ artifact, control: true })),
    ]) {
      const artifact = yield* sql<{ id: string }>`SELECT a.id FROM artifact a
        JOIN execution e ON e.owner = a.owner AND e.id = a.execution
        WHERE a.owner = ${owner} AND a.id = ${referenced.artifact} AND a.kind = 'output' AND e.status = 'completed'`
      if (!artifact[0])
        return yield* Effect.fail(
          evidenceFailure(
            referenced.control
              ? "Control evidence is not a completed output in this engagement"
              : "Review evidence is not a completed output in this engagement",
            "Reference completed output artifacts from this engagement. Do not invent artifact ids.",
            { finding: input.finding, artifact: referenced.artifact, control_evidence: referenced.control },
          ),
        )
    }
    const subject = ForkCyberAdvice.subject({
      finding: input.finding,
      revision: input.revision,
      validation: input.validation,
      evidence: input.evidence,
    })
    const createdAt = Date.now()
    yield* sql`INSERT INTO finding_review
      (owner, finding, subject, verdict, reasons, control, control_evidence, reviewer_session, reviewer_agent, created_at)
      VALUES (${owner}, ${input.finding}, ${subject}, ${input.verdict}, ${input.reasons}, ${control},
        ${JSON.stringify(controlEvidence)}, ${reviewer.session}, ${reviewer.agent}, ${createdAt})
      ON CONFLICT(owner, finding, subject, reviewer_session) DO UPDATE SET
        verdict = excluded.verdict, reasons = excluded.reasons, control = excluded.control,
        control_evidence = excluded.control_evidence, reviewer_agent = excluded.reviewer_agent,
        created_at = excluded.created_at`
    return {
      finding: input.finding,
      revision: input.revision,
      subject,
      verdict: input.verdict,
      reasons: input.reasons,
      control,
      control_evidence: controlEvidence,
      reviewer_session: reviewer.session,
      reviewer_agent: reviewer.agent,
      created_at: createdAt,
    }
  })

  // A reviewer records a verdict for the current candidate revision from findings. The validation author and
  // candidate revision/validation/evidence are loaded and bound by the store, never supplied by the model.
  const reviewCandidate = Effect.fn("ForkCyberStoreAdvice.reviewCandidate")(function* (
    owner: string,
    reviewer: Reviewer,
    input: {
      finding: string
      revision: number
      verdict: ForkCyberAdvice.Verdict
      reasons: string
      control?: string
      control_evidence?: readonly string[]
    },
  ) {
    const finding = yield* sql<{ revision: number; status: string }>`SELECT revision, status FROM finding
      WHERE owner = ${owner} AND id = ${input.finding}`
    if (!finding[0])
      return yield* Effect.fail(
        evidenceFailure(
          "Finding not found in this engagement",
          "Read findings and review a finding that belongs to this engagement.",
          { finding: input.finding },
        ),
      )
    if (finding[0].status !== "candidate")
      return yield* Effect.fail(
        evidenceFailure(
          "Only a candidate finding can be reviewed",
          "Review a candidate before confirmation; confirmed and discarded findings do not take new reviews.",
          { finding: input.finding, status: finding[0].status },
        ),
      )
    if (finding[0].revision !== input.revision)
      return yield* Effect.fail(
        evidenceFailure(
          "Review revision is stale",
          "Read the finding again and review the current candidate revision, validation and evidence together.",
          { finding: input.finding, revision: input.revision, current_revision: finding[0].revision },
        ),
      )
    const stored = yield* sql<{ details: string }>`SELECT details FROM finding_validation
      WHERE owner = ${owner} AND finding = ${input.finding}`
    const parsed = stored[0]
      ? Schema.decodeUnknownOption(Schema.fromJsonString(ForkCyberFindings.StoredValidation))(stored[0].details)
      : Option.none<ForkCyberFindings.StoredValidation>()
    if (!stored[0] || Option.isNone(parsed))
      return yield* Effect.fail(
        evidenceFailure(
          "A review requires a recorded validation for this candidate",
          "Record validation for the current candidate revision with findings.validate, then review it.",
          { finding: input.finding, revision: input.revision },
        ),
      )
    if (parsed.value.record && parsed.value.record.revision !== input.revision)
      return yield* Effect.fail(
        evidenceFailure(
          "Recorded validation belongs to another candidate revision",
          "Record validation for the current candidate revision, then review it.",
          {
            finding: input.finding,
            revision: input.revision,
            validation_revision: parsed.value.record.revision,
          },
        ),
      )
    const evidence = (
      yield* sql<{ artifact: string }>`SELECT artifact FROM finding_evidence
        WHERE owner = ${owner} AND finding = ${input.finding} ORDER BY artifact`
    ).map((row) => row.artifact)
    if (evidence.length === 0)
      return yield* Effect.fail(
        evidenceFailure(
          "A review requires recorded candidate evidence",
          "Link completed output evidence to the candidate, record validation again, then review it.",
          { finding: input.finding, revision: input.revision },
        ),
      )
    return yield* review(owner, reviewer, {
      finding: input.finding,
      revision: input.revision,
      validation: ForkCyberFindings.stripRecord(parsed.value),
      evidence,
      verdict: input.verdict,
      reasons: input.reasons,
      ...(input.control === undefined ? {} : { control: input.control }),
      ...(input.control_evidence === undefined ? {} : { control_evidence: input.control_evidence }),
    })
  })

  // Called by the finding store inside the confirmation transaction, before validation and evidence are inserted.
  // Only an independent support review for the exact subject satisfies the gate; a refute or inconclusive verdict
  // never does, and a review recorded by the validation session is ignored even if a row exists.
  const assertConfirmable = Effect.fn("ForkCyberStoreAdvice.assertConfirmable")(function* (
    owner: string,
    input: {
      finding: string
      revision: number
      validation: ForkCyberFindings.Validation
      evidence: readonly string[]
      validationSession?: string | null
    },
  ) {
    const subject = ForkCyberAdvice.subject(input)
    const validationSession =
      input.validationSession !== undefined
        ? input.validationSession
        : yield* validationSessionFor(owner, input.finding, input.validation, input.evidence)
    const reviews = yield* sql<{
      verdict: string
      reviewer_session: string
      reviewer_agent: string
    }>`SELECT verdict, reviewer_session, reviewer_agent FROM finding_review
      WHERE owner = ${owner} AND finding = ${input.finding} AND subject = ${subject}
      ORDER BY created_at, reviewer_session`
    const independent =
      validationSession === null ? [] : reviews.filter((row) => row.reviewer_session !== validationSession)
    if (independent.some((row) => row.verdict === "support")) return
    return yield* Effect.fail(
      new ForkCyberDiagnostics.Failure({
        category: "evidence",
        operation: "findings.confirm",
        message:
          "Confirmation requires an independent support review for the exact finding revision, validation and evidence",
        target_started: false,
        effects: "not_started",
        recovery:
          "Record review with findings.review from a session other than the validation author. Review the current revision, validation and evidence unchanged, then retry the confirmation. A refute or inconclusive verdict does not confirm.",
        details: {
          finding: input.finding,
          revision: input.revision,
          subject,
          validation_task: input.validation.task ?? null,
          validation_session: validationSession,
          reviews: reviews.map((row) => ({
            verdict: row.verdict,
            reviewer_session: row.reviewer_session,
            reviewer_agent: row.reviewer_agent,
            independent: validationSession !== null && row.reviewer_session !== validationSession,
          })),
        },
      }),
    )
  })

  const variants = Effect.fn("ForkCyberStoreAdvice.variants")(function* (owner: string, id: string) {
    const finding = yield* sql<{ id: string; revision: number; status: string; validation: string | null }>`SELECT f.id, f.revision, f.status, v.details AS validation
      FROM finding f LEFT JOIN finding_validation v ON v.owner = f.owner AND v.finding = f.id
      WHERE f.owner = ${owner} AND f.id = ${id}`
    if (!finding[0])
      return yield* Effect.fail(
        evidenceFailure("Finding not found in this engagement", "Read findings and use a finding from this engagement.", {
          finding: id,
        }),
      )
    const decoded = finding[0].validation === null ? Option.none() : decodeValidation(finding[0].validation)
    if (Option.isNone(decoded) || !decoded.value.task.startsWith("obligation:"))
      return unavailable(
        id,
        finding[0].revision,
        "The finding has no obligation-backed validation task, so variant analysis cannot identify a source obligation",
      )
    const obligation = decoded.value.task.slice("obligation:".length)
    // Compile first so an asset ingested since the last compile can produce a sibling obligation.
    const compiled = yield* dependencies.obligations.compile(owner)
    const source = yield* dependencies.obligations.find(owner, obligation).pipe(Effect.option)
    if (Option.isNone(source))
      return unavailable(id, finding[0].revision, "The source obligation no longer exists in this engagement")
    if (source.value.superseded_at !== null)
      return unavailable(
        id,
        finding[0].revision,
        "The source obligation was superseded by a newer rule pack; recompile and review the current obligation",
      )
    const siblings = yield* dependencies.obligations.variants(owner, {
      rule_id: source.value.rule_id,
      class: source.value.class,
      asset: source.value.asset,
    })
    const created = yield* Effect.forEach(
      siblings,
      (sibling) =>
        sql<{ obligation: string }>`INSERT INTO finding_variant
          (owner, finding, obligation, rule_id, class, created_at)
          VALUES (${owner}, ${id}, ${sibling.id}, ${source.value.rule_id}, ${source.value.class}, ${Date.now()})
          ON CONFLICT(owner, finding, obligation) DO NOTHING RETURNING obligation`,
    )
    const linked = new Set(created.flatMap((rows) => rows.map((row) => row.obligation)))
    return {
      format: "opencyber-variants-v1" as const,
      available: true as const,
      finding: { id, revision: finding[0].revision, status: finding[0].status },
      source: {
        obligation: source.value.id,
        rule_id: source.value.rule_id,
        rule_version: source.value.rule_version,
        class: source.value.class,
        asset: source.value.asset,
        asset_locator: source.value.asset_locator,
        asset_label: source.value.asset_label,
      },
      compile: {
        total: compiled.total,
        created: compiled.created,
        existing: compiled.existing,
        superseded: compiled.superseded,
      },
      siblings: siblings.map((sibling) => ({
        obligation: sibling.id,
        asset: sibling.asset,
        asset_locator: sibling.asset_locator,
        asset_label: sibling.asset_label,
        state: sibling.state,
        bucket: sibling.bucket,
        linked: linked.has(sibling.id),
      })),
      counts: {
        siblings: siblings.length,
        linked: linked.size,
        existing: siblings.length - linked.size,
      },
      limitations: [
        "Variant analysis selects current obligations with the same reviewed rule and class on other assets. It does not send traffic, create findings or confirm them.",
        "A linked sibling records applicable work, not a vulnerability. Each sibling must still be claimed, executed and completed with its own evidence.",
      ],
    }
  })

  const conditions = Effect.fn("ForkCyberStoreAdvice.conditions")(function* (
    owner: string,
    id: string,
    input: ConditionInput,
  ) {
    const finding = yield* sql<{ status: string }>`SELECT status FROM finding WHERE owner = ${owner} AND id = ${id}`
    if (!finding[0])
      return yield* Effect.fail(
        chainFailure("Finding not found in this engagement", "Read findings and use a confirmed finding from this engagement.", {
          finding: id,
        }),
      )
    if (finding[0].status !== "confirmed")
      return yield* Effect.fail(
        chainFailure(
          "Conditions are recorded only for a confirmed finding",
          "Confirm the finding with independent validation and a critic support review first.",
          { finding: id, status: finding[0].status },
        ),
      )
    const preconditions = [...new Set(input.preconditions)].sort()
    const postconditions = [...new Set(input.postconditions)].sort()
    yield* sql.withTransaction(
      Effect.gen(function* () {
        yield* sql`DELETE FROM finding_condition WHERE owner = ${owner} AND finding = ${id}`
        for (const predicate of preconditions)
          yield* sql`INSERT INTO finding_condition VALUES (${owner}, ${id}, 'precondition', ${predicate})`
        for (const predicate of postconditions)
          yield* sql`INSERT INTO finding_condition VALUES (${owner}, ${id}, 'postcondition', ${predicate})`
      }),
    )
    return { finding: id, preconditions, postconditions }
  })

  const chainView = Effect.fnUntraced(function* (owner: string, row: ChainRow) {
    const links = yield* sql<LinkRow>`SELECT from_finding, to_finding, evidence, note, created_at FROM finding_chain_link
      WHERE owner = ${owner} AND chain = ${row.id} ORDER BY rowid`
    const order: string[] = []
    const next = new Map(links.map((link) => [link.from_finding, link.to_finding]))
    let current: string | undefined = links[0]?.from_finding
    while (current !== undefined && !order.includes(current)) {
      order.push(current)
      current = next.get(current)
    }
    const nodes = yield* Effect.forEach(
      order,
      (id) =>
        Effect.gen(function* () {
          const finding = yield* sql<{ title: string; status: string }>`SELECT title, status FROM finding
            WHERE owner = ${owner} AND id = ${id}`
          const preconditions = yield* sql<{ predicate: string }>`SELECT predicate FROM finding_condition
            WHERE owner = ${owner} AND finding = ${id} AND kind = 'precondition' ORDER BY predicate`
          const postconditions = yield* sql<{ predicate: string }>`SELECT predicate FROM finding_condition
            WHERE owner = ${owner} AND finding = ${id} AND kind = 'postcondition' ORDER BY predicate`
          return {
            id,
            title: finding[0]?.title ?? null,
            status: finding[0]?.status ?? null,
            preconditions: preconditions.map((item) => item.predicate),
            postconditions: postconditions.map((item) => item.predicate),
          }
        }),
    )
    const conditions = new Map(nodes.map((node) => [node.id, node]))
    const detailed = links.map((link) => {
      const matched = ForkCyberChains.match(
        conditions.get(link.from_finding)?.postconditions ?? [],
        conditions.get(link.to_finding)?.preconditions ?? [],
      )
      return {
        from: link.from_finding,
        to: link.to_finding,
        evidence: link.evidence,
        note: link.note,
        created_at: link.created_at,
        matched,
        validated: link.evidence.length > 0 && matched.length > 0,
      }
    })
    const complete = nodes.length >= 2 && detailed.length === nodes.length - 1
    const confirmed = nodes.every((node) => node.status === "confirmed")
    const validated = complete && confirmed && detailed.every((link) => link.validated)
    const missing = detailed.filter((link) => link.evidence.length === 0).length
    const unmatched = detailed.filter((link) => link.evidence.length > 0 && link.matched.length === 0).length
    return {
      id: row.id,
      title: row.title,
      created_at: row.created_at,
      updated_at: row.updated_at,
      nodes,
      links: detailed,
      status: validated ? ("validated" as const) : ("described" as const),
      reason: validated
        ? null
        : !complete
          ? "The chain does not have every consecutive link defined"
          : !confirmed
            ? "A chain node is not confirmed"
            : missing > 0
              ? `${missing} of ${detailed.length} links lack recorded evidence`
              : `${unmatched} of ${detailed.length} links have no matching predicate`,
    }
  })

  const chains = Effect.fn("ForkCyberStoreAdvice.chains")(function* (owner: string, id?: string) {
    const rows = yield* sql<ChainRow>`SELECT id, title, created_at, updated_at FROM finding_chain
      WHERE owner = ${owner} AND (${id ?? null} IS NULL OR id = ${id ?? null}) ORDER BY created_at, id`
    if (id !== undefined && !rows[0])
      return yield* Effect.fail(
        chainFailure("Chain not found in this engagement", "Read chains and use an id from this engagement.", {
          chain: id,
        }),
      )
    return {
      format: "opencyber-chain-v1" as const,
      chains: yield* Effect.forEach(rows, (row) => chainView(owner, row)),
      limitations: [
        "A validated chain records matching predicates and link evidence; it is not a new finding and does not change finding status, severity or scope.",
        "Link evidence establishes provenance, not semantic proof that one finding enables the next. Review the impact of the composed sequence.",
      ],
    }
  })

  const defineChain = Effect.fn("ForkCyberStoreAdvice.defineChain")(function* (
    owner: string,
    input: DefineInput,
  ) {
    if (input.nodes.length < 2 || input.nodes.length > 8)
      return yield* Effect.fail(
        chainFailure("A chain has two to eight nodes", "Use two to eight distinct confirmed findings in order.", {
          nodes: input.nodes,
        }),
      )
    if (new Set(input.nodes).size !== input.nodes.length)
      return yield* Effect.fail(
        chainFailure("A chain cannot repeat a finding", "Use two to eight distinct confirmed findings in order.", {
          nodes: input.nodes,
        }),
      )
    for (const id of input.nodes) {
      const finding = yield* sql<{ status: string }>`SELECT status FROM finding WHERE owner = ${owner} AND id = ${id}`
      if (!finding[0])
        return yield* Effect.fail(
          chainFailure("Chain node not found in this engagement", "Use findings from this engagement.", {
            finding: id,
          }),
        )
      if (finding[0].status !== "confirmed")
        return yield* Effect.fail(
          chainFailure(
            "Every chain node must be a confirmed finding",
            "Confirm each finding with independent validation before defining the chain.",
            { finding: id, status: finding[0].status },
          ),
        )
    }
    const id = crypto.randomUUID()
    const now = Date.now()
    yield* sql.withTransaction(
      Effect.gen(function* () {
        yield* sql`INSERT INTO finding_chain VALUES (${owner}, ${id}, ${input.title}, ${now}, ${now})`
        for (const [index, finding] of input.nodes.slice(0, -1).entries())
          yield* sql`INSERT INTO finding_chain_link VALUES
            (${owner}, ${id}, ${finding}, ${input.nodes[index + 1]}, '', 'awaiting evidence', ${now})`
      }),
    )
    return yield* chainView(owner, { id, title: input.title, created_at: now, updated_at: now })
  })

  const linkChain = Effect.fn("ForkCyberStoreAdvice.linkChain")(function* (owner: string, input: LinkInput) {
    const chain = yield* sql<ChainRow>`SELECT id, title, created_at, updated_at FROM finding_chain
      WHERE owner = ${owner} AND id = ${input.chain}`
    if (!chain[0])
      return yield* Effect.fail(
        chainFailure("Chain not found in this engagement", "Read chains and use an id from this engagement.", {
          chain: input.chain,
        }),
      )
    const link = yield* sql<LinkRow>`SELECT from_finding, to_finding, evidence, note, created_at FROM finding_chain_link
      WHERE owner = ${owner} AND chain = ${input.chain} AND from_finding = ${input.from} AND to_finding = ${input.to}`
    if (!link[0])
      return yield* Effect.fail(
        chainFailure(
          "Only a defined consecutive link can be linked",
          "Define the chain with its node order, then link each consecutive pair with evidence.",
          { chain: input.chain, from: input.from, to: input.to },
        ),
      )
    for (const id of [input.from, input.to]) {
      const finding = yield* sql<{ status: string }>`SELECT status FROM finding WHERE owner = ${owner} AND id = ${id}`
      if (finding[0]?.status !== "confirmed")
        return yield* Effect.fail(
          chainFailure(
            "Every chain node must be a confirmed finding",
            "Confirm each finding with independent validation before linking the chain.",
            { chain: input.chain, finding: id, status: finding[0]?.status ?? null },
          ),
        )
    }
    const postconditions = yield* sql<{ predicate: string }>`SELECT predicate FROM finding_condition
      WHERE owner = ${owner} AND finding = ${input.from} AND kind = 'postcondition' ORDER BY predicate`
    const preconditions = yield* sql<{ predicate: string }>`SELECT predicate FROM finding_condition
      WHERE owner = ${owner} AND finding = ${input.to} AND kind = 'precondition' ORDER BY predicate`
    const matched = ForkCyberChains.match(
      postconditions.map((item) => item.predicate),
      preconditions.map((item) => item.predicate),
    )
    if (matched.length === 0)
      return yield* Effect.fail(
        chainFailure(
          "The link has no matching postcondition and precondition",
          "Record the predicates for both findings so that at least one postcondition equals a precondition exactly.",
          {
            chain: input.chain,
            from: input.from,
            to: input.to,
            postconditions: postconditions.map((item) => item.predicate),
            preconditions: preconditions.map((item) => item.predicate),
          },
        ),
      )
    const evidence = yield* sql<{ artifact: string }>`SELECT artifact FROM finding_evidence
      WHERE owner = ${owner} AND artifact = ${input.evidence} AND (finding = ${input.from} OR finding = ${input.to})`
    if (!evidence[0])
      return yield* Effect.fail(
        chainFailure(
          "Link evidence must already be evidence on one of the endpoint findings",
          "Use an artifact recorded on the endpoint finding and retry. Do not invent an artifact id.",
          { chain: input.chain, from: input.from, to: input.to, artifact: input.evidence },
        ),
      )
    yield* sql.withTransaction(
      Effect.gen(function* () {
        yield* sql`UPDATE finding_chain_link SET evidence = ${input.evidence}, note = ${input.note ?? ""}
          WHERE owner = ${owner} AND chain = ${input.chain} AND from_finding = ${input.from} AND to_finding = ${input.to}`
        yield* sql`UPDATE finding_chain SET updated_at = ${Date.now()} WHERE owner = ${owner} AND id = ${input.chain}`
      }),
    )
    const updated = yield* sql<ChainRow>`SELECT id, title, created_at, updated_at FROM finding_chain
      WHERE owner = ${owner} AND id = ${input.chain}`
    return yield* chainView(owner, updated[0]!)
  })

  return {
    review,
    reviewCandidate,
    assertConfirmable,
    variants,
    conditions,
    chains,
    defineChain,
    linkChain,
  }
}
