export * as ForkCyberAuditBaseline from "./audit-baseline.js"

import { Database } from "bun:sqlite"
import { copyFile, mkdir } from "node:fs/promises"
import path from "node:path"
import { performance } from "node:perf_hooks"
import { Effect } from "effect"
import { ForkCyberDecision } from "./decision.js"
import { ForkCyberPolicy } from "./policy.js"
import { ForkCyberRoles } from "./roles.js"
import { ForkCyberStore } from "./store.js"

export const format = "opencyber-audit-baseline-v1"

export type AuditBaseline = {
  readonly format: typeof format
  readonly recorded_at: string
  readonly versions: {
    readonly opencode: string
    readonly core: string
    readonly schema: number
    readonly archive_format: "opencyber-archive-v2"
  }
  readonly schema: {
    readonly user_version: number
    readonly table_count: number
    readonly column_count: number
    readonly definition_bytes: number
    readonly tables: ReadonlyArray<{
      readonly name: string
      readonly columns: number
      readonly definition_bytes: number
    }>
  }
  readonly catalog: {
    readonly mode: "assessment"
    readonly tool_count: number
    readonly roles: ReadonlyArray<{
      readonly role: string
      readonly count: number
      readonly tools: ReadonlyArray<string>
    }>
  }
  readonly audits: ReadonlyArray<{
    readonly id: string
    readonly counts: Counts
  }>
  readonly counts: Counts
  readonly duration_ms: number
  readonly restart: {
    readonly reopened: true
    readonly counts_match: boolean
    readonly archive_format: "opencyber-archive-v2"
    readonly archives: ReadonlyArray<{
      readonly owner: string
      readonly findings: number
      readonly artifacts: number
      readonly notes: number
    }>
    readonly duration_ms: number
  }
}

type Counts = {
  readonly executions: number
  readonly artifacts: number
  readonly notes: number
  readonly tasks: number
  readonly findings_by_status: {
    readonly confirmed: number
    readonly candidate: number
    readonly discarded: number
    readonly imported: number
  }
  readonly findings: number
  readonly validations: number
  readonly reviews: number
  readonly evidence_links: number
  readonly decisions: number
  readonly approvals: number
  readonly incomplete_captures: number
}

const owners = ["ses_baseline_audit_a", "ses_baseline_audit_b"] as const
const validator = "ses_baseline_validator"
const critic = "ses_baseline_critic"

const manifest = (engagement: string) => ({
  engagement,
  authorized_by: "operator",
  authorization_ref: "synthetic-baseline-fixture",
  scope: { domains: ["app.baseline.test"], cidrs: [], excluded: [] },
  rules_of_engagement: {
    no_dos: true,
    max_rps: 1,
    window: "synthetic baseline",
    contact: "operator",
  },
})

const validation = {
  task: "baseline-validation",
  asset: "app.baseline.test",
  method: "dynamic" as const,
  identity: "synthetic peer identity",
  expected: "the peer request is denied",
  observed: "the owner marker is returned to the synthetic peer",
  impact: "a synthetic peer reads another account's item",
  controls: "the owner request succeeds and the anonymous request is denied",
  reproduction: "repeat the recorded synthetic request as the peer",
  remediation: "check object ownership before returning the item",
}

export async function collect(directory: string): Promise<AuditBaseline> {
  await mkdir(directory, { recursive: true, mode: 0o700 })
  const started = performance.now()
  const database = path.join(directory, "baseline.sqlite")
  const restartDatabase = path.join(directory, "baseline-restart.sqlite")
  await seed(database)
  const before = collectCounts(database, owners)
  const schema = readSchema(database)
  const catalog = readCatalog()
  await copyFile(database, restartDatabase)
  const restartStarted = performance.now()
  const after = collectCounts(restartDatabase, owners)
  const archives = await openArchives(restartDatabase)
  const restartDuration = Math.round(performance.now() - restartStarted)
  const versions = await readVersions(schema.user_version)
  return {
    format,
    recorded_at: new Date().toISOString(),
    versions,
    schema,
    catalog,
    audits: owners.map((id) => ({ id, counts: before[id]! })),
    counts: total(before),
    duration_ms: Math.round(performance.now() - started),
    restart: {
      reopened: true,
      counts_match: JSON.stringify(before) === JSON.stringify(after),
      archive_format: "opencyber-archive-v2",
      archives,
      duration_ms: restartDuration,
    },
  }
}

async function seed(file: string) {
  const auditA = owners[0]
  const auditB = owners[1]
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const store = yield* ForkCyberStore.open(file)

        yield* store.approveManifest(auditA, manifest("baseline audit A"), 0)
        yield* store.append(auditA, "Synthetic baseline observation for audit A")
        yield* store.start({
          id: "baseline-http-execution",
          owner: auditA,
          session: auditA,
          agent: "build",
          tool: "http_request",
          input: { url: "http://127.0.0.1:1/" },
        })
        yield* store.finish(auditA, "baseline-http-execution", "completed", {
          format: "opencyber-http-v1",
          url: "http://127.0.0.1:1/",
          status: 200,
          capture_truncated: false,
          response_body: "synthetic complete response",
        })
        const actor = { owner: auditA, session: validator, agent: "cyber-validate" }
        yield* store.coordination.run(actor, {
          action: "create",
          key: "baseline-validation",
          asset: "app.baseline.test",
          phase: "cyber-validate",
          procedure: "Reproduce the synthetic baseline finding with a healthy control",
          hypothesis: "A synthetic peer identity reads another account's item",
        })
        yield* store.coordination.run(actor, { action: "claim", key: "baseline-validation", revision: 1 })
        yield* store.start({
          id: "baseline-validation-execution",
          owner: auditA,
          session: validator,
          agent: "cyber-validate",
          tool: "read",
          input: { path: "fixture.txt" },
        })
        const output = (yield* store.finish(auditA, "baseline-validation-execution", "completed", {
          note: "synthetic validation output",
        }))[0]!.id
        yield* store.coordination.run(actor, {
          action: "complete",
          key: "baseline-validation",
          revision: 2,
          outcome: "supported",
          rationale: "The synthetic peer read the owner item and the healthy control denied it",
          evidence: [output],
        })
        yield* store.finding(auditA, {
          id: "baseline-confirmed",
          revision: 0,
          title: "Synthetic baseline confirmed finding",
          status: "candidate",
          rationale: "Synthetic candidate awaiting validation and review",
          evidence: [output],
        })
        yield* store.advice.review(
          auditA,
          { session: critic, agent: "cyber-critic" },
          {
            finding: "baseline-confirmed",
            revision: 1,
            validation,
            evidence: [output],
            verdict: "support",
            reasons: "Synthetic critic reproduced the claim from the recorded output",
            control: "The healthy control denied the synthetic peer identity",
          },
        )
        yield* store.finding(auditA, {
          id: "baseline-confirmed",
          revision: 1,
          title: "Synthetic baseline confirmed finding",
          status: "confirmed",
          rationale: "Synthetic validation and independent critic review confirm the fixture",
          evidence: [output],
          validation,
        })
        yield* store.finding(auditA, {
          id: "baseline-discarded",
          revision: 0,
          title: "Synthetic baseline discarded finding",
          status: "discarded",
          rationale: "Synthetic hypothesis refuted by the fixture",
          evidence: [],
        })

        yield* store.approveManifest(auditB, manifest("baseline audit B"), 0)
        yield* store.append(auditB, "Synthetic baseline observation for audit B")
        yield* store.start({
          id: "baseline-incomplete-execution",
          owner: auditB,
          session: auditB,
          agent: "build",
          tool: "http_request",
          input: { url: "http://127.0.0.1:1/" },
        })
        yield* store.finish(auditB, "baseline-incomplete-execution", "completed", {
          format: "opencyber-http-v1",
          url: "http://127.0.0.1:1/",
          status: 200,
          capture_truncated: true,
          response_body: "synthetic incomplete response",
        })
        yield* store.finding(auditB, {
          id: "baseline-candidate",
          revision: 0,
          title: "Synthetic baseline candidate finding",
          status: "candidate",
          rationale: "Synthetic candidate from an incomplete capture",
          evidence: [],
        })
      }),
    ),
  )
}

function collectCounts(file: string, auditOwners: readonly string[]): Record<string, Counts> {
  using database = new Database(file)
  const incomplete = countIncompleteCaptures(database)
  return Object.fromEntries(
    auditOwners.map((owner) => {
      const find = (table: string, extra = "") =>
        Number(
          database
            .query<{ count: number }, [string]>(
              `SELECT COUNT(*) AS count FROM ${table} WHERE owner = ?${extra}`,
            )
            .get(owner)?.count ?? 0,
        )
      const byStatus = new Map(
        database
          .query<{ status: string; count: number }, [string]>(
            "SELECT status, COUNT(*) AS count FROM finding WHERE owner = ? GROUP BY status",
          )
          .all(owner)
          .map((row) => [String(row.status), Number(row.count)]),
      )
      const findingsByStatus = {
        confirmed: byStatus.get("confirmed") ?? 0,
        candidate: byStatus.get("candidate") ?? 0,
        discarded: byStatus.get("discarded") ?? 0,
        imported: 0,
      }
      return [
        owner,
        {
          executions: find("execution"),
          artifacts: find("artifact"),
          notes: find("note"),
          tasks: find("cyber_task"),
          findings_by_status: findingsByStatus,
          findings: Object.values(findingsByStatus).reduce((sum, value) => sum + value, 0),
          validations: find("finding_validation"),
          reviews: find("finding_review"),
          evidence_links: find("finding_evidence"),
          decisions: find("cyber_decision"),
          approvals: find("engagement_approval"),
          incomplete_captures: incomplete.get(owner) ?? 0,
        },
      ]
    }),
  )
}

function countIncompleteCaptures(database: Database) {
  const result = new Map<string, number>()
  const rows = database
    .query<{ owner: string; data: string }, []>("SELECT owner, data FROM artifact WHERE kind = 'output'")
    .all()
  for (const row of rows) {
    const text = Buffer.from(String(row.data), "base64").toString("utf8")
    const decoded = (() => {
      try {
        return JSON.parse(text) as unknown
      } catch {
        return undefined
      }
    })()
    if (
      typeof decoded === "object" &&
      decoded !== null &&
      "capture_truncated" in decoded &&
      (decoded as { capture_truncated?: unknown }).capture_truncated === true
    ) {
      const owner = String(row.owner)
      result.set(owner, (result.get(owner) ?? 0) + 1)
    }
  }
  return result
}

function total(counts: Record<string, Counts>): Counts {
  const values = Object.values(counts)
  const sum = (pick: (count: Counts) => number) => values.reduce((total, count) => total + pick(count), 0)
  return {
    executions: sum((count) => count.executions),
    artifacts: sum((count) => count.artifacts),
    notes: sum((count) => count.notes),
    tasks: sum((count) => count.tasks),
    findings_by_status: {
      confirmed: sum((count) => count.findings_by_status.confirmed),
      candidate: sum((count) => count.findings_by_status.candidate),
      discarded: sum((count) => count.findings_by_status.discarded),
      imported: sum((count) => count.findings_by_status.imported),
    },
    findings: sum((count) => count.findings),
    validations: sum((count) => count.validations),
    reviews: sum((count) => count.reviews),
    evidence_links: sum((count) => count.evidence_links),
    decisions: sum((count) => count.decisions),
    approvals: sum((count) => count.approvals),
    incomplete_captures: sum((count) => count.incomplete_captures),
  }
}

function readSchema(file: string): AuditBaseline["schema"] {
  using database = new Database(file)
  const user_version = Number(
    database.query<{ user_version: number }, []>("PRAGMA user_version").get()?.user_version ?? 0,
  )
  const rows = database
    .query<{ name: string; sql: string }, []>(
      "SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .all()
  const tables = rows.map((row) => {
    const name = String(row.name)
    const columns = database
      .query<{ name: string }, []>(`PRAGMA table_info("${name.replaceAll('"', '""')}")`)
      .all().length
    return { name, columns, definition_bytes: Buffer.byteLength(String(row.sql ?? "")) }
  })
  return {
    user_version,
    table_count: tables.length,
    column_count: tables.reduce((total, table) => total + table.columns, 0),
    definition_bytes: tables.reduce((total, table) => total + table.definition_bytes, 0),
    tables,
  }
}

function readCatalog(): AuditBaseline["catalog"] {
  const mode = "assessment"
  const toolNames = [...new Set(ForkCyberPolicy.modeTools(mode) ?? [])].sort()
  const roles = [
    ...new Set([...ForkCyberRoles.Phase.literals, "cyber-report", "build", "cyber-free"]),
  ].sort()
  return {
    mode,
    tool_count: toolNames.length,
    roles: roles.map((role) => {
      const tools = toolNames.filter((tool) => ForkCyberDecision.available(mode, role, tool))
      return { role, count: tools.length, tools }
    }),
  }
}

async function openArchives(file: string) {
  return Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const store = yield* ForkCyberStore.open(file)
        return yield* Effect.forEach(owners, (owner) =>
          Effect.gen(function* () {
            const archive = yield* store.exportArchive(owner)
            return {
              owner,
              findings: archive.findings.length,
              artifacts: archive.artifacts.length,
              notes: archive.notes.length,
            }
          }),
        )
      }),
    ),
  )
}

async function readVersions(schema: number): Promise<AuditBaseline["versions"]> {
  const root = await Bun.file(path.resolve(import.meta.dir, "../../../../package.json")).json()
  const core = await Bun.file(path.resolve(import.meta.dir, "../../package.json")).json()
  return {
    opencode: String(root.version),
    core: String(core.version),
    schema,
    archive_format: "opencyber-archive-v2",
  }
}
