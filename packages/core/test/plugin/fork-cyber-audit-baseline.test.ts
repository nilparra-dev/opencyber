import { expect, test } from "bun:test"
import { mkdtemp, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import path from "node:path"
import { ForkCyberAuditBaseline } from "@opencode/core/fork-cyber/audit-baseline"

test("synthetic audit baseline records versions, catalog, schema sizes, counts and restart", async () => {
  const directory = await mkdtemp(path.join(tmpdir(), "opencyber-audit-baseline-"))
  try {
    const baseline = await ForkCyberAuditBaseline.collect(directory)
    expect(baseline.format).toBe("opencyber-audit-baseline-v1")
    expect(baseline.versions.opencode).toBeString()
    expect(baseline.versions.core).toBeString()
    expect(baseline.versions.schema).toBe(baseline.schema.user_version)
    expect(baseline.versions.archive_format).toBe("opencyber-archive-v2")
    expect(baseline.schema.table_count).toBeGreaterThan(0)
    expect(baseline.schema.column_count).toBeGreaterThan(0)
    expect(baseline.schema.definition_bytes).toBeGreaterThan(0)
    expect(baseline.catalog.mode).toBe("assessment")
    expect(baseline.catalog.roles.every((role) => role.count === role.tools.length)).toBe(true)
    expect(baseline.catalog.roles.every((role) => role.tools.every((tool) => typeof tool === "string"))).toBe(true)
    expect(baseline.audits.map((audit) => audit.id)).toEqual(["ses_baseline_audit_a", "ses_baseline_audit_b"])
    expect(baseline.audits[0]!.counts).toMatchObject({
      executions: 2,
      artifacts: 4,
      notes: 1,
      tasks: 1,
      findings_by_status: { confirmed: 1, candidate: 0, discarded: 1, imported: 0 },
      findings: 2,
      validations: 1,
      reviews: 1,
      evidence_links: 1,
      approvals: 1,
      incomplete_captures: 0,
    })
    expect(baseline.audits[1]!.counts).toMatchObject({
      executions: 1,
      artifacts: 2,
      notes: 1,
      tasks: 0,
      findings_by_status: { confirmed: 0, candidate: 1, discarded: 0, imported: 0 },
      findings: 1,
      validations: 0,
      reviews: 0,
      approvals: 1,
      incomplete_captures: 1,
    })
    expect(baseline.counts).toMatchObject({
      executions: 3,
      artifacts: 6,
      notes: 2,
      tasks: 1,
      findings_by_status: { confirmed: 1, candidate: 1, discarded: 1, imported: 0 },
      findings: 3,
      validations: 1,
      reviews: 1,
      evidence_links: 1,
      approvals: 2,
      incomplete_captures: 1,
    })
    expect(baseline.duration_ms).toBeGreaterThanOrEqual(0)
    expect(baseline.restart).toMatchObject({
      reopened: true,
      counts_match: true,
      archive_format: "opencyber-archive-v2",
      archives: [
        { owner: "ses_baseline_audit_a", findings: 2, artifacts: 4, notes: 1 },
        { owner: "ses_baseline_audit_b", findings: 1, artifacts: 2, notes: 1 },
      ],
    })

    const saved = (await Bun.file(
      path.join(import.meta.dir, "../fixture/fork-cyber-baseline/audit-baseline.json"),
    ).json()) as ForkCyberAuditBaseline.AuditBaseline
    expect(saved.format).toBe("opencyber-audit-baseline-v1")
    expect(saved.versions.schema).toBe(saved.schema.user_version)
    expect(saved.schema.table_count).toBeGreaterThan(0)
    expect(saved.catalog.roles.every((role) => role.count === role.tools.length)).toBe(true)
    expect(saved.counts).toEqual(baseline.counts)
    expect(saved.audits).toEqual(baseline.audits)
    expect(saved.restart).toMatchObject({
      reopened: true,
      counts_match: true,
      archive_format: "opencyber-archive-v2",
      archives: baseline.restart.archives,
    })
    expect(JSON.stringify(saved)).not.toContain("SECRET")
    expect(JSON.stringify(saved)).not.toContain("password")
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})
