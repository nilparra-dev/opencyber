import { expect, test } from "bun:test"
import { ForkCyberReportExport } from "@opencode/core/fork-cyber/report-export"

test("markdown keeps the recorded counts, coverage and limitations", () => {
  const output = ForkCyberReportExport.markdown({
    tasks: [{ status: "completed", count: 3 }],
    findings: [{ status: "confirmed", count: 1 }],
    findings_by_severity: [{ severity: "high", count: 1 }],
    validation_coverage: {
      total_tasks: 2,
      completed_tasks: 1,
      supported_tasks: 1,
      tasks_with_confirmation_evidence: 1,
      confirmation_evidence_count: 1,
    },
    coverage: {
      items: [
        {
          asset: "app.example.test",
          phase: "cyber-validate",
          status: "completed",
          outcome: "supported",
          completed_executions: 4,
          evidence_count: 2,
        },
      ],
    },
    surface_coverage: {
      cells: [
        {
          asset: "app.example.test",
          class: "authz_object",
          applicable: 3,
          tested: 2,
          supported: 1,
          refuted: 1,
          unknown: 1,
          blocked: 0,
          gap: 1,
        },
      ],
      gaps: [
        {
          asset: "app.example.test",
          class: "authz_object",
          missing: 1,
          reasons: [{ reason: "Identity B was not provisioned", blocker: "operator", next_action: "Add identity B" }],
        },
      ],
    },
    limitations: ["One endpoint was blocked by the operator scope."],
  })
  expect(output).toContain("# OpenCyber assessment report")
  expect(output).toContain("| high | 1 |")
  expect(output).toContain("| app.example.test | cyber-validate | completed | supported | 4 | 2 |")
  expect(output).toContain("| app.example.test | authz_object | 3 | 2 | 1 | 1 | 1 | 0 | 1 |")
  expect(output).toContain("| app.example.test | authz_object | Identity B was not provisioned | operator | Add identity B |")
  expect(output).toContain("- One endpoint was blocked by the operator scope.")
})
