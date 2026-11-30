import { expect, test } from "bun:test"
import { ForkCyberReportExport } from "@opencode/core/fork-cyber/report-export"

test("markdown keeps the recorded counts, obligation coverage and limitations", () => {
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
    obligation_coverage: {
      coverage: {
        cells: [
          {
            asset: "route:GET /api/orders/{id}",
            locator: "GET /api/orders/{id}",
            class: "authz_object",
            applicable: 3,
            tested: 2,
            supported: 1,
            refuted: 1,
            observed: 0,
            inconclusive: 0,
            unknown: 1,
            blocked: 0,
            not_started: 1,
          },
        ],
      },
      unknowns: {
        items: [
          {
            asset: "route:GET /api/orders/{id}",
            class: "authz_object",
            reason: "blocked",
            blocker: "Identity B was not provisioned",
            next_action: "Add identity B",
          },
        ],
      },
    },
    limitations: ["One endpoint was blocked by the operator scope."],
  })
  expect(output).toContain("# OpenCyber assessment report")
  expect(output).toContain("| high | 1 |")
  expect(output).toContain("| app.example.test | cyber-validate | completed | supported | 4 | 2 |")
  expect(output).toContain(
    "| GET /api/orders/{id} | authz_object | 3 | 2 | 1 | 1 | 0 | 0 | 1 | 0 | 1 | 1 |",
  )
  expect(output).toContain(
    "| route:GET /api/orders/{id} | authz_object | blocked | Identity B was not provisioned | Add identity B |",
  )
  expect(output).toContain("- One endpoint was blocked by the operator scope.")
})
