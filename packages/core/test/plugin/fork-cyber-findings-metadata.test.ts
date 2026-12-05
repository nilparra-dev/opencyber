import { expect, test } from "bun:test"
import { Effect } from "effect"
import path from "node:path"
import { ForkCyberFindings } from "@opencode/core/fork-cyber/findings"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { tmpdirScoped } from "../fixture/tmpdir"

test("CVSS scores must match their severity band", () => {
  expect(ForkCyberFindings.cvssIssue({ severity: "low", cvss_score: 5.3 })).toContain("does not match")
  expect(ForkCyberFindings.cvssIssue({ severity: "medium", cvss_score: 5.3 })).toBeUndefined()
  expect(ForkCyberFindings.cvssIssue({ severity: "high", cvss_score: 8.3 })).toBeUndefined()
  expect(ForkCyberFindings.cvssIssue({ severity: "info", cvss_score: 0.1 })).toContain("does not match")
})

test("finding metadata persists across revisions and appears in the report", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        yield* store.finding("owner", {
          id: "finding",
          revision: 0,
          title: "IDOR on item 42",
          status: "candidate",
          rationale: "A reader retrieved another user item",
          evidence: [],
          metadata: {
            severity: "high",
            cwe: "CWE-639",
            cvss: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
            cvss_score: 8.3,
            confidence: 0.95,
            dedupe_key: "idor:item:42",
            remediation: "Check ownership before returning the item",
            references: ["https://example.test/advisory"],
          },
        })
        const created = (yield* store.findings("owner"))[0]!
        expect(created.severity).toBe("high")
        expect(created.cwe).toBe("CWE-639")
        expect(created.confidence).toBe(0.95)
        expect(created.dedupe_key).toBe("idor:item:42")

        yield* store.finding("owner", {
          id: "finding",
          revision: 1,
          title: "IDOR on item 42",
          status: "candidate",
          rationale: "The second identity reproduced the read",
          evidence: [],
          metadata: { severity: "critical", confidence: 0.99 },
        })
        const updated = (yield* store.findings("owner"))[0]!
        expect(updated.revision).toBe(2)
        expect(updated.severity).toBe("critical")
        expect(updated.confidence).toBe(0.99)
        expect(updated.cwe).toBeNull()

        const report = yield* store.report("owner")
        expect(report.findings_by_severity).toContainEqual({ severity: "critical", count: 1 })
      }),
    ),
  )
})
