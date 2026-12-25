import path from "node:path"
import { Effect } from "effect"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { ForkCyberWriteup } from "@opencode/core/fork-cyber/writeup"

const root = process.argv[2]
if (!root) throw new Error("offline export fixture requires an output directory")

const result = await Effect.runPromise(
  Effect.scoped(
    Effect.gen(function* () {
      const store = yield* ForkCyberStore.open(path.join(root, "evidence.sqlite"))
      const owner = "offline-audit"
      yield* store.start({ id: "archive-run", owner, session: owner, agent: "build", tool: "read", input: {} })
      const output = (yield* store.finish(owner, "archive-run", "completed", { note: "archived proof" }))[0]!.id
      yield* store.finding(owner, {
        id: "archive-finding",
        revision: 0,
        title: "Archived candidate",
        status: "candidate",
        rationale: "Report exported from archived evidence alone",
        evidence: [output],
        metadata: { severity: "medium" },
      })
      const report = yield* store.report(owner)
      const obligation = yield* store.obligations.report(owner)
      const bundle = yield* ForkCyberWriteup.generate({
        store,
        owner,
        directory: root,
        configDir: path.join(root, "config"),
        cyberMode: "free",
        report: {
          ...report,
          coverage_status: report.coverage.status,
          coverage_evaluated: report.coverage.status === "evaluated",
          obligation_coverage: obligation,
        },
        input: {
          title: "Offline report",
          output_dir: path.join(root, "reports", "offline"),
          render_pdf: true,
        },
      })
      return {
        pdf: bundle.pdf,
        pdf_note: bundle.pdf_note,
        findings_count: bundle.findings_count,
        markdown: bundle.markdown,
        coverage: report.coverage.status,
        obligation: obligation.status,
      }
    }),
  ),
)

console.log(JSON.stringify(result))
