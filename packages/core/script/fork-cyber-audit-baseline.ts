import { mkdtemp, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import path from "node:path"
import { parseArgs } from "node:util"
import { ForkCyberAuditBaseline } from "../src/fork-cyber/audit-baseline.js"

// Synthetic local baseline for Phase 1 comparisons. It never reads real sessions, profiles or secrets.
const args = parseArgs({
  args: process.argv.slice(2),
  strict: true,
  options: { output: { type: "string" } },
})
const directory = await mkdtemp(path.join(tmpdir(), "opencyber-baseline-"))
try {
  const baseline = await ForkCyberAuditBaseline.collect(directory)
  const json = JSON.stringify(baseline, null, 2) + "\n"
  if (args.values.output) {
    await Bun.write(args.values.output, json)
    console.log(`Wrote ${args.values.output}`)
  } else {
    process.stdout.write(json)
  }
} finally {
  await rm(directory, { recursive: true, force: true })
}
