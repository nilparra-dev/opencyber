import { ForkCyberCoverageGate } from "../src/fork-cyber/coverage-gate.js"

const usage = "Usage: bun script/fork-cyber-coverage-gate.ts --report <json> [--output <file>]"

type Options = {
  report: string
  output?: string
}

async function main() {
  const options = parse(process.argv.slice(2))
  // Strict decode first: an unknown field or a negative or non-integer count is refused before a gate runs.
  const report = ForkCyberCoverageGate.decode(await readJson(options.report))
  const result = ForkCyberCoverageGate.evaluate(report)
  const serialized = JSON.stringify(result, null, 2) + "\n"
  if (options.output) await Bun.write(options.output, serialized)
  process.stdout.write(serialized)

  if (!result.passed) {
    for (const gate of result.gates.filter((candidate) => candidate.status !== "pass"))
      process.stderr.write("gate " + gate.id + ": " + gate.status + " - " + gate.reason + "\n")
    process.exitCode = 1
  }
}

function parse(argv: string[]): Options {
  const options: Options = { report: "" }
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index]
    const value = argv[index + 1]
    if (value === undefined) throw new Error(usage)
    if (argument === "--report") options.report = value
    else if (argument === "--output") options.output = value
    else throw new Error(usage)
    index += 1
  }
  if (!options.report) throw new Error(usage)
  return options
}

async function readJson(file: string): Promise<unknown> {
  const value: unknown = JSON.parse(await Bun.file(file).text())
  return value
}

await main().catch((error: unknown) => {
  process.stderr.write("coverage-gate: " + (error instanceof Error ? error.message : String(error)) + "\n")
  process.exitCode = 1
})
