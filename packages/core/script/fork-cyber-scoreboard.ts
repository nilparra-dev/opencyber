import { stat } from "node:fs/promises"
import path from "node:path"
import { ForkCyberScoreboard } from "../src/fork-cyber/scoreboard.js"

const usage =
  "Usage: bun script/fork-cyber-scoreboard.ts --corpus <file> --observations <file|dir> [--observations <file|dir> ...] --baseline <file> [--update-baseline] [--output <file>]"

type Options = {
  corpus: string
  observations: string[]
  baseline: string
  output?: string
  updateBaseline: boolean
}

async function main() {
  const options = parse(process.argv.slice(2))
  const corpus = ForkCyberScoreboard.decodeCorpus(await readJson(options.corpus))
  const baselineExists = await Bun.file(options.baseline).exists()
  if (options.updateBaseline && baselineExists) {
    const existing = ForkCyberScoreboard.decodeBaseline(await readJson(options.baseline))
    // Updating a baseline must not move it to a different pinned corpus.
    ForkCyberScoreboard.requireBaselineCorpus(existing, corpus)
  }
  if (!options.updateBaseline && !baselineExists)
    throw new Error("Baseline not found: " + options.baseline + ". Record one explicitly with --update-baseline.")

  const files = await observationFiles(options.observations)
  const documents = await Promise.all(
    files.map(async (file) => ForkCyberScoreboard.decodeObservations(await readJson(file))),
  )
  const observations = ForkCyberScoreboard.mergeObservations(corpus, documents)
  const baseline = options.updateBaseline
    ? undefined
    : ForkCyberScoreboard.decodeBaseline(await readJson(options.baseline))
  const report = ForkCyberScoreboard.evaluate(corpus, observations, baseline, {
    recordingBaseline: options.updateBaseline,
  })
  const serialized = JSON.stringify(report, null, 2) + "\n"
  if (options.output) await Bun.write(options.output, serialized)
  process.stdout.write(serialized)

  if (!report.passed) {
    for (const gate of report.gates.filter((candidate) => candidate.status !== "pass"))
      process.stderr.write("gate " + gate.id + " (" + gate.target + "): " + gate.status + " - " + gate.reason + "\n")
    process.exitCode = 1
    return
  }

  if (options.updateBaseline) {
    const recorded = ForkCyberScoreboard.createBaseline(report)
    await Bun.write(options.baseline, JSON.stringify(recorded, null, 2) + "\n")
    process.stderr.write("Recorded baseline at " + options.baseline + ".\n")
  }
}

function parse(argv: string[]): Options {
  const options: Options = { corpus: "", observations: [], baseline: "", updateBaseline: false }
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index]
    if (argument === "--update-baseline") {
      options.updateBaseline = true
      continue
    }
    const value = argv[index + 1]
    if (value === undefined) throw new Error(usage)
    if (argument === "--corpus") options.corpus = value
    else if (argument === "--observations") options.observations.push(value)
    else if (argument === "--baseline") options.baseline = value
    else if (argument === "--output") options.output = value
    else throw new Error(usage)
    index += 1
  }
  if (!options.corpus || options.observations.length === 0 || !options.baseline) throw new Error(usage)
  return options
}

async function observationFiles(paths: readonly string[]): Promise<string[]> {
  const groups = await Promise.all(
    paths.map(async (entry) => {
      const info = await stat(entry)
      if (info.isFile()) return [entry]
      if (!info.isDirectory()) throw new Error("Observations path is neither a file nor a directory: " + entry)
      const names = (await Array.fromAsync(new Bun.Glob("*.json").scan({ cwd: entry }))).sort()
      if (names.length === 0) throw new Error("No observations JSON files in " + entry)
      return names.map((name) => path.join(entry, name))
    }),
  )
  return groups.flat()
}

async function readJson(file: string): Promise<unknown> {
  const value: unknown = JSON.parse(await Bun.file(file).text())
  return value
}

await main().catch((error: unknown) => {
  process.stderr.write((error instanceof Error ? error.message : String(error)) + "\n")
  process.exitCode = 1
})
