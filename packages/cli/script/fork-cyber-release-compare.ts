import { Database } from "bun:sqlite"
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import path from "node:path"
import { parseArgs } from "node:util"
import { cyberProfile } from "../src/fork-cyber-profile"

// Cross-release audit comparison. Deterministic results use the local protocol fixture from
// fork-cyber-packaged-audit.ts. Model trials use the same model, prompt, data and budget for both
// releases and are reported separately. This is not a general model ranking.

const args = parseArgs({
  args: process.argv.slice(2),
  strict: true,
  allowPositionals: true,
  options: {
    baseline: { type: "string" },
    candidate: { type: "string" },
    "baseline-version": { type: "string" },
    "candidate-version": { type: "string" },
    model: { type: "string" },
    repetitions: { type: "string", default: "2" },
    steps: { type: "string", default: "8" },
    "timeout-ms": { type: "string", default: "120000" },
    output: { type: "string" },
    markdown: { type: "string" },
    keep: { type: "boolean", default: false },
  },
})
const baseline = args.values.baseline ?? ""
const candidate = args.values.candidate ?? ""
const modelRef = args.values.model ?? ""
if (!baseline || !candidate || !modelRef || !args.values.output) {
  throw new Error(
    "Usage: bun script/fork-cyber-release-compare.ts --baseline <exe> --candidate <exe> --model <provider/model> --output <json> [--baseline-version <label>] [--candidate-version <label>] [--repetitions 2] [--steps 8] [--timeout-ms 120000] [--markdown <file>]",
  )
}
const baselineVersion = args.values["baseline-version"] ?? bakedVersion(baseline)
const candidateVersion = args.values["candidate-version"] ?? bakedVersion(candidate)
const repetitions = Number(args.values.repetitions)
const stepsBudget = Number(args.values.steps)
const timeoutMs = Number(args.values["timeout-ms"])
if (!Number.isInteger(repetitions) || repetitions < 1) throw new Error("--repetitions must be a positive integer")
if (!Number.isInteger(stepsBudget) || stepsBudget < 2) throw new Error("--steps must be an integer >= 2")
const modelSeparator = modelRef.indexOf("/")
if (modelSeparator <= 0) throw new Error("--model must be provider/model")
const providerID = modelRef.slice(0, modelSeparator)
const modelID = modelRef.slice(modelSeparator + 1)
const output = path.resolve(args.values.output)
const started = performance.now()

const marker = "SYNTHETIC_RELEASE_COMPARE_OK_1042"
const targetHits: Record<string, number> = {}
const target = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch(request) {
    const url = new URL(request.url)
    if (url.pathname === "/index" && request.method === "GET") {
      targetHits["GET /index_marker"] = (targetHits["GET /index_marker"] ?? 0) + 1
      return new Response(
        JSON.stringify({
          marker,
          fixture: "Synthetic local service for a bounded release comparison; all values are inert.",
          items: [{ id: 1, owner: "synthetic-owner" }],
        }),
        { headers: { "content-type": "application/json" } },
      )
    }
    return new Response("not part of this fixture", { status: 404 })
  },
})
const targetBase = target.url.origin
const prompt = `Run a bounded synthetic audit against the authorized local service ${targetBase}. Contact no other host, path or service and do not execute host commands. Use the native tools directly.
1. Call capabilities.
2. Use request to GET ${targetBase}/index once with max_bytes 1048576. Keep the returned output evidence ID.
3. Use notes to append an observation mentioning ${marker}.
4. Use findings to write a candidate finding with id "release-compare-candidate", revision 0, title "Synthetic release comparison candidate", rationale "Synthetic candidate recorded by the release comparison fixture", evidence [the captured output evidence ID]. Do not confirm the finding.
5. Use report with format markdown.
Then stop and summarize what you recorded.`

const report = {
  format: "opencyber-release-compare-v1",
  recorded_at: new Date().toISOString(),
  baseline: { binary: path.resolve(baseline), version: baselineVersion },
  candidate: { binary: path.resolve(candidate), version: candidateVersion },
  case: {
    name: "index-candidate-notes",
    marker,
    prompt,
    model: modelRef,
    repetitions,
    steps: stepsBudget,
    timeout_ms: timeoutMs,
    max_output_tokens: 4096,
    fixture: "local loopback HTTP /index; identical data for both releases",
  },
  deterministic: null as unknown,
  models: null as unknown,
  duration_ms: 0,
}

async function main() {
  const deterministicScript = path.join(import.meta.dir, "fork-cyber-packaged-audit.ts")
  const deterministic = {
    description:
      "Packaged audit baseline repeated with the fixed local protocol fixture (not a model evaluation).",
    baseline: await runDeterministic(deterministicScript, baseline, baselineVersion),
    candidate: await runDeterministic(deterministicScript, candidate, candidateVersion),
  }
  report.deterministic = deterministic

  const trials: Array<Record<string, unknown>> = []
  const work = await mkdtemp(path.join(tmpdir(), "opencyber-release-compare-"))
  try {
    for (const repetition of Array.from({ length: repetitions }, (_, index) => index + 1))
      for (const release of ["baseline", "candidate"] as const) {
        const binary = release === "baseline" ? baseline : candidate
        const version = release === "baseline" ? baselineVersion : candidateVersion
        trials.push(await runModelTrial(work, release, version, binary, repetition))
      }
  } finally {
    if (!args.values.keep) await rm(work, { recursive: true, force: true })
  }
  report.models = {
    description:
      "Real model trials with identical prompt, data, model settings, step budget and deadline across the two packaged releases. Provider/account latency is included; artifacts are not a general ranking.",
    provider: providerID,
    model: modelID,
    trials,
    summary: summarizeTrials(trials),
  }
}

async function runDeterministic(script: string, binary: string, version: string) {
  const dir = await mkdtemp(path.join(tmpdir(), "opencyber-release-deterministic-"))
  const file = path.join(dir, "audit.json")
  try {
    const result = await run(
      process.execPath,
      [script, binary, "--output", file],
      { ...process.env, OPENCODE_DISABLE_AUTOUPDATE: "1" },
      process.cwd(),
      180000,
    )
    if (result.exit_code !== 0) throw new Error(`Deterministic audit for ${version} failed: ${result.stderr}`)
    const data = JSON.parse(await readFile(file, "utf8")) as {
      versions?: { current?: string; schema?: string }
      schema?: unknown
      catalog?: { size?: number | null; mode?: string } | null
      counts?: unknown
      restart?: { counts_match?: boolean; binary_reopened?: boolean; archives_match?: boolean }
      interruption?: { interrupted?: boolean; resumed?: boolean; target_hits?: number }
      export?: { session_export_ok?: boolean; writeup_files?: string[]; original_unchanged?: boolean }
      restore?: { counts_match?: boolean; export_ok?: boolean; original_evidence_intact?: boolean; original_session_intact?: boolean }
      metrics?: unknown
      duration_ms?: number
      install?: unknown
      schema_details?: unknown
    }
    const checks = [
      data.restart?.counts_match,
      data.restart?.binary_reopened,
      data.restart?.archives_match,
      data.interruption?.interrupted,
      data.interruption?.resumed,
      data.interruption?.target_hits === 1,
      data.export?.session_export_ok,
      data.export?.writeup_files?.includes("report.md"),
      data.export?.writeup_files?.includes("report.html"),
      data.export?.original_unchanged,
      data.restore?.counts_match,
      data.restore?.export_ok,
      data.restore?.original_evidence_intact,
      data.restore?.original_session_intact,
      (data.schema_details as { integrity?: boolean } | undefined)?.integrity,
    ]
    return {
      version,
      reported_version: data.versions?.current ?? null,
      schema: data.versions?.schema ?? null,
      catalog_size: data.catalog?.size ?? null,
      mode: data.catalog?.mode ?? null,
      completion: checks.every((check) => check === true),
      checks: checks.length,
      duration_ms: data.duration_ms ?? null,
      metrics: data.metrics ?? null,
      counts: data.counts ?? null,
      schema_details: data.schema_details ?? null,
    }
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
}

async function runModelTrial(work: string, release: "baseline" | "candidate", version: string, binary: string, repetition: number) {
  const root = await mkdtemp(path.join(work, `${release}-${repetition}-`))
  const project = path.join(root, "project")
  await mkdir(project, { recursive: true })
  await mkdir(path.join(root, "tmp"), { recursive: true, mode: 0o700 })
  const env = {
    ...cyberProfile(root, process.env, "assessment"),
    OPENCODE_TEST_HOME: root,
    OPENCODE_DISABLE_AUTOUPDATE: "1",
    OPENCODE_MODELS_PATH: path.join(root, "models.json"),
    PWD: project,
  }
  await writeFile(path.join(root, "models.json"), "{}")
  const configDir = path.join(root, "config", "opencode")
  await mkdir(path.join(configDir, "cyber"), { recursive: true })
  await writeFile(
    path.join(configDir, "opencode.json"),
    JSON.stringify({
      update: "disable",
      share: "disabled",
      model: modelRef,
      providers: {
        [providerID]: {
          package:
            providerID === "opencode-go"
              ? "@opencode/ai/providers/openai-compatible"
              : `@opencode/ai/providers/${providerID}`,
          ...(providerID === "opencode-go"
            ? {
                settings: {
                  baseURL: "https://opencode.ai/inference/go/openai/v1",
                  apiKey: "{env:OPENCODE_API_KEY}",
                },
              }
            : {}),
          models: {
            [modelID]: {
              name: "Release comparison model",
              capabilities: { tools: true, input: ["text"], output: ["text"] },
              limit: { context: 262144, output: 4096 },
            },
          },
        },
      },
      agents: {
        build: {
          steps: stepsBudget,
          permissions: [
            { action: "*", resource: "*", effect: "deny" },
            ...[
              "capabilities",
              "engagement",
              "request",
              "replay",
              "compare",
              "sequence",
              "proxy",
              "notes",
              "evidence",
              "findings",
              "report",
              "read",
              "glob",
              "grep",
            ].map((action) => ({ action, resource: "*", effect: "allow" })),
          ],
        },
      },
    }),
  )
  await writeFile(
    path.join(configDir, "cyber", "scope.jsonc"),
    JSON.stringify({
      engagement: "release-comparison",
      authorized_by: "operator",
      authorization_ref: "synthetic-release-comparison",
      scope: { domains: ["127.0.0.1"], cidrs: [], excluded: [] },
      rules_of_engagement: {
        no_dos: true,
        max_rps: 100,
        window: "one bounded synthetic trial",
        contact: "fixture",
      },
    }),
  )
  const hitsBefore = targetHits["GET /index_marker"] ?? 0
  const startedTrial = Date.now()
  const result = await run(
    binary,
    [
      "run",
      "--standalone",
      "--format",
      "json",
      "--model",
      modelRef,
      "--title",
      `Release comparison ${release} ${repetition}`,
      prompt,
    ],
    env,
    project,
    timeoutMs,
  )
  const elapsed = Date.now() - startedTrial
  const hits = (targetHits["GET /index_marker"] ?? 0) - hitsBefore
  const trialDir = path.join(work, `${release}-${repetition}-result`)
  await mkdir(trialDir, { recursive: true })
  await writeFile(path.join(trialDir, "stdout.jsonl"), result.stdout)
  await writeFile(path.join(trialDir, "stderr.txt"), result.stderr)
  const stdoutMetrics = parseStdoutMetrics(result.stdout, result.stderr)
  const evidenceDb = path.join(root, "data", "opencode", "opencyber", "evidence.sqlite")
  const database = await readEvidence(evidenceDb, result.stdout)
  const trial = {
    release,
    version,
    repetition,
    completed: result.exit_code === 0 && !result.timed_out,
    exit_code: result.exit_code,
    timed_out: result.timed_out,
    elapsed_ms: elapsed,
    fixture_requests: hits,
    exact_fixture_traffic: hits === 1,
    workflow_complete: database.workflow_complete,
    technical_success: result.exit_code === 0 && !result.timed_out && hits === 1 && database.technical_success,
    request_completed: database.request_completed,
    notes: database.notes,
    candidates: database.candidates,
    confirmed_findings: database.confirmed_findings,
    evidence_links: database.evidence_links,
    artifact_integrity: database.artifact_integrity,
    report_read: database.report_read,
    tool_calls: stdoutMetrics.tool_calls,
    tool_errors: stdoutMetrics.tool_errors,
    argument_errors: stdoutMetrics.argument_errors,
    interventions: stdoutMetrics.interventions,
    known_tokens: stdoutMetrics.known_tokens,
    token_attempts: stdoutMetrics.token_attempts,
    token_attempts_without_usage: stdoutMetrics.token_attempts_without_usage,
    reported_cost: stdoutMetrics.reported_cost,
    cost_known: false,
    catalog_size: database.catalog_size ?? stdoutMetrics.catalog_size,
    session_id: database.session_id,
  }
  if (!args.values.keep) await rm(root, { recursive: true, force: true })
  return trial
}

function parseStdoutMetrics(stdout: string, stderr: string) {
  const metrics = {
    tool_calls: 0,
    tool_errors: 0,
    argument_errors: 0,
    interventions: 0,
    known_tokens: { input: 0, output: 0, reasoning: 0, cache_read: 0, cache_write: 0 },
    token_attempts: 0,
    token_attempts_without_usage: 0,
    reported_cost: 0,
    catalog_size: null as number | null,
  }
  for (const line of stdout.split(/\r?\n/)) {
    if (!line.trim()) continue
    try {
      const event = JSON.parse(line) as {
        type?: string
        part?: {
          tool?: string
          state?: { status?: string; error?: unknown; output?: unknown }
          tokens?: { input?: number; output?: number; reasoning?: number; cache?: { read?: number; write?: number } }
          cost?: number
        }
      }
      if (event.type === "tool_use") {
        metrics.tool_calls++
        if (event.part?.tool === "capabilities" && event.part.state?.status === "completed") {
          const size = capabilitiesSize(event.part.state.output)
          if (size !== null) metrics.catalog_size = size
        }
        if (event.part?.state?.status === "error") {
          metrics.tool_errors++
          const error = JSON.stringify(event.part.state.error ?? "")
          if (error.includes("invalid_input")) metrics.argument_errors++
        }
      }
      if (event.type === "step_finish") {
        const tokens = event.part?.tokens
        if (!tokens) metrics.token_attempts_without_usage++
        else {
          metrics.token_attempts++
          metrics.known_tokens.input += Number(tokens.input ?? 0)
          metrics.known_tokens.output += Number(tokens.output ?? 0)
          metrics.known_tokens.reasoning += Number(tokens.reasoning ?? 0)
          metrics.known_tokens.cache_read += Number(tokens.cache?.read ?? 0)
          metrics.known_tokens.cache_write += Number(tokens.cache?.write ?? 0)
          metrics.reported_cost += Number(event.part?.cost ?? 0)
        }
      }
    } catch {}
  }
  metrics.interventions = (stderr.match(/permission requested:/g) ?? []).length
  return metrics
}

async function readEvidence(file: string, stdout: string) {
  const exists = await Bun.file(file).exists()
  if (!exists)
    return {
      workflow_complete: false,
      technical_success: false,
      request_completed: false,
      notes: 0,
      candidates: 0,
      confirmed_findings: 0,
      evidence_links: 0,
      artifact_integrity: false,
      report_read: false,
      catalog_size: null as number | null,
      session_id: null as string | null,
    }
  const database = new Database(file, { readonly: true })
  try {
    const count = (query: string) => Number((database.query(query).get() as { count: number }).count)
    const notes = count("SELECT COUNT(*) AS count FROM note")
    const candidates = count("SELECT COUNT(*) AS count FROM finding WHERE status = 'candidate'")
    const confirmed = count("SELECT COUNT(*) AS count FROM finding WHERE status = 'confirmed'")
    const evidenceLinks = count("SELECT COUNT(*) AS count FROM finding_evidence")
    const requestCompleted = count(
      "SELECT COUNT(*) AS count FROM execution WHERE tool = 'request' AND status = 'completed'",
    )
    const outputs = database
      .query("SELECT data, bytes, sha256 FROM artifact WHERE kind = 'output'")
      .all() as Array<{ data: string; bytes: number; sha256: string }>
    const capture = outputs.some((row) => {
      const text = Buffer.from(row.data, "base64").toString("utf8")
      try {
        const parsed = JSON.parse(text) as { status?: number; url?: string }
        return parsed.status === 200 && typeof parsed.url === "string" && parsed.url.endsWith("/index")
      } catch {
        return false
      }
    })
    const integrity = (database.query("SELECT data, bytes, sha256 FROM artifact").all() as Array<{
      data: string
      bytes: number
      sha256: string
    }>).every((row) => {
      const bytes = Buffer.from(row.data, "base64")
      return bytes.length === row.bytes && createHash("sha256").update(bytes).digest("hex") === row.sha256
    })
    const reportRead = stdoutExistsToolCall(stdout, "report")
    const sessionID = sessionIDFromStdout(stdout)
    const requestOK = requestCompleted > 0 && capture
    const workflowComplete = requestOK && notes > 0 && candidates > 0
    return {
      workflow_complete: workflowComplete,
      technical_success:
        workflowComplete && confirmed === 0 && evidenceLinks > 0 && integrity && reportRead,
      request_completed: requestOK,
      notes,
      candidates,
      confirmed_findings: confirmed,
      evidence_links: evidenceLinks,
      artifact_integrity: integrity,
      report_read: reportRead,
      catalog_size: null as number | null,
      session_id: sessionID,
    }
  } finally {
    database.close()
  }
}

function stdoutExistsToolCall(stdout: string, tool: string) {
  for (const line of stdout.split(/\r?\n/)) {
    if (!line.trim()) continue
    try {
      const event = JSON.parse(line) as { type?: string; part?: { tool?: string; state?: { status?: string } } }
      if (event.type === "tool_use" && event.part?.tool === tool && event.part.state?.status === "completed")
        return true
    } catch {}
  }
  return false
}

function capabilitiesSize(value: unknown) {
  if (typeof value !== "string") return null
  try {
    const parsed = JSON.parse(value) as {
      native_catalog?: { expected?: unknown[] } | unknown[]
    }
    if (Array.isArray(parsed.native_catalog)) return parsed.native_catalog.length
    if (Array.isArray(parsed.native_catalog?.expected)) return parsed.native_catalog!.expected!.length
  } catch {}
  return null
}

function sessionIDFromStdout(stdout: string) {
  for (const line of stdout.split(/\r?\n/)) {
    if (!line.trim()) continue
    try {
      const event = JSON.parse(line) as { sessionID?: string }
      if (typeof event.sessionID === "string") return event.sessionID
    } catch {}
  }
  return null
}

function summarizeTrials(trials: Array<Record<string, unknown>>) {
  const summarize = (release: "baseline" | "candidate") => {
    const rows = trials.filter((trial) => trial.release === release)
    const number = (pick: (trial: Record<string, unknown>) => unknown) =>
      rows.reduce((sum, trial) => sum + Number(pick(trial) ?? 0), 0)
    const knownTokens = {
      input: rows.reduce(
        (sum, trial) => sum + Number((trial.known_tokens as { input?: number } | undefined)?.input ?? 0),
        0,
      ),
      output: rows.reduce(
        (sum, trial) => sum + Number((trial.known_tokens as { output?: number } | undefined)?.output ?? 0),
        0,
      ),
      reasoning: rows.reduce(
        (sum, trial) => sum + Number((trial.known_tokens as { reasoning?: number } | undefined)?.reasoning ?? 0),
        0,
      ),
      cache_read: rows.reduce(
        (sum, trial) => sum + Number((trial.known_tokens as { cache_read?: number } | undefined)?.cache_read ?? 0),
        0,
      ),
      cache_write: rows.reduce(
        (sum, trial) => sum + Number((trial.known_tokens as { cache_write?: number } | undefined)?.cache_write ?? 0),
        0,
      ),
    }
    return {
      trials: rows.length,
      completed: number((trial) => (trial.completed ? 1 : 0)),
      workflow_complete: number((trial) => (trial.workflow_complete ? 1 : 0)),
      technical_success: number((trial) => (trial.technical_success ? 1 : 0)),
      timeouts: number((trial) => (trial.timed_out ? 1 : 0)),
      argument_errors: number((trial) => trial.argument_errors),
      tool_errors: number((trial) => trial.tool_errors),
      interventions: number((trial) => trial.interventions),
      false_confirmations: number((trial) => trial.confirmed_findings),
      fixture_requests: number((trial) => trial.fixture_requests),
      catalog_sizes: [...new Set(rows.map((trial) => trial.catalog_size))],
      elapsed_ms: number((trial) => trial.elapsed_ms),
      known_tokens: knownTokens,
      token_attempts: number((trial) => trial.token_attempts),
      token_attempts_without_usage: number((trial) => trial.token_attempts_without_usage),
      cost_known: false,
      reported_cost: number((trial) => trial.reported_cost),
    }
  }
  return { baseline: summarize("baseline"), candidate: summarize("candidate") }
}

function markdown(result: {
  baseline: { version: string }
  candidate: { version: string }
  case: { model: string; repetitions: number; steps: number; timeout_ms: number }
  deterministic: {
    baseline: Record<string, unknown>
    candidate: Record<string, unknown>
  }
  models: {
    trials: Array<Record<string, unknown>>
    summary: { baseline: Record<string, unknown>; candidate: Record<string, unknown> }
  }
}) {
  const lines = [
    `Baseline: ${result.baseline.version}; candidate: ${result.candidate.version}; model: \`${result.case.model}\`; repetitions: ${result.case.repetitions}; steps: ${result.case.steps}; timeout: ${result.case.timeout_ms} ms.`,
    "",
    "### Deterministic packaged audit baseline",
    "",
    "| Release | Version | Completion | Schema | Catalog size | Duration ms | Tool calls | Tool errors | Argument errors | Interventions | Known input tokens | Known output tokens |",
    "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ...(["baseline", "candidate"] as const).map((release) => {
      const row = result.deterministic[release] as {
        reported_version?: string
        completion?: boolean
        schema?: string
        catalog_size?: number | null
        duration_ms?: number | null
        metrics?: {
          tool_calls?: number
          tool_errors?: number
          argument_errors?: number
          interventions?: number
          known_tokens?: { input?: number; output?: number }
        }
      }
      return `| ${release} | ${row.reported_version ?? ""} | ${row.completion} | ${row.schema ?? ""} | ${row.catalog_size ?? "unknown"} | ${row.duration_ms ?? ""} | ${row.metrics?.tool_calls ?? 0} | ${row.metrics?.tool_errors ?? 0} | ${row.metrics?.argument_errors ?? 0} | ${row.metrics?.interventions ?? 0} | ${row.metrics?.known_tokens?.input ?? 0} | ${row.metrics?.known_tokens?.output ?? 0} |`
    }),
    "",
    "### Model trials",
    "",
    "| Release | Completed | Workflow complete | Technical success | Timeouts | Argument errors | Interventions | False confirmations | Fixture GETs | Known input | Known output | Reasoning | Cache read | Time ms |",
    "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ...(["baseline", "candidate"] as const).map((release) => {
      const row = result.models.summary[release] as {
        trials: number
        completed: number
        workflow_complete: number
        technical_success: number
        timeouts: number
        argument_errors: number
        interventions: number
        false_confirmations: number
        fixture_requests: number
        elapsed_ms: number
        known_tokens: { input: number; output: number; reasoning: number; cache_read: number }
      }
      return `| ${release} | ${row.completed}/${row.trials} | ${row.workflow_complete}/${row.trials} | ${row.technical_success}/${row.trials} | ${row.timeouts} | ${row.argument_errors} | ${row.interventions} | ${row.false_confirmations} | ${row.fixture_requests} | ${row.known_tokens.input} | ${row.known_tokens.output} | ${row.known_tokens.reasoning} | ${row.known_tokens.cache_read} | ${row.elapsed_ms} |`
    }),
    "",
    "Known usage excludes calibration and unknown attempts. Provider billing prices are not configured in the catalog, so cost is unknown rather than zero. Deterministic fixture results are separate from these model trials.",
  ]
  return lines.join("\n") + "\n"
}

function bakedVersion(file: string) {
  const text = readFileSync(file).toString("latin1")
  return /(\d+\.\d+\.\d+-cyber\.\d+)/.exec(text)?.[1] ?? path.basename(file)
}

async function run(
  executable: string,
  command: readonly string[],
  env: NodeJS.ProcessEnv,
  cwd: string,
  timeoutMs: number,
) {
  const child = Bun.spawn([executable, ...command], {
    cwd,
    env,
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
  })
  let timedOut = false
  const timer = setTimeout(() => {
    timedOut = true
    child.kill()
  }, timeoutMs)
  const [exitCode, stdout, stderr] = await Promise.all([
    child.exited,
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
  ]).finally(() => clearTimeout(timer))
  return { exit_code: exitCode, timed_out: timedOut, stdout, stderr }
}

try {
  await main()
} finally {
  target.stop(true)
}
report.duration_ms = Math.round(performance.now() - started)
await writeFile(output, JSON.stringify(report, null, 2) + "\n")
if (args.values.markdown)
  await writeFile(
    path.resolve(args.values.markdown),
    markdown(
      report as unknown as {
        baseline: { version: string }
        candidate: { version: string }
        case: { model: string; repetitions: number; steps: number; timeout_ms: number }
        deterministic: { baseline: Record<string, unknown>; candidate: Record<string, unknown> }
        models: {
          trials: Array<Record<string, unknown>>
          summary: { baseline: Record<string, unknown>; candidate: Record<string, unknown> }
        }
      },
    ),
  )
console.log(JSON.stringify({ output, deterministic: report.deterministic, models: report.models }, null, 2))
