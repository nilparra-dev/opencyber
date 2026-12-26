import { Database } from "bun:sqlite"
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { copyFile, cp, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import path from "node:path"
import { parseArgs } from "node:util"
import { cyberProfile } from "../src/fork-cyber-profile"

// Deterministic packaged-binary audit verification. The local protocol fixture supplies tool calls;
// it is not a model evaluation and never contacts a real target, profile or provider.

const args = parseArgs({
  args: process.argv.slice(2),
  strict: true,
  allowPositionals: true,
  options: {
    binary: { type: "string" },
    artifact: { type: "string" },
    version: { type: "string" },
    previous: { type: "string" },
    output: { type: "string" },
    keep: { type: "boolean", default: false },
    debug: { type: "boolean", default: false },
  },
})
let binary = args.positionals[0] ?? args.values.binary
if (!binary && !args.values.artifact)
  throw new Error(
    "Usage: bun script/fork-cyber-packaged-audit.ts [--artifact <release archive>] <packaged-opencyber-binary>",
  )

const debug = args.values.debug
const repoRoot = path.resolve(import.meta.dir, "../../..")
const root = await mkdtemp(path.join(tmpdir(), "opencyber-packaged-audit-"))
const started = performance.now()
const report = {
  format: "opencyber-packaged-audit-v1",
  binary: binary ? path.resolve(binary) : "",
  platform: process.platform,
  started_at: new Date().toISOString(),
  versions: {} as Record<string, string>,
  schema: {} as Record<string, number>,
  catalog: null as unknown,
  audits: {} as Record<string, unknown>,
  counts: null as unknown,
  schema_details: null as unknown,
  restart: null as unknown,
  interruption: null as unknown,
  export: null as unknown,
  restore: null as unknown,
  install: null as unknown,
  metrics: {
    runs: 0,
    tool_calls: 0,
    tool_errors: 0,
    argument_errors: 0,
    interventions: 0,
    known_tokens: { input: 0, output: 0, reasoning: 0, cache_read: 0, cache_write: 0 },
    token_attempts: 0,
    token_attempts_without_usage: 0,
    reported_cost: 0,
  },
  duration_ms: 0,
}

const metrics = report.metrics

type ChatMessage = { readonly role: string; readonly content: unknown }

function decodeChatRequest(input: unknown) {
  if (typeof input !== "object" || input === null) throw new Error("Fixture request is not an object")
  const messages = (input as { messages?: unknown }).messages
  if (!Array.isArray(messages)) throw new Error("Fixture request has no messages")
  return {
    messages: messages.map((message): ChatMessage => {
      if (typeof message !== "object" || message === null) throw new Error("Fixture message is not an object")
      const { role, content } = message as { role?: unknown; content?: unknown }
      if (typeof role !== "string") throw new Error("Fixture message has no role")
      return { role, content }
    }),
  }
}

type ToolStep = {
  readonly tool: string
  readonly waitForChild?: boolean
  readonly input: () => Record<string, unknown> | Promise<Record<string, unknown>>
}
type FixtureStep = ToolStep | { readonly text: string } | { readonly hang: true }

async function main() {
  const targetHits: Record<string, number> = {}
  const target = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const url = new URL(request.url)
      targetHits[url.pathname] = (targetHits[url.pathname] ?? 0) + 1
      if (url.pathname === "/complete") return new Response("synthetic complete response")
      if (url.pathname === "/large") return new Response("0123456789abcdefghijklmnopqrstuvwxyz")
      if (url.pathname === "/interrupt") return new Response("synthetic interruption response")
      return new Response("not found", { status: 404 })
    },
  })
  const base = target.url.origin

  try {
    if (args.values.artifact) {
      const clean = await verifyCleanInstall(args.values.artifact, args.values.version)
      binary = clean.binary
      const install: Record<string, unknown> = { clean }
      if (args.values.previous)
        install.upgrade = await verifyUpgrade(args.values.previous, args.values.artifact, args.values.version, base)
      report.install = install
      report.binary = path.resolve(binary)
    }
    const version = await run(binary, ["--version"], process.env, root)
    report.versions.binary = version.stdout.trim()
    report.versions.current = bakedVersion(binary)

    const profile = await createProfile(path.join(root, "profile"))
    const auditA = await runAuditA(profile, base)
    const auditB = await runAuditB(profile, base)
    report.versions.schema = String(readUserVersion(profile.evidenceDb))
    report.versions.opencodeDbSchema = String(readUserVersion(profile.sessionDb))
    report.schema = readSchema(profile.evidenceDb)
    report.catalog = summarizeCatalog(auditA.capabilities)
    report.audits = {
      audit_a: { session: auditA.session, owner: auditA.owner },
      audit_b: { session: auditB.session, owner: auditB.owner },
    }
    checkpoint(profile.evidenceDb)
    checkpoint(profile.sessionDb)
    const counts = readCounts(profile.evidenceDb, [auditA.owner, auditB.owner])
    report.counts = counts
    report.schema_details = {
      integrity: verifyArtifacts(profile.evidenceDb),
      incomplete_captures: incompleteCaptures(profile.evidenceDb),
    }
    // Restart on a copied profile and verify the same counts and exports.
    const restart = await verifyRestart(binary, profile, [auditA.owner, auditB.owner], counts, auditA.session)
    report.restart = restart

    // Export sessions and the writeup bundle, then restore an isolated copy and prove the original stays intact.
    const exported = await run(binary, ["session", "export", auditA.session, "--standalone", "--profile", "analysis"], profile.env, root)
    if (exported.exit_code !== 0) throw new Error(`Session export failed: ${exported.stderr}`)
    const parsedExport = JSON.parse(exported.stdout) as Record<string, unknown>
    const writeup = await findWriteup(profile.root)
    // SQLite may rewrite database layout when a read-write connection closes; intact means the same records.
    const exportedCounts = readCounts(profile.evidenceDb, [auditA.owner, auditB.owner])
    const exportIntact = JSON.stringify(exportedCounts) === JSON.stringify(counts)
    checkpoint(profile.evidenceDb)
    checkpoint(profile.sessionDb)
    const beforeRestoreHashes = {
      evidence: await sha256File(profile.evidenceDb),
      session: await sha256File(profile.sessionDb),
    }
    const restored = await verifyRestore(binary, profile, [auditA.owner, auditB.owner], counts, root, auditA.session)
    const finalHashes = {
      evidence: await sha256File(profile.evidenceDb),
      session: await sha256File(profile.sessionDb),
    }
    report.export = {
      session_export_bytes: Buffer.byteLength(exported.stdout),
      session_export_ok: typeof parsedExport === "object" && parsedExport !== null,
      writeup_files: writeup,
      original_unchanged: exportIntact,
    }
    report.restore = {
      ...restored,
      original_evidence_intact: beforeRestoreHashes.evidence === finalHashes.evidence,
      original_session_intact: beforeRestoreHashes.session === finalHashes.session,
    }
    const restoreReport = report.restore as {
      counts_match: boolean
      original_evidence_intact: boolean
      original_session_intact: boolean
    }
    if (!restoreReport.original_evidence_intact || !restoreReport.original_session_intact)
      throw new Error("Restoring an isolated copy changed the original profile databases")
    if (!writeup.includes("report.md") || !writeup.includes("report.html"))
      throw new Error(`Writeup bundle is incomplete: ${writeup.join(", ")}`)
    if (!restart.counts_match || !restart.archives_match || !restart.binary_reopened)
      throw new Error("Restart verification failed")
    if (!(report.restore as { counts_match: boolean }).counts_match) throw new Error("Restored copy verification failed")
    if (!(report.export as { original_unchanged: boolean }).original_unchanged)
      throw new Error("Session export changed the recorded evidence counts")

    report.interruption = await verifyInterruption(binary, base, targetHits)
    if (!(report.interruption as { resumed: boolean }).resumed) throw new Error("Interruption resume failed")
  } finally {
    target.stop(true)
  }
}

async function createProfile(profileRoot: string) {
  await mkdir(path.join(profileRoot, "tmp"), { recursive: true, mode: 0o700 })
  const env = {
    ...cyberProfile(profileRoot, process.env, "assessment"),
    OPENCODE_TEST_HOME: profileRoot,
    OPENCODE_DISABLE_AUTOUPDATE: "1",
    OPENCODE_MODELS_PATH: path.join(profileRoot, "models.json"),
    PWD: profileRoot,
  }
  const project = path.join(profileRoot, "project")
  await mkdir(project, { recursive: true })
  await Bun.write(path.join(profileRoot, "models.json"), "{}")
  const scope = {
    engagement: "packaged-audit-lab",
    authorized_by: "operator",
    authorization_ref: "synthetic-packaged-audit",
    scope: { domains: ["127.0.0.1"], cidrs: [], excluded: [] },
    rules_of_engagement: {
      no_dos: true,
      max_rps: 100,
      window: "synthetic packaged audit",
      contact: "operator",
    },
  }
  const scopePath = path.join(profileRoot, "config", "opencode", "cyber", "scope.jsonc")
  await mkdir(path.dirname(scopePath), { recursive: true })
  await writeFile(scopePath, JSON.stringify(scope))
  return {
    root: profileRoot,
    project,
    scopePath,
    env,
    evidenceDb: path.join(profileRoot, "data", "opencode", "opencyber", "evidence.sqlite"),
    sessionDb: path.join(profileRoot, "data", "opencode", "opencode.db"),
  }
}

type Profile = Awaited<ReturnType<typeof createProfile>>

async function writeConfig(profile: Profile, llmUrl: string, actions: readonly string[]) {
  const configPath = path.join(profile.root, "config", "opencode", "opencode.json")
  await mkdir(path.dirname(configPath), { recursive: true })
  await writeFile(
    configPath,
    JSON.stringify({
      update: "disable",
      share: "disabled",
      model: "fixture/fixture",
      providers: {
        fixture: {
          package: "@opencode/ai/providers/openai-compatible",
          settings: { baseURL: `${llmUrl}/v1`, apiKey: "fixture-only" },
          models: {
            fixture: {
              name: "Local protocol fixture",
              capabilities: { tools: true, input: ["text"], output: ["text"] },
              limit: { context: 100000, output: 2000 },
            },
          },
        },
      },
      agents: {
        build: {
          steps: 32,
          permissions: [
            { action: "*", resource: "*", effect: "deny" },
            ...[...new Set([...actions, "subagent"])].map((action) => ({
              action,
              resource: "*",
              effect: "allow",
            })),
          ],
        },
      },
    }),
  )
}

function startFixture(
  profile: Profile,
  parentSteps: FixtureStep[],
  childSteps: FixtureStep[],
  capture?: (value: unknown) => void,
  childDone?: Promise<void>,
  markChildDone?: () => void,
  onHang?: () => void,
) {
  let parentIndex = 0
  let childIndex = 0
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const body = decodeChatRequest(await request.json())
      if (debug) await writeFile(path.join(profile.root, "debug-llm.json"), JSON.stringify(body, null, 2))
      if (capture) {
        const capabilities = extractCapabilities(body.messages)
        if (capabilities !== undefined) capture(capabilities)
      }
      const child = isChildConversation(body.messages)
      if (!child && parentSteps[parentIndex] && "waitForChild" in parentSteps[parentIndex]! && childDone) await childDone
      const steps = child ? childSteps : parentSteps
      const index = child ? childIndex++ : parentIndex++
      const step = steps[index]
      if (step === undefined) return sse(textChunk(`step exceeded for ${child ? "child" : "parent"}: ${index}`))
      if ("hang" in step) {
        onHang?.()
        await new Promise<void>((resolve) => {
          if (request.signal.aborted) return resolve()
          request.signal.addEventListener("abort", () => resolve(), { once: true })
        })
        return new Response("", { status: 499 })
      }
      if ("text" in step) {
        if (child && index === childSteps.length - 1) markChildDone?.()
        return sse(textChunk(step.text))
      }
      return sse(toolChunk(step.tool, await step.input()))
    },
  })
  return server
}

async function runAuditA(profile: Profile, base: string) {
  let capabilities: unknown = null
  const prepareSteps: FixtureStep[] = [
    { tool: "capabilities", input: () => ({}) },
    { tool: "engagement", input: () => ({}) },
    {
      tool: "request",
      input: () => ({ url: `${base}/complete` }),
    },
    {
      tool: "notes",
      input: () => ({ append: "Synthetic observation for packaged audit A" }),
    },
    {
      tool: "findings",
      input: () => ({
        write: {
          id: "packaged-confirmed",
          revision: 0,
          title: "Synthetic packaged confirmed finding",
          status: "candidate",
          rationale: "Synthetic candidate awaiting validation and independent review",
          evidence: [latestOutput(profile, "request")],
        },
      }),
    },
    {
      tool: "findings",
      input: () => ({
        validate: {
          finding: "packaged-confirmed",
          revision: 1,
          validation: {
            asset: "127.0.0.1",
            method: "dynamic",
            identity: "synthetic peer identity",
            expected: "the peer request is denied",
            observed: "the owner marker is returned to the synthetic peer",
            impact: "a synthetic peer reads another account's item",
            controls: "the owner request succeeds and the anonymous request is denied",
            reproduction: "repeat the recorded synthetic request as the peer",
            remediation: "check object ownership before returning the item",
          },
        },
      }),
    },
    { text: "Synthetic candidate prepared." },
  ]
  const prepared = await runScenario(profile, "Audit A prepare", prepareSteps, [], (value) => {
    capabilities = value
  })
  capabilities = extractCapabilitiesFromOutput(prepared.stdout) ?? capabilities
  enableDelegation(profile.sessionDb, prepared.session)
  const steps: FixtureStep[] = [
    {
      tool: "subagent",
      input: () => ({
        agent: "cyber-critic",
        description: "Review synthetic packaged finding",
        prompt: "PACKAGED_CHILD_REVIEW review packaged-confirmed revision 1 and record support.",
      }),
    },
    {
      waitForChild: true,
      tool: "findings",
      input: () => ({
        write: {
          id: "packaged-confirmed",
          revision: 1,
          title: "Synthetic packaged confirmed finding",
          status: "confirmed",
          rationale: "Synthetic validation and independent critic review confirm the fixture",
          evidence: [latestOutput(profile, "request")],
        },
      }),
    },
    {
      tool: "findings",
      input: () => ({
        write: {
          id: "packaged-discarded",
          revision: 0,
          title: "Synthetic packaged discarded finding",
          status: "discarded",
          rationale: "Synthetic hypothesis refuted by the fixture",
          evidence: [],
        },
      }),
    },
    {
      tool: "report",
      input: () => ({
        format: "writeup",
        writeup: {
          title: "Synthetic packaged audit",
          target: "127.0.0.1",
          author: "fixture",
          render_pdf: false,
        },
      }),
    },
    { text: "Packaged audit A completed with recorded evidence." },
  ]
  const childSteps: FixtureStep[] = [
    {
      tool: "findings",
      input: () => ({
        review: {
          finding: "packaged-confirmed",
          revision: 1,
          verdict: "support",
          reasons: "Synthetic critic reproduced the claim from the recorded output",
          control: "The healthy control denied the synthetic peer identity",
        },
      }),
    },
    { text: "Synthetic review complete." },
  ]
  await runScenario(
    profile,
    "Audit A",
    steps,
    childSteps,
    undefined,
    prepared.session,
    "Continue Audit A fixture after enabling automatic delegation.",
  )
  return { session: prepared.session, owner: prepared.session, capabilities }
}

async function runAuditB(profile: Profile, base: string) {
  const steps: FixtureStep[] = [
    {
      tool: "request",
      input: () => ({ url: `${base}/large`, max_bytes: 16 }),
    },
    {
      tool: "notes",
      input: () => ({ append: "Synthetic observation for packaged audit B" }),
    },
    {
      tool: "findings",
      input: () => ({
        write: {
          id: "packaged-candidate",
          revision: 0,
          title: "Synthetic packaged candidate finding",
          status: "candidate",
          rationale: "Synthetic candidate from an incomplete capture",
          evidence: [],
        },
      }),
    },
    { text: "Packaged audit B completed with an incomplete capture." },
  ]
  return runScenario(profile, "Audit B", steps, [])
}

async function runScenario(
  profile: Profile,
  title: string,
  steps: FixtureStep[],
  childSteps: FixtureStep[],
  capture?: (value: unknown) => void,
  sessionID?: string,
  prompt = `Run ${title} fixture`,
  executable = binary,
) {
  let captured: unknown = null
  let resolveChild: () => void = () => {}
  const childDone = new Promise<void>((resolve) => {
    resolveChild = resolve
  })
  const server = startFixture(
    profile,
    steps,
    childSteps,
    capture
      ? (value) => {
          captured = value
          capture(value)
        }
      : undefined,
    childDone,
    resolveChild,
  )
  try {
    const actions = [...new Set(steps.flatMap((step) => ("tool" in step ? [step.tool] : [])))]
    await writeConfig(profile, server.url.href.replace(/\/$/, ""), actions)
    const execution = await run(
      executable,
      [
        "run",
        "--standalone",
        "--format",
        "json",
        "--model",
        "fixture/fixture",
        ...(sessionID ? ["--session", sessionID] : []),
        "--title",
        title,
        prompt,
      ],
      profile.env,
      profile.project,
      120000,
    )
    await writeFile(path.join(profile.root, `${title.replaceAll(" ", "-").toLowerCase()}.stdout.jsonl`), execution.stdout)
    await writeFile(path.join(profile.root, `${title.replaceAll(" ", "-").toLowerCase()}.stderr.txt`), execution.stderr)
    recordMetrics(execution.stdout, execution.stderr)
    if (execution.timed_out) throw new Error(`${title} timed out`)
    if (execution.exit_code !== 0) throw new Error(`${title} exited ${execution.exit_code}: ${execution.stderr}`)
    const session = sessionID ?? latestRootSession(profile.sessionDb)
    return {
      session,
      owner: session,
      capabilities: captured,
      stdout: execution.stdout,
      stderr: execution.stderr,
    }
  } finally {
    server.stop(true)
  }
}

function enableDelegation(sessionDb: string, sessionID: string) {
  const database = new Database(sessionDb)
  try {
    const updated = database
      .query("UPDATE session_v2 SET metadata = json_set(COALESCE(metadata, '{}'), '$.\"opencyber.delegation\"', 'automatic') WHERE id = ? RETURNING id")
      .get(sessionID)
    if (!updated) throw new Error(`Session ${sessionID} not found for delegation metadata`)
  } finally {
    database.close()
  }
}

async function verifyCleanInstall(artifact: string, expectedVersion: string | undefined) {
  const home = path.join(root, "clean-home")
  await mkdir(home, { recursive: true })
  const installed = await installRelease(home, undefined, path.resolve(artifact))
  if (expectedVersion && installed.baked !== expectedVersion) {
    throw new Error(`Clean install baked version ${installed.baked} does not match ${expectedVersion}`)
  }
  return {
    version: installed.version,
    baked: installed.baked,
    binary: installed.binary,
    display_ok: installed.version.includes("(Cyber)"),
  }
}

async function verifyUpgrade(previousVersion: string, artifact: string, expectedVersion: string | undefined, base: string) {
  const home = path.join(root, "upgrade-home")
  await mkdir(home, { recursive: true })
  const previous = await installRelease(home, previousVersion)
  const profile = await createProfile(path.join(root, "upgrade-profile"))
  const seedSteps: FixtureStep[] = [
    { tool: "request", input: () => ({ url: `${base}/complete` }) },
    { tool: "notes", input: () => ({ append: "Synthetic observation from the previous release" }) },
    {
      tool: "findings",
      input: () => ({
        write: {
          id: "upgrade-candidate",
          revision: 0,
          title: "Synthetic upgrade candidate",
          status: "candidate",
          rationale: "Synthetic candidate recorded before the upgrade",
          evidence: [latestOutput(profile, "request")],
        },
      }),
    },
    { text: "Previous release seed completed." },
  ]
  const seeded = await runScenario(profile, "Upgrade seed", seedSteps, [], undefined, undefined, undefined, previous.binary)
  checkpoint(profile.evidenceDb)
  checkpoint(profile.sessionDb)
  const previousSchema = readUserVersion(profile.evidenceDb)
  const previousCounts = readCounts(profile.evidenceDb, [seeded.owner])
  const backup = path.join(root, "previous-original.sqlite")
  await cp(profile.evidenceDb, backup)
  const backupHash = await sha256File(backup)

  const upgraded = await installRelease(home, undefined, path.resolve(artifact))
  if (expectedVersion && upgraded.baked !== expectedVersion) {
    throw new Error(`Upgraded install baked version ${upgraded.baked} does not match ${expectedVersion}`)
  }
  const resumeSteps: FixtureStep[] = [
    { tool: "notes", input: () => ({ append: "Synthetic observation after the upgrade" }) },
    { text: "Upgraded release resumed the previous audit." },
  ]
  const resumed = await runScenario(
    profile,
    "Upgrade resume",
    resumeSteps,
    [],
    undefined,
    seeded.session,
    "Resume the previous audit after upgrade.",
    upgraded.binary,
  )
  checkpoint(profile.evidenceDb)
  checkpoint(profile.sessionDb)
  const currentSchema = readUserVersion(profile.evidenceDb)
  const currentCounts = readCounts(profile.evidenceDb, [seeded.owner]) as Record<
    string,
    { notes: number; findings: number; findings_by_status: Record<string, number> }
  >
  const exported = await run(
    upgraded.binary,
    ["session", "export", seeded.session, "--standalone", "--profile", "analysis"],
    profile.env,
    profile.project,
  )
  const before = previousCounts[seeded.owner] as { notes: number; findings: number; findings_by_status: Record<string, number> }
  const after = currentCounts[seeded.owner]!
  return {
    previous_version: previous.version,
    previous_baked: previous.baked,
    current_version: upgraded.version,
    current_baked: upgraded.baked,
    previous_schema: previousSchema,
    current_schema: currentSchema,
    schema_advanced: currentSchema >= previousSchema,
    data_preserved:
      after.notes === before.notes + 1 &&
      after.findings === before.findings &&
      after.findings_by_status.candidate === 1,
    backup_intact: backupHash === (await sha256File(backup)),
    export_ok: exported.exit_code === 0 && resumed.session === seeded.session,
  }
}

async function installRelease(home: string, version?: string, artifact?: string) {
  const env: Record<string, string | undefined> = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    OPENCYBER_VERSION: artifact ? "" : (version ?? ""),
    OPENCYBER_ZIP: "",
    OPENCYBER_TARBALL: "",
  }
  if (artifact) {
    if (process.platform === "win32") env.OPENCYBER_ZIP = artifact
    else env.OPENCYBER_TARBALL = artifact
  }
  const installer = path.join(repoRoot, "script", process.platform === "win32" ? "fork-install.ps1" : "fork-install.sh")
  const command =
    process.platform === "win32"
      ? ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", installer]
      : ["bash", installer]
  const result = await run(command[0]!, command.slice(1), env, repoRoot, 300000)
  if (result.exit_code !== 0 || result.timed_out)
    throw new Error(`Installer failed (${result.exit_code}): ${result.stderr || result.stdout}`)
  const installed = path.join(home, ".opencyber", "bin", process.platform === "win32" ? "opencyber.exe" : "opencyber")
  if (!(await Bun.file(installed).exists())) throw new Error(`Installer did not create ${installed}`)
  const versionResult = await run(installed, ["--version"], env, home, 30000)
  if (versionResult.exit_code !== 0) throw new Error(`Installed binary failed --version: ${versionResult.stderr}`)
  return { binary: installed, version: versionResult.stdout.trim(), baked: bakedVersion(installed) }
}

async function verifyInterruption(binaryPath: string, base: string, targetHits: Record<string, number>) {
  const profile = await createProfile(path.join(root, "interrupt-profile"))
  let hangReady: () => void = () => {}
  const hanging = new Promise<void>((resolve) => {
    hangReady = resolve
  })
  const steps: FixtureStep[] = [
    { tool: "request", input: () => ({ url: `${base}/interrupt` }) },
    { hang: true },
  ]
  const server = startFixture(profile, steps, [], undefined, undefined, undefined, hangReady)
  let interrupted = false
  let session = ""
  let noteCount = 0
  let requestCount = 0
  let resumed = false
  try {
    await writeConfig(profile, server.url.href.replace(/\/$/, ""), ["request"])
    const child = Bun.spawn(
      [
        binaryPath,
        "run",
        "--standalone",
        "--format",
        "json",
        "--model",
        "fixture/fixture",
        "--title",
        "Interrupted audit",
        "Run interrupted fixture",
      ],
      {
        cwd: profile.project,
        env: profile.env,
        stdin: "ignore",
        stdout: "pipe",
        stderr: "pipe",
      },
    )
    const ready = await Promise.race([
      hanging.then(() => true),
      Bun.sleep(60000).then(() => false),
    ])
    if (!ready) throw new Error("Interrupted audit never reached the hanging step")
    child.kill()
    await Promise.all([child.exited, new Response(child.stdout).text(), new Response(child.stderr).text()])
    interrupted = true
  } finally {
    server.stop(true)
  }
  session = latestRootSession(profile.sessionDb)
  const beforeCounts = readCounts(profile.evidenceDb, [session]) as Record<string, { notes: number; executions: number }>
  noteCount = beforeCounts[session]!.notes
  requestCount = countToolExecutions(profile.evidenceDb, session, "request")
  const hitsAfterInterrupt = targetHits["/interrupt"] ?? 0

  let resumeServer: ReturnType<typeof Bun.serve> | undefined
  try {
    const resumeProfile = profile
    let resolveChild: () => void = () => {}
    const childDone = new Promise<void>((resolve) => {
      resolveChild = resolve
    })
    resumeServer = startFixture(
      resumeProfile,
      [
        { tool: "notes", input: () => ({ append: "Synthetic observation after interruption" }) },
        { text: "Interrupted audit resumed." },
      ],
      [],
      undefined,
      childDone,
      resolveChild,
    )
    await writeConfig(resumeProfile, resumeServer.url.href.replace(/\/$/, ""), ["notes"])
    const resumedRun = await run(
      binaryPath,
      [
        "run",
        "--standalone",
        "--format",
        "json",
        "--model",
        "fixture/fixture",
        "--session",
        session,
        "Resume interrupted fixture",
      ],
      profile.env,
      profile.project,
      60000,
    )
    const afterCounts = readCounts(profile.evidenceDb, [session]) as Record<string, { notes: number }>
    const exportResult = await run(
      binaryPath,
      ["session", "export", session, "--standalone", "--profile", "analysis"],
      profile.env,
      profile.project,
      60000,
    )
    resumed =
      resumedRun.exit_code === 0 &&
      afterCounts[session]!.notes === noteCount + 1 &&
      countToolExecutions(profile.evidenceDb, session, "request") === requestCount &&
      (targetHits["/interrupt"] ?? 0) === hitsAfterInterrupt &&
      exportResult.exit_code === 0
  } finally {
    resumeServer?.stop(true)
  }
  return {
    interrupted,
    session,
    request_executions: requestCount,
    notes_before_resume: noteCount,
    target_hits: targetHits["/interrupt"] ?? 0,
    resumed,
  }
}

function countToolExecutions(file: string, owner: string, tool: string) {
  return withReadRetry(
    file,
    (database) =>
      Number(
        (
          database
            .query("SELECT COUNT(*) AS count FROM execution WHERE owner = ? AND tool = ? AND status = 'completed'")
            .get(owner, tool) as { count: number }
        ).count,
      ),
  )
}

function recordMetrics(stdout: string, stderr: string) {
  metrics.runs++
  for (const line of stdout.split(/\r?\n/)) {
    if (!line.trim()) continue
    try {
      const event = JSON.parse(line) as {
        type?: string
        part?: {
          tool?: string
          state?: { status?: string; error?: unknown }
          tokens?: { input?: number; output?: number; reasoning?: number; cache?: { read?: number; write?: number } }
          cost?: number
        }
      }
      if (event.type === "tool_use") {
        metrics.tool_calls++
        if (event.part?.state?.status === "error") {
          metrics.tool_errors++
          const error = JSON.stringify(event.part.state.error ?? "")
          if (error.includes('"category":"invalid_input"') || error.includes("invalid_input")) metrics.argument_errors++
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
  metrics.interventions += (stderr.match(/permission requested:/g) ?? []).length
}

async function verifyRestart(
  binaryPath: string,
  profile: Profile,
  owners: readonly string[],
  counts: unknown,
  sessionID: string,
) {
  const directory = path.join(root, "restart-copy")
  const copy = await createProfile(directory)
  await copyProfileFiles(profile, copy)
  const copiedCounts = readCounts(copy.evidenceDb, owners)
  const archives = owners.map((owner) => archiveCounts(copy.evidenceDb, owner))
  const expected = owners.map((owner) => archiveCounts(profile.evidenceDb, owner))
  const env = profileEnv(directory)
  const exported = await run(binaryPath, ["session", "export", sessionID, "--standalone", "--profile", "analysis"], env, path.join(directory, "project"))
  return {
    reopened: true,
    binary_reopened: exported.exit_code === 0,
    counts_match: JSON.stringify(copiedCounts) === JSON.stringify(counts),
    archives_match: JSON.stringify(archives) === JSON.stringify(expected),
    archives,
  }
}

async function verifyRestore(
  binaryPath: string,
  profile: Profile,
  owners: readonly string[],
  counts: unknown,
  parent: string,
  sessionID: string,
) {
  const directory = path.join(parent, "restored-profile")
  const restoredProfile = await createProfile(directory)
  await copyProfileFiles(profile, restoredProfile)
  const copiedCounts = readCounts(restoredProfile.evidenceDb, owners)
  const env = profileEnv(directory)
  const exportResult = await run(
    binaryPath,
    ["session", "export", sessionID, "--standalone", "--profile", "analysis"],
    env,
    path.join(directory, "project"),
  )
  if (exportResult.exit_code !== 0) throw new Error(`Restored export failed: ${exportResult.stderr}`)
  return {
    counts_match: JSON.stringify(copiedCounts) === JSON.stringify(counts),
    export_ok: true,
  }
}

async function copyProfileFiles(source: Profile, target: Profile) {
  await cp(path.join(source.root, "config"), path.join(target.root, "config"), { recursive: true })
  await mkdir(path.dirname(target.evidenceDb), { recursive: true })
  await mkdir(path.dirname(target.sessionDb), { recursive: true })
  await copyFile(source.evidenceDb, target.evidenceDb)
  await copyFile(source.sessionDb, target.sessionDb)
}

function profileEnv(root: string) {
  return {
    ...cyberProfile(root, process.env, "assessment"),
    OPENCODE_TEST_HOME: root,
    OPENCODE_DISABLE_AUTOUPDATE: "1",
    OPENCODE_MODELS_PATH: path.join(root, "models.json"),
    PWD: path.join(root, "project"),
  }
}

function checkpoint(file: string) {
  const database = new Database(file)
  try {
    database.exec("PRAGMA wal_checkpoint(TRUNCATE)")
  } finally {
    database.close()
  }
}

async function findWriteup(root: string) {
  const files: string[] = []
  for await (const entry of new Bun.Glob("data/opencode/opencyber/workspaces/**/report.*").scan({ cwd: root })) files.push(entry)
  for await (const entry of new Bun.Glob("data/opencode/opencyber/**/report.md").scan({ cwd: root })) files.push(entry)
  return [...new Set(files)].map((file) => path.basename(file))
}

function withReadRetry<T>(file: string, read: (database: Database) => T): T {
  for (let attempt = 0; ; attempt++) {
    try {
      const database = new Database(file, { readonly: true })
      try {
        return read(database)
      } finally {
        database.close()
      }
    } catch (error) {
      if (attempt < 2 && (error as { code?: string }).code === "SQLITE_IOERR_TRUNCATE") {
        Bun.sleepSync(1500)
        continue
      }
      throw error
    }
  }
}

function readCounts(file: string, owners: readonly string[]) {
  return withReadRetry(file, (database) => {
    const result: Record<string, unknown> = {}
    for (const owner of owners) {
      const count = (table: string) =>
        Number((database.query(`SELECT COUNT(*) AS count FROM ${table} WHERE owner = ?`).get(owner) as { count: number } | null)?.count ?? 0)
      const byStatus = Object.fromEntries(
        (database.query("SELECT status, COUNT(*) AS count FROM finding WHERE owner = ? GROUP BY status").all(owner) as Array<{ status: string; count: number }>).map((row) => [row.status, Number(row.count)]),
      )
      result[owner] = {
        executions: count("execution"),
        artifacts: count("artifact"),
        notes: count("note"),
        findings: count("finding"),
        findings_by_status: {
          confirmed: byStatus.confirmed ?? 0,
          candidate: byStatus.candidate ?? 0,
          discarded: byStatus.discarded ?? 0,
          imported: 0,
        },
        validations: count("finding_validation"),
        reviews: count("finding_review"),
        evidence_links: count("finding_evidence"),
        decisions: count("cyber_decision"),
        approvals: count("engagement_approval"),
        incomplete_captures: incompleteCaptures(file, owner),
      }
    }
    return result
  })
}

function archiveCounts(file: string, owner: string) {
  return withReadRetry(file, (database) => {
    const count = (table: string) =>
      Number((database.query(`SELECT COUNT(*) AS count FROM ${table} WHERE owner = ?`).get(owner) as { count: number } | null)?.count ?? 0)
    return { owner, findings: count("finding"), artifacts: count("artifact"), notes: count("note") }
  })
}

function incompleteCaptures(file: string, owner?: string) {
  const database = new Database(file, { readonly: true })
  try {
    const rows = database
      .query("SELECT owner, data FROM artifact WHERE kind = 'output'" + (owner ? " AND owner = ?" : ""))
      .all(...(owner ? [owner] : [])) as Array<{ owner: string; data: string }>
    const result = new Map<string, number>()
    for (const row of rows) {
      const text = Buffer.from(String(row.data), "base64").toString("utf8")
      try {
        const decoded = JSON.parse(text) as { capture_truncated?: unknown; response_complete?: unknown }
        if (decoded.capture_truncated === true || decoded.response_complete === false) {
          result.set(row.owner, (result.get(row.owner) ?? 0) + 1)
        }
      } catch {}
    }
    if (owner) return result.get(owner) ?? 0
    return Object.fromEntries(result)
  } finally {
    database.close()
  }
}

function verifyArtifacts(file: string) {
  const database = new Database(file, { readonly: true })
  try {
    const rows = database.query("SELECT sha256, bytes, data FROM artifact").all() as Array<{ sha256: string; bytes: number; data: string }>
    return rows.every((row) => {
      const bytes = Buffer.from(row.data, "base64")
      return bytes.length === row.bytes && createHash("sha256").update(bytes).digest("hex") === row.sha256
    })
  } finally {
    database.close()
  }
}

function readSchema(file: string) {
  const database = new Database(file, { readonly: true })
  try {
    const tables = database
      .query("SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
      .all() as Array<{ name: string; sql: string }>
    let columns = 0
    let definitionBytes = 0
    for (const table of tables) {
      columns += (database.query(`PRAGMA table_info("${table.name.replaceAll('"', '""')}")`).all() as unknown[]).length
      definitionBytes += Buffer.byteLength(table.sql ?? "")
    }
    return { table_count: tables.length, column_count: columns, definition_bytes: definitionBytes }
  } finally {
    database.close()
  }
}

function readUserVersion(file: string) {
  return withReadRetry(file, (database) =>
    Number((database.query("PRAGMA user_version").get() as { user_version: number }).user_version),
  )
}

function latestRootSession(file: string) {
  return withReadRetry(file, (database) => {
    const row = database
      .query("SELECT id FROM session_v2 WHERE parent_id IS NULL ORDER BY time_created DESC, id DESC LIMIT 1")
      .get() as { id: string } | null
    if (!row) throw new Error("No root session recorded")
    return row.id
  })
}

function latestOutput(profile: Profile, tool: string) {
  return withReadRetry(profile.evidenceDb, (database) => {
    const row = database
      .query(
        "SELECT a.id FROM artifact a JOIN execution e ON e.id = a.execution AND e.owner = a.owner WHERE a.kind = 'output' AND e.tool = ? AND e.status = 'completed' ORDER BY e.started_at DESC, a.id DESC LIMIT 1",
      )
      .get(tool) as { id: string } | null
    if (!row) throw new Error(`No completed ${tool} output artifact`)
    return row.id
  })
}

function isChildConversation(messages: readonly ChatMessage[]) {
  return messages.some(
    (message) => message.role === "user" && JSON.stringify(message.content ?? "").includes("PACKAGED_CHILD_REVIEW"),
  )
}

function extractCapabilitiesFromOutput(stdout: string) {
  for (const line of stdout.split(/\r?\n/)) {
    if (!line.trim()) continue
    try {
      const event = JSON.parse(line) as {
        type?: string
        part?: { tool?: string; state?: { output?: unknown } }
      }
      if (event.type !== "tool_use" || event.part?.tool !== "capabilities") continue
      const output = event.part.state?.output
      if (typeof output !== "string" || !output.startsWith("{")) continue
      const parsed = JSON.parse(output) as Record<string, unknown>
      if (typeof parsed === "object" && parsed !== null) return parsed
    } catch {}
  }
  return undefined
}

function summarizeCatalog(capabilities: unknown) {
  if (typeof capabilities !== "object" || capabilities === null) return null
  const value = capabilities as {
    mode?: unknown
    native_catalog?: unknown
    current?: { role?: unknown; tools?: Array<{ name?: unknown }>; execute?: unknown }
    roles?: Array<{ role?: unknown; permitted_count?: unknown; prohibited?: unknown }>
  }
  const expected =
    typeof value.native_catalog === "object" &&
    value.native_catalog !== null &&
    Array.isArray((value.native_catalog as { expected?: unknown }).expected)
      ? (value.native_catalog as { expected: unknown[] }).expected.length
      : null
  return {
    mode: value.mode,
    native_catalog: value.native_catalog ?? null,
    size: expected,
    current: {
      role: value.current?.role,
      tools: value.current?.tools?.map((tool) => tool.name),
      execute: value.current?.execute,
    },
    roles: value.roles?.map((role) => ({
      role: role.role,
      permitted_count: role.permitted_count,
      prohibited_count: Array.isArray(role.prohibited) ? role.prohibited.length : null,
    })),
  }
}

function extractCapabilities(messages: readonly ChatMessage[]) {
  for (const message of messages) {
    if (typeof message.content !== "string") continue
    const text = message.content
    if (!text.includes("native_catalog") || !text.includes("decision_catalog")) continue
    try {
      const parsed = JSON.parse(text) as Record<string, unknown>
      if (typeof parsed === "object" && parsed !== null) return parsed
    } catch {}
  }
  return undefined
}

const toolChunk = (name: string, input: Record<string, unknown>) => {
  const chunks = [
    {
      id: `fixture_${crypto.randomUUID()}`,
      choices: [
        {
          index: 0,
          delta: {
            role: "assistant",
            tool_calls: [
              {
                index: 0,
                id: `call_${crypto.randomUUID()}`,
                type: "function",
                function: { name, arguments: JSON.stringify(input) },
              },
            ],
          },
          finish_reason: null,
        },
      ],
    },
    { choices: [{ index: 0, delta: {}, finish_reason: "tool_calls" }] },
    { choices: [], usage: { prompt_tokens: 10, completion_tokens: 10, total_tokens: 20 } },
  ]
  return chunks
}

const textChunk = (text: string) => {
  const chunks = [
    {
      id: `fixture_${crypto.randomUUID()}`,
      choices: [{ index: 0, delta: { role: "assistant", content: text }, finish_reason: "stop" }],
    },
    { choices: [{ index: 0, delta: {}, finish_reason: "stop" }] },
    { choices: [], usage: { prompt_tokens: 10, completion_tokens: 10, total_tokens: 20 } },
  ]
  return chunks
}

const sse = (chunks: unknown[]) =>
  new Response(chunks.map((chunk) => `data: ${JSON.stringify(chunk)}\n\n`).join("") + "data: [DONE]\n\n", {
    headers: { "content-type": "text/event-stream" },
  })

async function run(
  executable: string,
  command: readonly string[],
  env: NodeJS.ProcessEnv,
  cwd: string,
  timeoutMs = 60000,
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

function bakedVersion(file: string) {
  const bytes = readFileSync(file)
  const match = /(\d+\.\d+\.\d+-cyber\.\d+)/.exec(bytes.toString("latin1"))
  return match?.[1] ?? "unknown"
}

async function sha256File(file: string) {
  return createHash("sha256").update(await readFile(file)).digest("hex")
}

await main()
report.duration_ms = Math.round(performance.now() - started)
if (args.values.output) await writeFile(args.values.output, JSON.stringify(report, null, 2) + "\n")
console.log(JSON.stringify(report, null, 2))
if (!args.values.keep) await rm(root, { recursive: true, force: true })
