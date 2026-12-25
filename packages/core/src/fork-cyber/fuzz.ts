export * as ForkCyberFuzz from "./fuzz.js"

import { DomUtils, parseDocument } from "htmlparser2"
import { Effect, Option, Schema } from "effect"
import { createHash } from "node:crypto"
import { ForkCyberDiagnostics } from "./diagnostics.js"
import { ForkCyberFuzzProfiles } from "./fuzz-profiles.js"
import { ForkCyberHttp } from "./http.js"
import { ForkCyberKali } from "./kali.js"
import type { ForkCyberRuntime } from "./runtime.js"
import { ForkCyberRoles } from "./roles.js"
import { ForkCyberScope } from "./scope.js"
import { ForkCyberStore } from "./store.js"

// A3 executor adapters (coverage-runtime.md sections 4.6 and 6). The model selects an operator profile; the
// executor builds a fixed engine argv, runs it in Kali, parses the recorded report and returns an oracle plus
// evidence. An engine observation is never a confirmed finding, and an offline import has no oracle at all.

export const MAX_OBSERVATIONS = 500
export const MAX_BYTES = 2 * 1024 * 1024
export const FORMAT = "opencyber-fuzz-v1" as const

const NullableString = Schema.NullOr(Schema.String)

export const ParseError = Schema.Struct({ line: Schema.Number, message: Schema.String })
export type ParseError = typeof ParseError.Type

export const Observation = Schema.Struct({
  source: Schema.String,
  method: NullableString,
  path: NullableString,
  url: NullableString,
  check: NullableString,
  checks: Schema.Array(Schema.String),
  status: Schema.NullOr(Schema.Number),
  severity: NullableString,
  template: NullableString,
  template_set: NullableString,
  matched_at: NullableString,
  matcher: NullableString,
  request_sha256: NullableString,
  response_sha256: NullableString,
  evidence: NullableString,
})
export type Observation = typeof Observation.Type

export const Reports = Schema.Struct({ engine: Schema.String, result: Schema.String })
export const Sequence = Schema.Struct({
  observation_evidence: Schema.String,
  observation_oracle: ForkCyberFuzzProfiles.Oracle,
  observation_profile: NullableString,
  confirmation_evidence: Schema.String,
  confirmation_status: Schema.Number,
  confirmation_marker: Schema.Boolean,
  confirmation_url: Schema.String,
})

export const Summary = Schema.Struct({
  format: Schema.Literal(FORMAT),
  action: Schema.Literals(["profile", "import", "sequence"]),
  profile: Schema.NullOr(ForkCyberFuzzProfiles.Profile),
  engine: Schema.String,
  version: NullableString,
  profile_sha256: NullableString,
  target: NullableString,
  observations: Schema.Array(Observation),
  oracle: ForkCyberFuzzProfiles.Oracle,
  reason: Schema.String,
  parse_errors: Schema.Array(ParseError),
  limitations: Schema.Array(Schema.String),
  command: Schema.optional(Schema.Array(Schema.String)),
  engine_exit_code: Schema.optional(Schema.Number),
  reports: Schema.optional(Reports),
  engine_execution: Schema.optional(Schema.String),
  obligation: Schema.optional(NullableString),
  sequence: Schema.optional(Sequence),
})
export type Summary = typeof Summary.Type

export type Result = Summary & {
  execution: string
  evidence: readonly string[]
  completion_evidence: readonly string[]
}

export type Actor = { owner: string; session: string; agent: string }
export type Assessment = Actor & { manifest: ForkCyberScope.Manifest }
export type Store = Effect.Success<ReturnType<typeof ForkCyberStore.open>>

export type ProfileInput = { profile: string; target: string; artifact?: string; obligation?: string }
export type ImportInput = { source: "zap" | "burp" | "restler"; artifact: string; obligation?: string }
export type Confirmation = {
  url: string
  method?: "GET"
  marker: string
  headers?: Record<string, string>
}
export type SequenceInput = {
  action: "sequence"
  profile?: string
  observation?: string
  confirmation: Confirmation
  obligation?: string
}

const EngineReport = Schema.Struct({
  engine: Schema.String,
  declared_version: Schema.String,
  version: Schema.NullOr(Schema.String),
  template_set: Schema.NullOr(Schema.String),
  argv: Schema.Array(Schema.String),
  exit_code: Schema.NullOr(Schema.Number),
  started_at: Schema.Number,
  finished_at: Schema.NullOr(Schema.Number),
  error: Schema.optional(Schema.String),
})

const NucleiLine = Schema.Struct({
  "template-id": Schema.String,
  info: Schema.Struct({
    name: Schema.optional(Schema.String),
    severity: Schema.optional(Schema.String),
    tags: Schema.optional(Schema.Union([Schema.String, Schema.Array(Schema.String)])),
  }),
  type: Schema.optional(Schema.String),
  host: Schema.optional(Schema.String),
  "matched-at": Schema.optional(Schema.String),
  url: Schema.optional(Schema.String),
  "matcher-name": Schema.optional(Schema.String),
  request: Schema.optional(Schema.String),
  response: Schema.optional(Schema.String),
  timestamp: Schema.optional(Schema.String),
})

export type Parsed = {
  observations: Observation[]
  parse_errors: ParseError[]
  counts?: { tests: number; failures: number; errors: number; skipped: number }
}

function digest(value: string | Uint8Array) {
  return createHash("sha256").update(value).digest("hex")
}

function display(value: URL) {
  return value.pathname === "/" ? value.origin : value.origin + value.pathname
}

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : String(error)
}

function observation(input: Partial<Omit<Observation, "source">> & { source: string }): Observation {
  return {
    source: input.source,
    method: input.method ?? null,
    path: input.path ?? null,
    url: input.url ?? null,
    check: input.check ?? null,
    checks: input.checks ?? [],
    status: input.status ?? null,
    severity: input.severity ?? null,
    template: input.template ?? null,
    template_set: input.template_set ?? null,
    matched_at: input.matched_at ?? null,
    matcher: input.matcher ?? null,
    request_sha256: input.request_sha256 ?? null,
    response_sha256: input.response_sha256 ?? null,
    evidence: input.evidence ?? null,
  }
}

function pathOf(value: string | null | undefined) {
  if (!value) return null
  const raw = value.trim()
  if (raw === "") return null
  if (URL.canParse(raw)) return new URL(raw).pathname
  const without = raw.split("?")[0]!.split("#")[0]!
  return without === "" ? null : without
}

function originPath(value: string | null | undefined) {
  if (!value) return null
  if (!URL.canParse(value)) return pathOf(value)
  return display(new URL(value))
}

function cleanPayload(lines: readonly string[]) {
  return lines
    .map((line) => line.replace(/^`+|`+$/g, "").trim())
    .filter((line) => line !== "")
    .join("\n")
}

export function parseSchemathesis(xml: string): Parsed {
  const document = parseDocument(xml, { xmlMode: true })
  const suites = DomUtils.getElementsByTagName("testsuite", document)
  if (suites.length === 0) throw new Error("JUnit report has no testsuite element")
  const observations: Observation[] = []
  const parseErrors: ParseError[] = []
  const counts = { tests: 0, failures: 0, errors: 0, skipped: 0 }
  for (const testcase of DomUtils.getElementsByTagName("testcase", document)) {
    counts.tests += 1
    const name = testcase.attribs.name ?? ""
    if (DomUtils.getElementsByTagName("skipped", testcase).length > 0) {
      counts.skipped += 1
      continue
    }
    const error = DomUtils.getElementsByTagName("error", testcase)[0]
    if (error) {
      counts.errors += 1
      // The engine's error text can contain request data. Keep the summary free of it; the raw JUnit artifact
      // remains available through the reports field.
      parseErrors.push({ line: 0, message: "JUnit engine error in a testcase" })
      continue
    }
    const failure = DomUtils.getElementsByTagName("failure", testcase)[0]
    if (!failure) continue
    counts.failures += 1
    const message = ((failure.attribs.message ?? "") + "\n" + DomUtils.textContent(failure)).trim()
    const lines = message.split(/\r?\n/).map((line) => line.trim())
    const heading = /^(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE)\s+(\S+)$/.exec(name)
    const fallback = /\b(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE)\s+(\/\S*)/.exec(message)
    const method = heading?.[1] ?? fallback?.[1] ?? null
    const path = pathOf(heading?.[2] ?? fallback?.[2])
    const checks = lines
      .filter((line) => line.startsWith("- "))
      .map((line) => line.slice(2).trim())
      .filter((line) => line !== "")
    const statusIndex = lines.findIndex((line) => /^\[\d{3}\]/.test(line))
    const status = statusIndex === -1 ? null : Number(lines[statusIndex]!.slice(1, 4))
    const reproduceIndex = lines.findIndex((line) => /^reproduce with:/i.test(line))
    const response = cleanPayload(statusIndex >= 0 && reproduceIndex > statusIndex ? lines.slice(statusIndex + 1, reproduceIndex) : [])
    const request = cleanPayload(reproduceIndex >= 0 ? lines.slice(reproduceIndex + 1) : [])
    observations.push(
      observation({
        source: "schemathesis",
        method,
        path,
        check: checks[0] ?? null,
        checks,
        status,
        request_sha256: request === "" ? null : digest(request),
        response_sha256: response === "" ? null : digest(response),
      }),
    )
  }
  return { observations, parse_errors: parseErrors, counts }
}

export function parseNuclei(text: string, templateSet: string | null = null): Parsed {
  const lines = text.split(/\r?\n/).filter((line) => line.trim() !== "")
  const observations: Observation[] = []
  const parseErrors: ParseError[] = []
  for (const [index, line] of lines.entries()) {
    const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(NucleiLine))(line)
    if (Option.isNone(decoded)) {
      parseErrors.push({ line: index + 1, message: "Malformed Nuclei JSONL line" })
      continue
    }
    const item = decoded.value
    const matched = item["matched-at"] ?? item.url ?? item.host ?? null
    observations.push(
      observation({
        source: "nuclei",
        path: pathOf(matched),
        url: originPath(matched),
        check: item.info.name ?? null,
        severity: item.info.severity ?? null,
        template: item["template-id"],
        template_set: templateSet,
        matched_at: originPath(matched),
        matcher: item["matcher-name"] ?? null,
        request_sha256: item.request === undefined ? null : digest(item.request),
        response_sha256: item.response === undefined ? null : digest(item.response),
      }),
    )
    if (observations.length >= MAX_OBSERVATIONS) {
      if (index + 1 < lines.length)
        parseErrors.push({
          line: index + 2,
          message: "Nuclei report exceeds " + MAX_OBSERVATIONS + " observations; remaining lines were not parsed",
        })
      break
    }
  }
  return { observations, parse_errors: parseErrors }
}

function record(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined
}

function textValue(value: Record<string, unknown>, key: string) {
  const found = value[key]
  return typeof found === "string" && found !== "" ? found : null
}

function numberValue(value: Record<string, unknown>, key: string) {
  const found = value[key]
  return typeof found === "number" && Number.isFinite(found) ? found : null
}

export function parseZap(text: string): Parsed {
  const root = record(JSON.parse(text))
  if (!root) throw new Error("ZAP report is not a JSON object")
  const sites = root.site
  if (!Array.isArray(sites)) throw new Error("ZAP report has no site array")
  const observations: Observation[] = []
  const parseErrors: ParseError[] = []
  for (const [siteIndex, siteValue] of sites.entries()) {
    const site = record(siteValue)
    if (!site) {
      parseErrors.push({ line: siteIndex + 1, message: "ZAP site entry is not an object" })
      continue
    }
    const alerts = Array.isArray(site.alerts) ? site.alerts : []
    for (const [alertIndex, alertValue] of alerts.entries()) {
      const alert = record(alertValue)
      if (!alert) {
        parseErrors.push({ line: alertIndex + 1, message: "ZAP alert entry is not an object" })
        continue
      }
      const instances = Array.isArray(alert.instances) ? alert.instances : []
      const base = {
        source: "zap",
        check: textValue(alert, "alert") ?? textValue(alert, "name"),
        severity: textValue(alert, "riskdesc") ?? textValue(alert, "risk"),
      }
      if (instances.length === 0) {
        observations.push(observation(base))
        continue
      }
      for (const instanceValue of instances) {
        const instance = record(instanceValue)
        if (!instance) {
          parseErrors.push({ line: alertIndex + 1, message: "ZAP instance entry is not an object" })
          continue
        }
        const request = [textValue(instance, "request-header"), textValue(instance, "request-body")].filter(Boolean).join("\n\n")
        const response = [textValue(instance, "response-header"), textValue(instance, "response-body")].filter(Boolean).join("\n\n")
        const url = textValue(instance, "uri")
        observations.push(
          observation({
            ...base,
            method: textValue(instance, "method"),
            path: pathOf(url),
            url: originPath(url),
            matched_at: originPath(url),
            request_sha256: request === "" ? null : digest(request),
            response_sha256: response === "" ? null : digest(response),
          }),
        )
        if (observations.length >= MAX_OBSERVATIONS) {
          parseErrors.push({ line: alertIndex + 1, message: "ZAP report exceeds " + MAX_OBSERVATIONS + " observations" })
          return { observations, parse_errors: parseErrors }
        }
      }
    }
  }
  return { observations, parse_errors: parseErrors }
}

function xmlText(node: Parameters<typeof DomUtils.getElementsByTagName>[1], name: string) {
  const first = DomUtils.getElementsByTagName(name, node)[0]
  return first === undefined ? null : DomUtils.textContent(first).trim() || null
}

function xmlBytes(node: Parameters<typeof DomUtils.getElementsByTagName>[1], name: string) {
  const first = DomUtils.getElementsByTagName(name, node)[0]
  if (first === undefined) return null
  const value = DomUtils.textContent(first)
  return first.attribs.base64 === "true" ? Buffer.from(value, "base64") : Buffer.from(value)
}

function rawRequestLine(bytes: Buffer | null) {
  if (!bytes) return { method: null, path: null }
  const first = bytes.toString("utf8").split(/\r?\n/)[0] ?? ""
  const match = /^([A-Z]+)\s+(\S+)\s+HTTP\//.exec(first)
  return { method: match?.[1] ?? null, path: pathOf(match?.[2]) }
}

export function parseBurp(text: string): Parsed {
  const document = parseDocument(text, { xmlMode: true })
  if (DomUtils.getElementsByTagName("issues", document).length === 0)
    throw new Error("Burp report has no issues element")
  const observations: Observation[] = []
  const parseErrors: ParseError[] = []
  for (const issue of DomUtils.getElementsByTagName("issue", document)) {
    const host = xmlText(issue, "host")
    const location = xmlText(issue, "location")
    const path = location ?? xmlText(issue, "path")
    const requestresponse = DomUtils.getElementsByTagName("requestresponse", issue)[0]
    const request = requestresponse === undefined ? null : xmlBytes(requestresponse, "request")
    const response = requestresponse === undefined ? null : xmlBytes(requestresponse, "response")
    const raw = rawRequestLine(request)
    const url = host === null ? null : host + (path === null ? "" : path.startsWith("/") ? path : "/" + path)
    observations.push(
      observation({
        source: "burp",
        method: raw.method,
        path: raw.path ?? pathOf(path),
        url: originPath(url),
        check: xmlText(issue, "name") ?? xmlText(issue, "type"),
        severity: xmlText(issue, "severity"),
        matched_at: originPath(url),
        request_sha256: request === null ? null : digest(request),
        response_sha256: response === null ? null : digest(response),
      }),
    )
    if (observations.length >= MAX_OBSERVATIONS) {
      parseErrors.push({ line: observations.length, message: "Burp report exceeds " + MAX_OBSERVATIONS + " observations" })
      break
    }
  }
  return { observations, parse_errors: parseErrors }
}

function hashValue(value: unknown) {
  if (value === undefined || value === null) return null
  if (typeof value === "string") return digest(value)
  if (typeof value === "number" || typeof value === "boolean") return digest(String(value))
  return digest(JSON.stringify(value))
}

export function parseRestler(text: string): Parsed {
  const root: unknown = JSON.parse(text)
  const object = record(root)
  const list = Array.isArray(root)
    ? root
    : object && Array.isArray(object.bugs)
      ? object.bugs
      : object && Array.isArray(object.results)
        ? object.results
        : object && Array.isArray(object.issues)
          ? object.issues
          : undefined
  if (!list) throw new Error("RESTler report has no bugs, results or issues array")
  const observations: Observation[] = []
  const parseErrors: ParseError[] = []
  for (const [index, itemValue] of list.entries()) {
    const item = record(itemValue)
    if (!item) {
      parseErrors.push({ line: index + 1, message: "RESTler result entry is not an object" })
      continue
    }
    const request = record(item.request)
    const response = record(item.response)
    const method = textValue(item, "method") ?? (request === undefined ? null : textValue(request, "method"))
    const url = textValue(item, "url") ?? textValue(item, "endpoint") ?? (request === undefined ? null : textValue(request, "url"))
    const status = numberValue(item, "status") ?? numberValue(item, "status_code") ?? (response === undefined ? null : numberValue(response, "status"))
    observations.push(
      observation({
        source: "restler",
        method,
        path: pathOf(textValue(item, "path") ?? url),
        url: originPath(url),
        check: textValue(item, "check") ?? textValue(item, "bug_type") ?? textValue(item, "name") ?? textValue(item, "type") ?? "restler-observation",
        severity: textValue(item, "severity"),
        status,
        matched_at: originPath(url),
        request_sha256: hashValue(item.request),
        response_sha256: hashValue(item.response),
      }),
    )
    if (observations.length >= MAX_OBSERVATIONS) {
      parseErrors.push({ line: index + 2, message: "RESTler report exceeds " + MAX_OBSERVATIONS + " observations" })
      break
    }
  }
  return { observations, parse_errors: parseErrors }
}

export type Command = {
  engine: readonly string[]
  wrapper: readonly string[]
  outputs: readonly string[]
  timeout_ms: number
  network: "scoped"
}

export function commandFor(profile: ForkCyberFuzzProfiles.Profile, target: string): Command {
  const deadline = Math.min(
    profile.limits.timeout_ms,
    Math.ceil((profile.limits.max_requests / profile.limits.max_rps) * 1000) + 15000,
  )
  const engine =
    profile.engine === "schemathesis"
      ? [
          "/opt/opencyber/venv/bin/schemathesis",
          "run",
          "/work/schema.json",
          "--base-url",
          target,
          "--checks",
          "all",
          "--hypothesis-max-examples",
          String(profile.limits.max_examples),
          "--hypothesis-seed",
          "0",
          "--workers",
          "1",
          "--max-failures",
          "10",
          "--rate-limit",
          profile.limits.max_rps + "/s",
          "--request-timeout",
          String(Math.min(5000, deadline)),
          "--method",
          "^(" + profile.methods.join("|") + ")$",
          "--junit-xml",
          "/work/schemathesis.xml",
          "--no-color",
        ]
      : [
          "nuclei",
          "-target",
          target,
          "-t",
          ForkCyberFuzzProfiles.TEMPLATE_DIRECTORY,
          "-jsonl",
          "-o",
          "/work/nuclei.jsonl",
          "-rl",
          String(profile.limits.max_rps),
          "-timeout",
          String(Math.max(1, Math.min(30, Math.floor(deadline / 1000)))),
          "-retries",
          "0",
          "-ni",
          "-duc",
          "-nc",
        ]
  const spec = {
    engine: profile.engine,
    version: profile.engine_version,
    template_set: profile.template_set ?? null,
    template_manifest:
      profile.engine === "nuclei" ? ForkCyberFuzzProfiles.TEMPLATE_MANIFEST : null,
    output_file: profile.engine === "nuclei" ? "/work/nuclei.jsonl" : null,
    versions_file: ForkCyberFuzzProfiles.VERSIONS_FILE,
    argv: engine,
    allowed_exit_codes: profile.engine === "schemathesis" ? [0, 1] : [0],
  }
  return {
    engine,
    wrapper: ["python3", "-I", "-c", RUNNER, JSON.stringify(spec)],
    outputs:
      profile.engine === "schemathesis"
        ? ["schemathesis.xml", "fuzz-engine.json"]
        : ["nuclei.jsonl", "fuzz-engine.json"],
    timeout_ms: deadline,
    network: "scoped",
  }
}

// The wrapper maps the engine's expected "findings" exit code to zero, records the real exit code, verifies the
// image's recorded engine and template-set versions before running, and writes the fixed argv it executed. It
// never accepts a command from the model.
export const RUNNER = [
  "import json,re,sys,time,pathlib,subprocess",
  "spec=json.loads(sys.argv[1])",
  "report={'engine':spec['engine'],'declared_version':spec['version'],'version':None,'template_set':None,'argv':spec['argv'],'exit_code':None,'started_at':time.time(),'finished_at':None}",
  "def save():",
  "    pathlib.Path('/work/fuzz-engine.json').write_text(json.dumps(report),encoding='utf-8')",
  "try:",
  "    lines=pathlib.Path(spec['versions_file']).read_text(encoding='utf-8',errors='replace').splitlines()",
  "    line=next((row for row in lines if row.lower().startswith(spec['engine'].lower()+' ')),'')",
  "    found=re.search(r'(\\d+\\.\\d+\\.\\d+)',line)",
  "    report['version']=found.group(1) if found else None",
  "    if spec.get('template_manifest'):",
  "        manifest=json.loads(pathlib.Path(spec['template_manifest']).read_text(encoding='utf-8'))",
  "        report['template_set']=manifest.get('id')",
  "    if spec.get('output_file'):",
  "        pathlib.Path(spec['output_file']).write_text('',encoding='utf-8')",
  "    if report['version'] != spec['version'] or (spec.get('template_set') is not None and report['template_set'] != spec['template_set']):",
  "        report['error']='engine version or template set does not match the profile'",
  "        save()",
  "        sys.exit(78)",
  "    completed=subprocess.run(spec['argv'],check=False)",
  "    report['exit_code']=completed.returncode",
  "    report['finished_at']=time.time()",
  "    save()",
  "    sys.exit(0 if completed.returncode in spec['allowed_exit_codes'] else completed.returncode)",
  "except FileNotFoundError as error:",
  "    report['error']='engine binary is missing: '+str(error)",
  "    report['finished_at']=time.time()",
  "    save()",
  "    sys.exit(127)",
  "except Exception as error:",
  "    report['error']=type(error).__name__+': '+str(error)",
  "    report['finished_at']=time.time()",
  "    save()",
  "    sys.exit(1)",
].join("\n")

function failure(
  category: "configuration" | "capability" | "scope" | "budget" | "claim" | "evidence" | "input" | "capture" | "internal",
  operation: string,
  message: string,
  recovery: string,
  details?: Record<string, string | number | null>,
) {
  return new ForkCyberDiagnostics.Failure({
    category,
    operation,
    message,
    target_started: false,
    effects: "not_started",
    recovery,
    ...(details === undefined ? {} : { details }),
  })
}

function requireRole(assessment: Actor, tool: string, unrestricted = false) {
  if (!unrestricted && !ForkCyberRoles.allowed(assessment.agent, tool))
    return failure(
      "capability",
      tool,
      "Phase " + assessment.agent + " cannot execute " + tool,
      "Use a role that lists " + tool + ", such as cyber-validate.",
    )
  return undefined
}

function requireClaim(store: Store, assessment: Actor, unrestricted = false) {
  return !unrestricted && ForkCyberRoles.worker(assessment.agent)
    ? store.coordination.requireClaim(assessment).pipe(Effect.asVoid)
    : Effect.void
}

function requireObligation(store: Store, assessment: Actor, id: string | undefined) {
  return Effect.gen(function* () {
    if (id === undefined) return
    const obligation = yield* store.obligations.current(assessment.owner, id)
    if (!obligation)
      return yield* Effect.fail(
        failure(
          "input",
          "cyber_fuzz",
          "Obligation not found in this engagement or already superseded",
          "Compile obligations again and use a current obligation id.",
        ),
      )
    const key = store.obligations.taskKey(id)
    const active = yield* store.coordination.active(assessment)
    if (!active.some((task) => task.key === key))
      return yield* Effect.fail(
        failure(
          "claim",
          "cyber_fuzz",
          "Claim " + key + " before linking fuzz evidence to the obligation",
          "Use an existing active historical task or omit the obligation id; current tools do not compile or claim obligations.",
        ),
      )
  })
}

function authorizeTarget(target: URL, manifest: ForkCyberScope.Manifest) {
  return Effect.try({
    try: () => ForkCyberHttp.authorize(target, manifest),
    catch: (error) =>
      failure(
        "scope",
        "cyber_fuzz",
        errorMessage(error),
        "Use only targets recorded in the engagement scope. Expanding scope requires an operator-approved change.",
      ),
  })
}

function inputArtifact(store: Store, owner: string, id: string) {
  return Effect.gen(function* () {
    const artifact = yield* store.readArtifact(owner, id)
    if (artifact.bytes.length > MAX_BYTES)
      return yield* Effect.fail(
        failure(
          "input",
          "cyber_fuzz",
          "The fuzz input artifact exceeds 2 MiB",
          "Use a smaller OpenAPI document or recorded report; the transfer boundary is 2 MiB.",
        ),
      )
    return artifact
  })
}

type Recorded = {
  summary: Summary
  evidence: readonly string[]
  completion_evidence: readonly string[]
}

function recordAction(
  store: Store,
  assessment: Actor,
  input: { action: string },
  existing: string | undefined,
  operation: (execution: string) => Effect.Effect<Recorded, Error>,
) {
  const id = existing ?? crypto.randomUUID()
  return Effect.gen(function* () {
    if (existing === undefined)
      yield* store.start({
        id,
        ...assessment,
        tool: "cyber_fuzz",
        input,
        provenance: {
          capture: "fuzz-v1",
          operation_class: input.action === "import" ? "analysis" : "validation",
          format: FORMAT,
          action: input.action,
        },
      })
    const outcome = yield* operation(id).pipe(Effect.result)
    if (outcome._tag === "Failure") {
      if (existing === undefined)
        yield* store
          .finish(assessment.owner, id, "error", { message: errorMessage(outcome.failure) })
          .pipe(Effect.ignore)
      return yield* Effect.fail(outcome.failure)
    }
    if (existing !== undefined) {
      const output = yield* store.artifact(
        assessment.owner,
        id,
        "output",
        Buffer.from(JSON.stringify(outcome.success.summary)),
        "application/json",
      )
      const evidence = outcome.success.evidence.length > 0 ? outcome.success.evidence : [output[0]!.id]
      const completion =
        outcome.success.completion_evidence.length > 0 ? outcome.success.completion_evidence : [output[0]!.id]
      return { ...outcome.success.summary, execution: id, evidence, completion_evidence: completion }
    }
    const output = yield* store.finish(assessment.owner, id, "completed", outcome.success.summary)
    const evidence = outcome.success.evidence.length > 0 ? outcome.success.evidence : [output[0]!.id]
    const completion =
      outcome.success.completion_evidence.length > 0 ? outcome.success.completion_evidence : [output[0]!.id]
    return { ...outcome.success.summary, execution: id, evidence, completion_evidence: completion }
  }).pipe(
    Effect.onInterrupt(() =>
      existing === undefined
        ? store
            .finish(assessment.owner, id, "error", { message: "Fuzz execution interrupted" })
            .pipe(Effect.ignore)
        : Effect.void,
    ),
  )
}

export const profile = Effect.fn("ForkCyberFuzz.profile")(function* (
  store: Store,
  assessment: Assessment,
  input: ProfileInput,
  options: {
    profiles: readonly ForkCyberFuzzProfiles.Profile[]
    config: ForkCyberKali.Config
    manager: ForkCyberRuntime.Runtime
    execution?: string
  },
) {
  const roleFailure = requireRole(assessment, "cyber_fuzz", assessment.manifest.unrestricted)
  if (roleFailure) return yield* Effect.fail(roleFailure)
  yield* requireClaim(store, assessment, assessment.manifest.unrestricted)
  yield* requireObligation(store, assessment, input.obligation)
  const selected = ForkCyberFuzzProfiles.select(options.profiles, input.profile)
  if (!selected)
    return yield* Effect.fail(
      failure(
        "configuration",
        "cyber_fuzz.profile",
        "Unknown fuzz profile " + input.profile,
        "Use a profile id from the operator's opencyber-fuzz.jsonc, or ask the operator to add it. The model cannot supply argv, templates, versions or flags.",
      ),
    )
  if (selected.engine === "schemathesis" && input.artifact === undefined)
    return yield* Effect.fail(
      failure(
        "input",
        "cyber_fuzz.profile",
        "A schemathesis profile requires the OpenAPI artifact",
        "Record the OpenAPI document as an engagement artifact and pass its artifact id.",
      ),
    )
  if (selected.engine === "nuclei" && input.artifact !== undefined)
    return yield* Effect.fail(
      failure(
        "input",
        "cyber_fuzz.profile",
        "A nuclei profile does not accept an OpenAPI artifact",
        "Nuclei profiles target a URL with the curated template set; omit the artifact.",
      ),
    )
  const target = yield* Effect.try({
    try: () => ForkCyberHttp.url(input.target),
    catch: (error) =>
      failure("input", "cyber_fuzz.profile", errorMessage(error), "Use an HTTP(S) URL without credentials or a fragment."),
  })
  yield* authorizeTarget(target, assessment.manifest)
  if (options.config.network.kind === "none")
    return yield* Effect.fail(
      failure(
        "configuration",
        "cyber_fuzz.profile",
        "Fuzz engine runs require a network-enabled Kali job",
        'Configure network: "host" for free mode on WSL2, a scoped Docker network, or the per-engagement Docker network; a target URL is never reachable from a network-disabled job.',
      ),
    )
  if (!assessment.manifest.rules_of_engagement.network)
    return yield* Effect.fail(
      failure(
        "budget",
        "cyber_fuzz.profile",
        "Fuzz engine runs require explicit engagement network budgets",
        "Ask the operator to record rules_of_engagement.network before running a bounded engine.",
      ),
    )
  const schema = input.artifact === undefined ? undefined : yield* inputArtifact(store, assessment.owner, input.artifact)
  const command = commandFor(selected, display(target))
  return yield* recordAction(store, assessment, { action: "profile" }, options.execution, () =>
    Effect.gen(function* () {
      const job = yield* options.manager
        .run(
          assessment,
          {
            argv: [...command.wrapper],
            timeout_ms: command.timeout_ms,
            ...(schema === undefined ? {} : { inputs: [{ name: "schema.json", artifact: input.artifact! }] }),
            outputs: [...command.outputs],
          },
          {
            tool: "kali_run",
            parse: (result) =>
              Effect.gen(function* () {
                if (result.exit_code !== 0) {
                  const report = result.files.find((file) => file.name === "fuzz-engine.json")
                  const detail =
                    report === undefined
                      ? ""
                      : yield* store.readArtifact(assessment.owner, report.artifact).pipe(
                          Effect.map((artifact) => {
                            const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(EngineReport))(
                              artifact.bytes.toString("utf8"),
                            )
                            return Option.isSome(decoded) && decoded.value.error !== undefined
                              ? ": " + decoded.value.error
                              : ""
                          }),
                          Effect.catch(() => Effect.succeed("")),
                        )
                  return yield* Effect.fail(
                    new Error("Fuzz engine wrapper failed (exit " + result.exit_code + ")" + detail),
                  )
                }
                const engineFile = result.files.find((file) => file.name === "fuzz-engine.json")
                if (!engineFile) return yield* Effect.fail(new Error("The fuzz engine did not write fuzz-engine.json"))
                const engineArtifact = yield* store.readArtifact(assessment.owner, engineFile.artifact)
                const engineReport = yield* Schema.decodeUnknownEffect(
                  Schema.fromJsonString(EngineReport),
                )(engineArtifact.bytes.toString("utf8")).pipe(
                  Effect.mapError((error) => new Error("The fuzz engine report is invalid: " + String(error))),
                )
                if (engineReport.error !== undefined)
                  return yield* Effect.fail(new Error("Fuzz engine refused the run: " + engineReport.error))
                if (engineReport.engine !== selected.engine || engineReport.declared_version !== selected.engine_version)
                  return yield* Effect.fail(new Error("The fuzz engine report does not match the selected profile"))
                if (engineReport.version !== selected.engine_version)
                  return yield* Effect.fail(
                    new Error(
                      "The image runs " +
                        selected.engine +
                        " " +
                        String(engineReport.version) +
                        ", but the profile requires " +
                        selected.engine_version,
                    ),
                  )
                if (
                  selected.template_set !== undefined &&
                  engineReport.template_set !== selected.template_set
                )
                  return yield* Effect.fail(
                    new Error(
                      "The image template set is " +
                        String(engineReport.template_set) +
                        ", but the profile requires " +
                        selected.template_set,
                    ),
                  )
                if (JSON.stringify(engineReport.argv) !== JSON.stringify(command.engine))
                  return yield* Effect.fail(new Error("The engine argv does not match the fixed profile command"))
                const allowed = selected.engine === "schemathesis" ? [0, 1] : [0]
                if (engineReport.exit_code === null || !allowed.includes(engineReport.exit_code))
                  return yield* Effect.fail(
                    new Error("The fuzz engine exited " + String(engineReport.exit_code) + "; no oracle was produced"),
                  )
                const resultFile = result.files.find((file) =>
                  selected.engine === "schemathesis" ? file.name === "schemathesis.xml" : file.name === "nuclei.jsonl",
                )
                if (!resultFile)
                  return yield* Effect.fail(
                    new Error(
                      "The fuzz engine did not write " +
                        (selected.engine === "schemathesis" ? "schemathesis.xml" : "nuclei.jsonl"),
                    ),
                  )
                const reportArtifact = yield* store.readArtifact(assessment.owner, resultFile.artifact)
                const text = reportArtifact.bytes.toString("utf8")
                const parsed =
                  selected.engine === "schemathesis"
                    ? yield* Effect.try({
                        try: () => parseSchemathesis(text),
                        catch: (error) =>
                          new Error("The Schemathesis JUnit report is invalid: " + errorMessage(error)),
                      })
                    : yield* Effect.try({
                        try: () => parseNuclei(text, selected.template_set ?? null),
                        catch: (error) => new Error("The Nuclei JSONL report is invalid: " + errorMessage(error)),
                      })
                const oracle = parsed.parse_errors.length > 0
                  ? "inconclusive"
                  : selected.engine === "schemathesis"
                    ? parsed.observations.length === 0
                      ? "not_reproduced"
                      : parsed.observations.every(
                          (item) =>
                            item.method !== null &&
                            item.path !== null &&
                            item.check !== null &&
                            item.status !== null &&
                            item.request_sha256 !== null &&
                            item.response_sha256 !== null,
                        )
                        ? "reproduced"
                        : "inconclusive"
                    : parsed.observations.length === 0
                      ? "not_observed"
                      : "observed"
                const reason =
                  oracle === "reproduced"
                    ? "The JUnit report records at least one failure with method, path, check, status and both request and response hashes"
                    : oracle === "not_reproduced"
                      ? "Schemathesis recorded no failing API check in this read-only run"
                      : oracle === "observed"
                        ? "Nuclei matched at least one curated read-only template; a template match is an observation, not a confirmed vulnerability"
                        : oracle === "not_observed"
                          ? "Nuclei matched none of the curated read-only templates in this run"
                          : oracle === "inconclusive"
                            ? parsed.parse_errors.length > 0
                              ? "The engine report was malformed or truncated; incomplete observations cannot support or refute a finding"
                              : "Failures were recorded without complete method, path, check, status and request/response reproduction data"
                            : "The engine run did not produce a usable oracle"
                const summary: Summary = {
                  format: FORMAT,
                  action: "profile",
                  profile: selected,
                  engine: selected.engine,
                  version: selected.engine_version,
                  profile_sha256: selected.sha256,
                  target: display(target),
                  observations: parsed.observations.map((item) => ({ ...item, evidence: resultFile.artifact })),
                  oracle,
                  reason,
                  parse_errors: parsed.parse_errors,
                  command: [...command.engine],
                  engine_exit_code: engineReport.exit_code,
                  reports: { engine: engineFile.artifact, result: resultFile.artifact },
                  obligation: input.obligation ?? null,
                  limitations: [
                    "Engine results are observations, not confirmed findings. Write a candidate and validate it through the normal workflow.",
                    selected.engine === "schemathesis"
                      ? "Only the read methods allowed by the profile are generated. State-changing operations are excluded in A3."
                      : "Only the curated, offline template set is loaded. Templates issue GET requests only; no community templates, authenticated checks or state changes.",
                    "Request and response bodies remain in private artifacts. The summary carries hashes, statuses and paths without query strings.",
                    "The profile sha256 and fixed argv are recorded; the model cannot supply argv, templates, versions, flags or an image.",
                  ],
                }
                return summary
              }),
          },
        )
      if (!job.capture) return yield* Effect.fail(new Error("The fuzz job did not return its parsed summary"))
      // The action's own summary is the returned evidence. The engine job remains linked through
      // engine_execution and its raw report artifacts; its manager summary wraps the capture in a job envelope.
      return {
        summary: { ...job.capture, engine_execution: job.execution },
        evidence: [],
        completion_evidence: [],
      }
    }),
  )
})

export const importReport = Effect.fn("ForkCyberFuzz.importReport")(function* (
  store: Store,
  assessment: Actor,
  input: ImportInput,
  options: { execution?: string } = {},
) {
  const roleFailure = requireRole(assessment, "cyber_fuzz")
  if (roleFailure) return yield* Effect.fail(roleFailure)
  yield* requireClaim(store, assessment)
  yield* requireObligation(store, assessment, input.obligation)
  const artifact = yield* inputArtifact(store, assessment.owner, input.artifact)
  const text = yield* Effect.try({
    try: () => new TextDecoder("utf-8", { fatal: true }).decode(artifact.bytes),
    catch: () =>
      failure(
        "evidence",
        "cyber_fuzz.import",
        "The imported report is not valid UTF-8",
        "Import the original recorded report bytes or a valid textual export.",
      ),
  })
  const parsed = yield* Effect.try({
    try: () =>
      input.source === "zap"
        ? parseZap(text)
        : input.source === "burp"
          ? parseBurp(text)
          : parseRestler(text),
    catch: (error) =>
      failure(
        "evidence",
        "cyber_fuzz.import",
        "The " + input.source + " report is invalid: " + errorMessage(error),
        "Import the tool's recorded JSON or XML report without editing or truncating it.",
      ),
  })
  const summary: Summary = {
    format: FORMAT,
    action: "import",
    profile: null,
    engine: input.source,
    version: null,
    profile_sha256: null,
    target: null,
    observations: parsed.observations.map((item) => ({ ...item, evidence: input.artifact })),
    oracle: "not_available",
    reason: "Offline import; no engine ran, no target traffic was sent and no oracle applies",
    parse_errors: parsed.parse_errors,
    obligation: input.obligation ?? null,
    limitations: [
      "This is an offline import of another tool's recorded report. It sends no target traffic and provides no oracle.",
      "Imported observations are unverified. A scanner finding is not a confirmed vulnerability; validate it with recorded evidence and a healthy control.",
      "Request and response bodies remain in the imported private artifact; the summary carries hashes and paths without query strings.",
      "RESTler is import-only in A3; it is not executed as a fuzz engine.",
    ],
  }
  return yield* recordAction(store, assessment, { action: "import" }, options.execution, () =>
    Effect.succeed({ summary, evidence: [], completion_evidence: [] }),
  )
})

function executionFor(store: Store, owner: string, id: string) {
  return Effect.gen(function* () {
    let offset = 0
    while (offset < 1000) {
      const page = yield* store.executionsPage(owner, { offset })
      const found = page.items.find((item) => item.id === id)
      if (found) return found
      if (!page.has_more) return undefined
      offset = page.next_offset ?? offset + page.items.length
    }
    return undefined
  })
}

function readSummary(store: Store, owner: string, id: string) {
  return Effect.gen(function* () {
    const artifact = yield* store.readArtifact(owner, id)
    if (artifact.status !== "completed")
      return yield* Effect.fail(
        failure(
          "evidence",
          "cyber_fuzz.sequence",
          "The recorded fuzz observation is not from a completed execution",
          "Use the output artifact of a completed cyber_fuzz or fuzz engine job.",
        ),
      )
    const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(Summary))(artifact.bytes.toString("utf8"))
    if (Option.isNone(decoded))
      return yield* Effect.fail(
        failure(
          "evidence",
          "cyber_fuzz.sequence",
          "The recorded artifact is not an " + FORMAT + " summary",
          "Use a cyber_fuzz output artifact.",
        ),
      )
    if (decoded.value.observations.length === 0)
      return yield* Effect.fail(
        failure(
          "evidence",
          "cyber_fuzz.sequence",
          "The recorded fuzz summary has no observations",
          "Run a profile that records at least one observation before attempting a two-step sequence.",
        ),
      )
    const execution = yield* executionFor(store, owner, artifact.execution)
    if (!execution || (execution.tool !== "cyber_fuzz" && execution.tool !== "kali_run"))
      return yield* Effect.fail(
        failure(
          "evidence",
          "cyber_fuzz.sequence",
          "The recorded observation is not from a cyber_fuzz execution",
          "Use the output artifact of a completed cyber_fuzz profile run.",
        ),
      )
    return { artifact: { ...artifact, id }, summary: decoded.value }
  })
}

function latestProfileSummary(store: Store, owner: string, profile: string) {
  return Effect.gen(function* () {
    let offset = 0
    while (offset < 200) {
      const page = yield* store.executionsPage(owner, { tool: "cyber_fuzz", status: "completed", offset })
      for (const execution of page.items) {
        const artifacts = yield* store.artifacts(owner, execution.id)
        for (const artifact of artifacts) {
          if (artifact.kind !== "output") continue
          const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(Summary))(
            (yield* store.readArtifact(owner, artifact.id)).bytes.toString("utf8"),
          )
          if (Option.isSome(decoded) && decoded.value.profile?.id === profile)
            return { artifact, summary: decoded.value }
        }
      }
      if (!page.has_more) break
      offset = page.next_offset ?? offset + page.items.length
    }
    return yield* Effect.fail(
      failure(
        "evidence",
        "cyber_fuzz.sequence",
        "No completed cyber_fuzz run was recorded for profile " + profile,
        "Run the profile first, or pass the recorded observation artifact id.",
      ),
    )
  })
}

export const sequence = Effect.fn("ForkCyberFuzz.sequence")(function* (
  store: Store,
  resolve: () => Effect.Effect<ForkCyberHttp.Assessment, Error>,
  input: SequenceInput,
  options: { execution?: string } = {},
) {
  const assessment = yield* resolve()
  const roleFailure = requireRole(assessment, "cyber_fuzz", assessment.manifest.unrestricted)
  if (roleFailure) return yield* Effect.fail(roleFailure)
  yield* requireClaim(store, assessment, assessment.manifest.unrestricted)
  yield* requireObligation(store, assessment, input.obligation)
  const confirmation = yield* Effect.try({
    try: () => ForkCyberHttp.url(input.confirmation.url),
    catch: (error) =>
      failure("input", "cyber_fuzz.sequence", errorMessage(error), "Use an HTTP(S) URL without credentials or a fragment."),
  })
  yield* authorizeTarget(confirmation, assessment.manifest)
  if (input.observation === undefined && input.profile === undefined)
    return yield* Effect.fail(
      failure(
        "input",
        "cyber_fuzz.sequence",
        "A sequence needs a recorded observation artifact or a profile id",
        "Pass the output artifact of a completed profile run, or the profile id whose latest run should be used.",
      ),
    )
  const recorded =
    input.observation !== undefined
      ? yield* readSummary(store, assessment.owner, input.observation)
      : yield* latestProfileSummary(store, assessment.owner, input.profile!)
  return yield* recordAction(store, assessment, { action: "sequence" }, options.execution, () =>
    Effect.gen(function* () {
      const hops = yield* ForkCyberHttp.run(store, resolve, {
        url: confirmation.href,
        method: "GET",
        headers: input.confirmation.headers,
        redirects: 0,
      })
      const hop = hops[0]!
      const body = yield* store.readArtifact(assessment.owner, hop.capture.response_body)
      const marker =
        hop.capture.status >= 200 && hop.capture.status < 300 && body.bytes.toString("utf8").includes(input.confirmation.marker)
      const usable = recorded.summary.oracle === "reproduced" || recorded.summary.oracle === "observed"
      const oracle = !usable
        ? "inconclusive"
        : hop.capture.status < 200 || hop.capture.status >= 300
          ? "inconclusive"
          : marker
            ? "supported"
            : "refuted"
      const reason =
        oracle === "supported"
          ? "Step 1 recorded a usable fuzz observation and step 2 reached the confirmation marker with a bodyless GET"
          : oracle === "refuted"
            ? "Step 1 recorded a usable fuzz observation but step 2 did not return the confirmation marker"
            : !usable
              ? "Step 1 has no usable oracle (an import, no match or an inconclusive engine report); the sequence is inconclusive"
              : "Step 2 did not return a successful response, so the confirmation is inconclusive"
      const summary: Summary = {
        format: FORMAT,
        action: "sequence",
        profile: recorded.summary.profile,
        engine: recorded.summary.engine,
        version: recorded.summary.version,
        profile_sha256: recorded.summary.profile_sha256,
        target: display(confirmation),
        observations: recorded.summary.observations,
        oracle,
        reason,
        parse_errors: recorded.summary.parse_errors,
        obligation: input.obligation ?? null,
        sequence: {
          observation_evidence: recorded.artifact.id,
          observation_oracle: recorded.summary.oracle,
          observation_profile: recorded.summary.profile?.id ?? null,
          confirmation_evidence: hop.output,
          confirmation_status: hop.capture.status,
          confirmation_marker: marker,
          confirmation_url: display(confirmation),
        },
        limitations: [
          "The sequence is one recorded observation plus one in-scope bodyless GET confirmation. It is not a general chain engine (A4).",
          "supported means the confirmation marker was observed after step 1; it is not a confirmed finding. Write a candidate and validate it through the normal workflow.",
          "One GET, one marker and no state change. Redirects are not followed and headers stay in private HTTP evidence.",
          "Both evidence ids are returned. A refuted or inconclusive sequence is not proof that the asset is secure.",
        ],
      }
      return {
        summary,
        evidence: [recorded.artifact.id, hop.output],
        completion_evidence: [recorded.artifact.id, hop.output],
      }
    }),
  )
})
