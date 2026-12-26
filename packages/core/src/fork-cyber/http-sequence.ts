export * as ForkCyberHttpSequence from "./http-sequence.js"

import { Effect, Option, Schema } from "effect"
import { ForkCyberDiagnostics } from "./diagnostics.js"
import { ForkCyberRedaction } from "./redaction.js"
import { ForkCyberWebSession } from "./web-session.js"

export const Method = Schema.Literals(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
export type Method = typeof Method.Type

const ValueName = Schema.String.check(Schema.isPattern(/^[a-zA-Z_][a-zA-Z0-9_]{0,63}$/))
const StepName = Schema.String.check(Schema.isPattern(/^[a-z][a-z0-9_-]{0,63}$/))
const Selector = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(1024))
const HeaderToken = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/
const QueryName = /^[A-Za-z0-9_.\-\[\]]{1,128}$/
const Body = Schema.String.check(
  Schema.isMaxLength(1024 * 1024, {
    toJsonSchema: () => ({ description: "Request body, at most 1 MiB when UTF-8 encoded." }),
  }),
)

// Extraction is deliberately closed: a dotted JSON path, one header, one jar cookie or the status. There is no
// user-supplied regular expression, so a sequence cannot spend the step budget in a backtracking match.
export const Extract = Schema.Struct({
  name: ValueName,
  source: Schema.Literals(["json", "header", "cookie", "status"]),
  selector: Schema.optional(Selector),
}).check(
  Schema.makeFilter(
    (value) =>
      value.source === "status" || value.selector !== undefined || `${value.source} extraction needs a selector`,
  ),
  Schema.makeFilter(
    (value) => value.source !== "status" || value.selector === undefined || "status extraction takes no selector",
  ),
)
export type Extract = typeof Extract.Type

// An extraction is applied to the next request as a header or a query parameter. Body and path placeholders use
// the same names as {{name}}.
export const Apply = Schema.Struct({
  value: ValueName,
  target: Schema.Literals(["header", "query"]),
  name: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(128)),
}).check(
  Schema.makeFilter(
    (value) =>
      (value.target === "header" && HeaderToken.test(value.name)) ||
      (value.target === "query" && QueryName.test(value.name)) ||
      "The applied name is not valid for its target",
  ),
)
export type Apply = typeof Apply.Type

export const Assert = Schema.Struct({
  source: Schema.Literals(["status", "header", "json", "body"]),
  selector: Schema.optional(Selector),
  operator: Schema.Literals(["equals", "contains", "not_contains", "exists"]),
  expected: Schema.optional(Schema.String.check(Schema.isMaxLength(2048))),
}).check(
  Schema.makeFilter(
    (value) => value.operator === "exists" || value.expected !== undefined || "The assertion needs an expected value",
  ),
  Schema.makeFilter(
    (value) =>
      value.source === "status" ||
      value.source === "body" ||
      value.selector !== undefined ||
      `${value.source} assertion needs a selector`,
  ),
  Schema.makeFilter(
    (value) => value.source !== "status" || value.selector === undefined || "status assertion takes no selector",
  ),
)
export type Assert = typeof Assert.Type

export const Step = Schema.Struct({
  name: StepName,
  url: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(8192)),
  method: Schema.optional(Method),
  headers: Schema.optional(Schema.Record(Schema.String, Schema.String.check(Schema.isMaxLength(8192)))),
  body: Schema.optional(Body),
  extract: Schema.optional(Schema.Array(Extract).check(Schema.isMaxLength(8))),
  apply: Schema.optional(Schema.Array(Apply).check(Schema.isMaxLength(8))),
  assert: Schema.optional(Schema.Array(Assert).check(Schema.isMaxLength(8))),
  timeout_ms: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 1, maximum: 120000 }))),
})
export type Step = typeof Step.Type

// Sixteen steps is enough for login, MFA, a state change and its control, and small enough that one sequence
// cannot be used as a crawl. The lease supplies the only origin.
export const Sequence = Schema.Struct({
  steps: Schema.Array(Step).check(Schema.isMinLength(1), Schema.isMaxLength(16)),
})
export type Sequence = typeof Sequence.Type

export type ExecutorRequest = {
  url: string
  method: Method
  headers: Record<string, string>
  body?: string
  timeout_ms: number
  // The adapter must call ForkCyberHttp.run with redirects: 0. A sequence never follows a redirect itself.
  redirects: 0
}

export type Reply = {
  url: string
  status: number
  // Raw request/response header pairs, as ForkCyberHttp.Capture stores them.
  headers: ReadonlyArray<string>
  body: string
  evidence: string
  media_type?: string | null
  bytes?: number
  sha256?: string
  elapsed_ms?: number
  ttfb_ms?: number | null
  response_complete?: boolean
}

export type Executor = (request: ExecutorRequest) => Effect.Effect<Reply, Error>

export type AssertionResult = {
  source: Assert["source"]
  selector: string | null
  operator: Assert["operator"]
  passed: boolean
  reason?: string
}

export type StepResult = {
  index: number
  name: string
  method: Method
  path: string
  status: number | null
  evidence: string | null
  extracted: ReadonlyArray<string>
  assertions: ReadonlyArray<AssertionResult>
  outcome: "passed" | "assertion_failed" | "error" | "skipped"
  error: string | null
  elapsed_ms?: number
  media_type?: string | null
  bytes?: number
  sha256?: string
  ttfb_ms?: number | null
  response_complete?: boolean
}

export type StepSummary = {
  index: number
  name: string
  method: Method
  path: string
  outcome: StepResult["outcome"]
  status: number | null
}

export type Result = {
  lease: ForkCyberWebSession.Description
  steps: ReadonlyArray<StepResult>
  extracted: ReadonlyArray<string>
  evidence: ReadonlyArray<string>
  verdict: "passed" | "failed" | "error"
  stopped_at: number | null
  reason: string | null
  completed_steps: number
  last_completed_step: StepSummary | null
  last_executed_step: StepSummary | null
}

type PreparedStep = {
  step: Step
  method: Method
  path: string
  timeout_ms: number
}

type Observed = {
  found: boolean
  value: string
  reason?: string
}

// Runs the steps in order. Validation runs before the first request: a step that changes origin, names a reserved
// header or applies a value that no earlier step extracts is refused with no traffic. Runtime failures stop the
// sequence and leave the remaining steps as skipped.
export const run = Effect.fn("ForkCyberHttpSequence.run")(function* (
  lease: ForkCyberWebSession.Lease,
  execute: Executor,
  input: Sequence,
  observer?: { onStep?: (result: StepResult) => void },
) {
  const origin = yield* Effect.try({
    try: () => ForkCyberWebSession.origin(lease.origin),
    catch: (error) => refuse(error instanceof Error ? error.message : String(error), stepRecovery),
  })
  if (input.steps.length === 0) return yield* Effect.fail(refuse("A sequence needs at least one step", stepRecovery))
  if (input.steps.length > 16) return yield* Effect.fail(refuse("A sequence has at most 16 steps", stepRecovery))

  const sessionHeaders = new Set(lease.describe().headers.map((name) => name.toLowerCase()))
  const prepared: PreparedStep[] = []
  const known = new Set<string>()
  for (const [index, step] of input.steps.entries()) {
    const next = yield* Effect.try({
      try: () => prepare(origin, sessionHeaders, known, step, index),
      catch: (error) => refuse(error instanceof Error ? error.message : String(error), stepRecovery),
    })
    prepared.push(next)
    for (const extract of step.extract ?? []) known.add(extract.name)
  }

  const values = new Map<string, string>()
  const results: StepResult[] = []
  let verdict: Result["verdict"] = "passed"
  let stoppedAt: number | null = null
  let reason: string | null = null

  for (const [index, step] of prepared.entries()) {
    if (stoppedAt !== null) {
      results.push(skipped(step, index))
      continue
    }
    const stepStarted = Date.now()
    const request = yield* Effect.try({
      try: () => build(lease, step, values),
      catch: (error) => (error instanceof Error ? error : new Error(String(error))),
    }).pipe(Effect.result)
    if (request._tag === "Failure") {
      const failure = failed(step, index, request.failure, lease, values)
      results.push(failure)
      observer?.onStep?.(failure)
      verdict = "error"
      stoppedAt = index
      reason = failure.error
      continue
    }
    const attempt = yield* execute(request.success).pipe(
      Effect.timeoutOrElse({
        duration: step.timeout_ms,
        orElse: () => Effect.fail(new Error(`The step exceeded its ${step.timeout_ms} ms timeout`)),
      }),
      Effect.result,
    )
    if (attempt._tag === "Failure") {
      const failure = failed(step, index, attempt.failure, lease, values)
      results.push(failure)
      observer?.onStep?.(failure)
      verdict = "error"
      stoppedAt = index
      reason = failure.error
      continue
    }
    const reply = attempt.success
    const processed = yield* Effect.try({
      try: () => {
        const target = new URL(request.success.url)
        const responded = new URL(reply.url)
        if (responded.origin !== origin)
          throw new Error(`The response came from ${responded.origin}; a sequence stays on ${origin}`)
        if (!Number.isInteger(reply.status) || reply.status < 100 || reply.status > 599)
          throw new Error("The executor returned an invalid HTTP status")
        lease.capture(target, reply.headers)
        const extracted = extract(step.step, reply, lease)
        for (const [name, value] of Object.entries(extracted)) values.set(name, value)
        return {
          extracted: Object.keys(extracted),
          assertions: evaluate(step.step, reply, values),
        }
      },
      catch: (error) => (error instanceof Error ? error : new Error(String(error))),
    }).pipe(Effect.result)
    if (processed._tag === "Failure") {
      const failure = failed(step, index, processed.failure, lease, values, reply, Date.now() - stepStarted)
      results.push(failure)
      observer?.onStep?.(failure)
      verdict = "error"
      stoppedAt = index
      reason = failure.error
      continue
    }
    const passed = processed.success.assertions.every((assertion) => assertion.passed)
    const completed: StepResult = {
      index,
      name: step.step.name,
      method: step.method,
      path: step.path,
      status: reply.status,
      evidence: reply.evidence,
      extracted: processed.success.extracted,
      assertions: processed.success.assertions,
      outcome: passed ? "passed" : "assertion_failed",
      error: null,
      elapsed_ms: reply.elapsed_ms ?? Date.now() - stepStarted,
      ...(reply.media_type === undefined ? {} : { media_type: reply.media_type }),
      ...(reply.bytes === undefined ? {} : { bytes: reply.bytes }),
      ...(reply.sha256 === undefined ? {} : { sha256: reply.sha256 }),
      ...(reply.ttfb_ms === undefined ? {} : { ttfb_ms: reply.ttfb_ms }),
      ...(reply.response_complete === undefined ? {} : { response_complete: reply.response_complete }),
    }
    results.push(completed)
    observer?.onStep?.(completed)
    if (passed) continue
    verdict = "failed"
    stoppedAt = index
    reason = disclose(assertionReason(step.step, index, processed.success.assertions), lease, values)
  }

  const completed = results.filter((step) => step.outcome === "passed" || step.outcome === "assertion_failed")
  const executed = results.filter((step) => step.outcome !== "skipped")
  return {
    lease: lease.describe(),
    steps: results,
    extracted: [...values.keys()],
    evidence: [...new Set(results.flatMap((step) => (step.evidence === null ? [] : [step.evidence])))],
    verdict,
    stopped_at: stoppedAt,
    reason,
    completed_steps: completed.length,
    last_completed_step: completed.at(-1) ? stepSummary(completed.at(-1)!) : null,
    last_executed_step: executed.at(-1) ? stepSummary(executed.at(-1)!) : null,
  } satisfies Result
})

function stepSummary(step: StepResult): StepSummary {
  return {
    index: step.index,
    name: step.name,
    method: step.method,
    path: step.path,
    outcome: step.outcome,
    status: step.status,
  }
}

function prepare(
  origin: string,
  sessionHeaders: ReadonlySet<string>,
  known: ReadonlySet<string>,
  step: Step,
  index: number,
): PreparedStep {
  if ((step.extract?.length ?? 0) > 8 || (step.apply?.length ?? 0) > 8 || (step.assert?.length ?? 0) > 8)
    throw new Error(`Step ${index} (${step.name}) has more than 8 extract, apply or assert entries`)
  const base = new URL(step.url, origin)
  if (base.origin !== origin)
    throw new Error(
      `Step ${index} (${step.name}) changes origin from ${origin} to ${base.origin}; start a second web session for another origin`,
    )
  if (base.username || base.password || base.hash)
    throw new Error(`Step ${index} (${step.name}) uses URL credentials or a fragment`)
  const method = step.method ?? "GET"
  if (step.body !== undefined && (method === "GET" || method === "HEAD"))
    throw new Error(`Step ${index} (${step.name}) sends a body with ${method}`)
  if (step.body !== undefined && Buffer.byteLength(step.body, "utf8") > 1024 * 1024)
    throw new Error(`Step ${index} (${step.name}) exceeds the 1 MiB body limit`)
  const headers = Object.entries(step.headers ?? {})
  if (headers.length > 32) throw new Error(`Step ${index} (${step.name}) has more than 32 headers`)
  const seen = new Set<string>()
  for (const [name, value] of headers) {
    const lower = name.toLowerCase()
    if (seen.has(lower)) throw new Error(`Step ${index} (${step.name}) repeats the header ${lower}`)
    seen.add(lower)
    if (!HeaderToken.test(name)) throw new Error(`Step ${index} (${step.name}) has an invalid header name`)
    if (ForkCyberWebSession.prototypeNames.has(lower))
      throw new Error(`Step ${index} (${step.name}) cannot use the reserved header ${lower}`)
    if (ForkCyberWebSession.reservedHeaders.has(lower) || sessionHeaders.has(lower))
      throw new Error(`Step ${index} (${step.name}) cannot set the reserved header ${lower}`)
    if (value.length > 8192 || /[\r\n]/.test(value))
      throw new Error(`Step ${index} (${step.name}) header ${lower} is too long or contains a line break`)
  }
  const extracted = new Set<string>()
  for (const extract of step.extract ?? []) {
    if (ForkCyberWebSession.prototypeNames.has(extract.name))
      throw new Error(`Step ${index} (${step.name}) uses the reserved value name ${extract.name}`)
    if (extracted.has(extract.name)) throw new Error(`Step ${index} (${step.name}) extracts ${extract.name} twice`)
    extracted.add(extract.name)
  }
  for (const apply of step.apply ?? []) {
    if (ForkCyberWebSession.prototypeNames.has(apply.value))
      throw new Error(`Step ${index} (${step.name}) applies the reserved value name ${apply.value}`)
    if (!known.has(apply.value))
      throw new Error(`Step ${index} (${step.name}) applies ${apply.value} before any earlier step extracts it`)
    if (apply.target === "header") {
      const lower = apply.name.toLowerCase()
      if (ForkCyberWebSession.prototypeNames.has(lower))
        throw new Error(`Step ${index} (${step.name}) cannot apply the reserved header ${lower}`)
      if (ForkCyberWebSession.reservedHeaders.has(lower) || sessionHeaders.has(lower))
        throw new Error(`Step ${index} (${step.name}) cannot apply the reserved header ${lower}`)
    }
  }
  const timeout = step.timeout_ms ?? 15000
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > 120000)
    throw new Error(`Step ${index} (${step.name}) has an unsupported timeout`)
  return { step, method, path: base.pathname, timeout_ms: timeout }
}

// The final URL is checked again because an extracted value can change the host or the scheme when it lands in a
// placeholder. A value that would move the request off the lease stops the step before it is sent.
function build(
  lease: ForkCyberWebSession.Lease,
  prepared: PreparedStep,
  values: ReadonlyMap<string, string>,
): ExecutorRequest {
  const separator = prepared.step.url.indexOf("?")
  const path = separator === -1 ? prepared.step.url : prepared.step.url.slice(0, separator)
  const query = separator === -1 ? undefined : prepared.step.url.slice(separator + 1)
  const target = new URL(fillPath(path, values), lease.origin)
  if (target.origin !== lease.origin)
    throw new Error(`Step ${prepared.step.name} resolved to ${target.origin}; the sequence stays on ${lease.origin}`)
  if (target.username || target.password || target.hash)
    throw new Error(`Step ${prepared.step.name} resolved to URL credentials or a fragment`)
  // Query placeholders are filled after parsing, so a value cannot add or split parameters.
  if (query !== undefined && query.length > 0)
    target.search = new URLSearchParams(
      [...new URLSearchParams(query)].map(([name, value]): [string, string] => [name, fill(value, values)]),
    ).toString()
  for (const apply of prepared.step.apply ?? []) {
    if (apply.target !== "query") continue
    target.searchParams.set(apply.name, values.get(apply.value)!)
  }
  const headers: Record<string, string> = {}
  for (const [name, value] of Object.entries(prepared.step.headers ?? {}))
    headers[name.toLowerCase()] = fill(value, values)
  for (const apply of prepared.step.apply ?? []) {
    if (apply.target !== "header") continue
    headers[apply.name.toLowerCase()] = values.get(apply.value)!
  }
  for (const [name, value] of Object.entries(headers)) {
    if (/[\r\n]/.test(value)) throw new Error(`The header ${name} contains a line break`)
  }
  const body = prepared.step.body === undefined ? undefined : fill(prepared.step.body, values)
  if (body !== undefined && Buffer.byteLength(body, "utf8") > 1024 * 1024)
    throw new Error("The request body exceeds 1 MiB after substitution")
  return {
    url: target.href,
    method: prepared.method,
    headers: lease.inject(target, headers),
    ...(body === undefined ? {} : { body }),
    timeout_ms: prepared.timeout_ms,
    redirects: 0,
  }
}

function extract(step: Step, reply: Reply, lease: ForkCyberWebSession.Lease) {
  const values: Record<string, string> = {}
  for (const item of step.extract ?? []) {
    if (item.source === "cookie") {
      const value = lease.cookie(item.selector!)
      if (value === undefined) throw new Error(`The cookie ${item.selector} was not present`)
      values[item.name] = value
      continue
    }
    const observed = observe(item.source, item.selector, reply)
    if (!observed.found)
      throw new Error(`Extraction ${item.name} failed: ${observed.reason ?? "the value was not present"}`)
    if (observed.value.length > 8192) throw new Error(`Extraction ${item.name} exceeded 8192 characters`)
    values[item.name] = observed.value
  }
  return values
}

function evaluate(step: Step, reply: Reply, values: ReadonlyMap<string, string>): AssertionResult[] {
  return (step.assert ?? []).map((assertion) => {
    const expected = assertion.expected === undefined ? undefined : fill(assertion.expected, values)
    const observed = observe(assertion.source, assertion.selector, reply)
    return {
      source: assertion.source,
      selector: assertion.selector ?? null,
      operator: assertion.operator,
      passed: matches(assertion.operator, observed, expected),
      ...(observed.reason === undefined ? {} : { reason: observed.reason }),
    }
  })
}

function matches(operator: Assert["operator"], observed: Observed, expected: string | undefined) {
  if (!observed.found) return false
  if (operator === "exists") return true
  if (operator === "equals") return observed.value === expected
  if (operator === "contains") return observed.value.includes(expected ?? "")
  return !observed.value.includes(expected ?? "")
}

const decodeJson = Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Json))

function observe(source: Assert["source"], selector: string | undefined, reply: Reply): Observed {
  if (source === "status") return { found: true, value: String(reply.status) }
  if (source === "body") return { found: true, value: reply.body }
  if (source === "header") {
    const value = header(reply, selector!)
    return value === undefined ? { found: false, value: "", reason: "the header is absent" } : { found: true, value }
  }
  const parsed = decodeJson(reply.body)
  if (Option.isNone(parsed)) return { found: false, value: "", reason: "the response body is not JSON" }
  const selected = select(parsed.value, selector!)
  if (!selected.found) return { found: false, value: "", reason: "the JSON selector was not found" }
  const value = scalar(selected.value)
  return value === undefined
    ? { found: false, value: "", reason: "the selected JSON value is not a scalar" }
    : { found: true, value }
}

function select(value: typeof Schema.Json.Type, selector: string) {
  let current = value
  for (const part of selector.split(".")) {
    if (current === null || typeof current !== "object") return { found: false as const, value: null }
    if (Array.isArray(current)) {
      const index = /^(0|[1-9][0-9]*)$/.test(part) ? Number(part) : -1
      if (index < 0 || index >= current.length) return { found: false as const, value: null }
      current = current[index]!
      continue
    }
    if (!object(current)) return { found: false as const, value: null }
    if (!Object.prototype.hasOwnProperty.call(current, part)) return { found: false as const, value: null }
    current = current[part]!
  }
  return { found: true as const, value: current }
}

function object(value: typeof Schema.Json.Type): value is { readonly [key: string]: typeof Schema.Json.Type } {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

function scalar(value: typeof Schema.Json.Type) {
  if (typeof value === "string") return value
  if (typeof value === "number" && Number.isFinite(value)) return String(value)
  if (typeof value === "boolean") return String(value)
  return undefined
}

function header(reply: Reply, name: string) {
  const lower = name.toLowerCase()
  for (let index = 0; index + 1 < reply.headers.length; index += 2)
    if (reply.headers[index]!.toLowerCase() === lower) return reply.headers[index + 1]
  return undefined
}

const placeholder = /\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}/g

function fill(text: string, values: ReadonlyMap<string, string>) {
  return text.replace(placeholder, (match, name: string) => values.get(name) ?? match)
}

// A path placeholder is one segment. Encoding keeps a value from adding a parameter or a fragment, and the two
// dot segments are refused because the URL parser normalises them into a parent path even when percent-encoded.
function fillPath(text: string, values: ReadonlyMap<string, string>) {
  return text.replace(placeholder, (match, name: string) => {
    const value = values.get(name)
    if (value === undefined) return match
    if (value === "." || value === "..") throw new Error(`Extracted value ${name} cannot be used as a path segment`)
    return encodeURIComponent(value)
  })
}

function skipped(prepared: PreparedStep, index: number): StepResult {
  return {
    index,
    name: prepared.step.name,
    method: prepared.method,
    path: prepared.path,
    status: null,
    evidence: null,
    extracted: [],
    assertions: [],
    outcome: "skipped",
    error: null,
  }
}

function failed(
  prepared: PreparedStep,
  index: number,
  error: Error,
  lease: ForkCyberWebSession.Lease,
  values: ReadonlyMap<string, string>,
  reply?: Reply,
  elapsed_ms?: number,
): StepResult {
  return {
    index,
    name: prepared.step.name,
    method: prepared.method,
    path: prepared.path,
    status: reply?.status ?? null,
    evidence: reply?.evidence ?? null,
    extracted: [],
    assertions: [],
    outcome: "error",
    error: disclose(`Step ${index} (${prepared.step.name}) failed: ${error.message}`, lease, values),
    ...(elapsed_ms === undefined ? {} : { elapsed_ms: reply?.elapsed_ms ?? elapsed_ms }),
    ...(reply?.media_type === undefined ? {} : { media_type: reply.media_type }),
    ...(reply?.bytes === undefined ? {} : { bytes: reply.bytes }),
    ...(reply?.sha256 === undefined ? {} : { sha256: reply.sha256 }),
    ...(reply?.ttfb_ms === undefined ? {} : { ttfb_ms: reply.ttfb_ms }),
    ...(reply?.response_complete === undefined ? {} : { response_complete: reply.response_complete }),
  }
}

function assertionReason(step: Step, index: number, assertions: ReadonlyArray<AssertionResult>) {
  const mismatch = assertions.find((assertion) => !assertion.passed)
  if (mismatch === undefined) return `Step ${index} (${step.name}) failed an assertion`
  const target = mismatch.selector === null ? mismatch.source : `${mismatch.source} ${mismatch.selector}`
  return `Step ${index} (${step.name}) failed ${target} ${mismatch.operator}${
    mismatch.reason === undefined ? "" : `: ${mismatch.reason}`
  }`
}

// Error text can echo a cookie, an extracted token or a URL that carried one. Exact values are replaced first;
// the shared redactor handles labelled secrets, then the result is bounded.
function disclose(message: string, lease: ForkCyberWebSession.Lease, values: ReadonlyMap<string, string>) {
  return ForkCyberRedaction.text(ForkCyberWebSession.redact(message, [...lease.secrets(), ...values.values()])).slice(
    0,
    2000,
  )
}

const stepRecovery =
  "Use steps on the session origin, apply only names an earlier step extracts, and leave transport headers to the session and the HTTP transport."

function refuse(message: string, recovery: string) {
  return new ForkCyberDiagnostics.Failure({
    category: "input",
    operation: "sequence",
    message,
    target_started: false,
    effects: "not_started",
    recovery,
  })
}
