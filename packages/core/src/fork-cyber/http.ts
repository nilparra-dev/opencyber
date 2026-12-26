export * as ForkCyberHttp from "./http.js"

import { Effect, Option, Schema } from "effect"
import { isUtf8 } from "node:buffer"
import { lookup } from "node:dns/promises"
import http from "node:http"
import https from "node:https"
import { BlockList, isIP } from "node:net"
import tls from "node:tls"
import { ForkCyberScope } from "./scope.js"
import { ForkCyberStore } from "./store.js"
import { ForkCyberDiagnostics } from "./diagnostics.js"
import { ForkCyberRoles } from "./roles.js"
import { ForkCyberRedaction } from "./redaction.js"

const Method = Schema.Literals(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
const base64Body = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/
export const Request = Schema.Struct({
  url: Schema.String.check(Schema.isMaxLength(8192)),
  method: Schema.optional(Method),
  headers: Schema.optional(Schema.Record(Schema.String, Schema.String)),
  body: Schema.optional(
    Schema.Union([
      // Large maxLength keywords exhaust provider grammar budgets; keep validation local.
      Schema.String.check(
        Schema.isMaxLength(1024 * 1024, {
          toJsonSchema: () => ({ description: "Text request body, at most 1 MiB when UTF-8 encoded." }),
        }),
      ),
      Schema.Struct({
        base64: Schema.String.check(
          Schema.isMaxLength(1398104, {
            toJsonSchema: () => ({ description: "Base64 request body, at most 1 MiB after decoding." }),
          }),
          // Effect 4 leaves pattern filters out of JSON Schema unless the annotation supplies one.
          Schema.isPattern(base64Body, { toJsonSchema: () => ({ pattern: base64Body.source }) }),
        ),
      }),
    ]),
  ),
  timeout_ms: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 1, maximum: 120000 }))),
  max_bytes: Schema.optional(
    Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 1, maximum: 4 * 1024 * 1024 })),
  ),
  redirects: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 0, maximum: 10 }))),
})
export type Request = typeof Request.Type
export const Tls = Schema.Struct({
  protocol: Schema.optional(Schema.NullOr(Schema.String)),
  cipher: Schema.optional(Schema.NullOr(Schema.String)),
  cipher_version: Schema.optional(Schema.NullOr(Schema.String)),
  authorized: Schema.optional(Schema.Boolean),
  authorization_error: Schema.optional(Schema.NullOr(Schema.String)),
  servername: Schema.optional(Schema.NullOr(Schema.String)),
  subject: Schema.optional(Schema.NullOr(Schema.String)),
  issuer: Schema.optional(Schema.NullOr(Schema.String)),
  valid_from: Schema.optional(Schema.NullOr(Schema.String)),
  valid_to: Schema.optional(Schema.NullOr(Schema.String)),
  san: Schema.optional(Schema.NullOr(Schema.String)),
  fingerprint256: Schema.optional(Schema.NullOr(Schema.String)),
})
export type Tls = typeof Tls.Type
export const Capture = Schema.Struct({
  format: Schema.Literal("opencyber-http-v1"),
  execution: Schema.String,
  request_artifact: Schema.String,
  response_body: Schema.String,
  url: Schema.String,
  status: Schema.Number,
  http_version: Schema.String,
  headers: Schema.Array(Schema.String),
  bytes: Schema.Number,
  sha256: Schema.String,
  address: Schema.String,
  elapsed_ms: Schema.Number,
  admitted_at: Schema.Number,
  scope: ForkCyberScope.Manifest,
  media_type: Schema.optional(Schema.String),
  family: Schema.optional(Schema.Number),
  resolved_addresses: Schema.optional(Schema.Array(Schema.Struct({ address: Schema.String, family: Schema.Number }))),
  capture_truncated: Schema.optional(Schema.Boolean),
  response_complete: Schema.optional(Schema.Boolean),
  request_method: Schema.optional(Schema.String),
  request_bytes: Schema.optional(Schema.Number),
  ttfb_ms: Schema.optional(Schema.Number),
  tls: Schema.optional(Tls),
})
export type Capture = typeof Capture.Type
export type Store = Effect.Success<ReturnType<typeof ForkCyberStore.open>>
export type Assessment = {
  owner: string
  session: string
  agent: string
  manifest: ForkCyberScope.Manifest
  call?: { message: string; id: string }
  browser?: { action: string; identity: string }
  permission?: (url: string) => Effect.Effect<void, Error>
}

export function url(value: string) {
  const parsed = new URL(value)
  if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password || parsed.hash)
    throw new Error("Use an HTTP(S) URL without embedded credentials or a fragment")
  return parsed
}

export function authorize(target: URL, manifest: ForkCyberScope.Manifest, addresses: readonly string[] = []) {
  if (manifest.unrestricted) return
  if (manifest.derived) throw ForkCyberScope.scopeFailure("Record explicit scope before making HTTP requests")
  const host = target.hostname.replace(/^\[|\]$/g, "").toLowerCase()
  const excluded = manifest.scope.excluded.map(ForkCyberScope.normalize)
  if (excluded.some((entry) => sameHost(host, entry) || matches(host, entry)))
    throw ForkCyberScope.scopeFailure("HTTP destination is excluded")
  if (addresses.some((address) => excluded.some((entry) => sameHost(address, entry) || matches(address, entry))))
    throw ForkCyberScope.scopeFailure("Resolved HTTP address is excluded")
  if (
    ![...manifest.scope.domains, ...manifest.scope.cidrs].some((entry) => ForkCyberScope.matches(host, entry)) &&
    !manifest.scope.services?.some(
      (entry) =>
        ForkCyberScope.matches(host, entry.target) &&
        entry.protocol === "tcp" &&
        entry.ports.includes(Number(target.port || (target.protocol === "https:" ? 443 : 80))) &&
        (!entry.scheme || `${entry.scheme}:` === target.protocol),
    )
  )
    throw ForkCyberScope.scopeFailure("HTTP service or scheme is outside the recorded scope")
  ForkCyberScope.authorize(
    manifest,
    host,
    "tcp",
    Number(target.port || (target.protocol === "https:" ? 443 : 80)),
    addresses,
  )
}

export type RunOptions = {
  tool?: string
  provenance?: Record<string, unknown>
  ca?: string
}

export const run = (
  store: Store,
  resolve: () => Effect.Effect<Assessment, Error>,
  input: Request,
  source?: string,
  options?: RunOptions,
) =>
  Effect.gen(function* () {
    const tool = options?.tool ?? "request"
    let current = input
    const hops: { output: string; capture: Capture }[] = []
    for (let hop = 0; ; hop++) {
      const assessment = yield* resolve()
      const role = assessment.agent
      if (
        !assessment.manifest.unrestricted &&
        (!ForkCyberRoles.allowed(role, "request") ||
          (ForkCyberRoles.observeOnly(role) &&
            (!["GET", "HEAD", "OPTIONS"].includes(current.method ?? "GET") || current.body !== undefined)))
      )
        return yield* Effect.fail(
          new ForkCyberDiagnostics.Failure({
            category: "capability",
            operation: tool,
            message: `Phase ${role} permits only its allowed HTTP operations; observation requires GET, HEAD or OPTIONS without a body`,
            target_started: false,
            effects: "not_started",
            recovery:
              "Use a bodyless observation request, or create and claim an authorized assessment task for the required phase before sending it.",
            details: { phase: role, registered_agent: assessment.agent },
          }),
        )
      const id = crypto.randomUUID()
      const progress = { target_started: false, response_received: false }
      const requestArtifact = yield* store.start({
        id,
        owner: assessment.owner,
        session: assessment.session,
        agent: assessment.agent,
        tool,
        input: current,
        provenance: {
          capture: "node-http-v1",
          operation_class: "acquisition",
          url: current.url,
          runtime: process.versions.bun ? `bun/${process.versions.bun}` : `node/${process.versions.node}`,
          replayable: true,
          replay_of: source ?? null,
          redirect_from: hops.at(-1)?.output ?? null,
          call: assessment.call ?? null,
          browser: assessment.browser ?? null,
          ...options?.provenance,
          scope: assessment.manifest,
        },
      })
      const result = yield* Effect.gen(function* () {
        const target = yield* Effect.try(() => url(current.url))
        const prepared = yield* Effect.try(() => prepareRequest(current))
        yield* Effect.try(() => authorize(target, assessment.manifest))
        if (assessment.permission) yield* assessment.permission(target.href)
        // Permission questions follow the normal application lifecycle, outside the network deadline.
        return yield* Effect.gen(function* () {
          const host = target.hostname.replace(/^\[|\]$/g, "")
          const addresses = isIP(host)
            ? [{ address: host, family: isIP(host) }]
            : yield* Effect.tryPromise(() => lookup(host, { all: true, order: "ipv4first" }))
          if (!addresses.length) return yield* Effect.fail(new Error("HTTP hostname resolved to no addresses"))
          // Validate every answer and pin the selected one; the socket cannot resolve again.
          yield* Effect.try(() =>
            authorize(
              target,
              assessment.manifest,
              addresses.map((entry) => entry.address),
            ),
          )
          const admitted = yield* Effect.gen(function* () {
            while (true) {
              const latest = yield* resolve()
              yield* Effect.try(() =>
                authorize(
                  target,
                  latest.manifest,
                  addresses.map((entry) => entry.address),
                ),
              )
              const interval = Math.ceil(1000 / latest.manifest.rules_of_engagement.max_rps)
              if (!Number.isFinite(interval) || interval > 120000)
                return yield* Effect.fail(new Error("HTTP rate interval exceeds the supported request deadline"))
              const admission = yield* store.claimHttp(assessment.owner, interval)
              if (admission.status === "admitted") return { assessment: latest, at: admission.at }
              yield* Effect.sleep(admission.delay)
            }
          })
          const started = Date.now()
          progress.target_started = true
          const response = yield* Effect.tryPromise((signal) =>
            exchange(target, current, prepared, addresses[0]!.address, signal, options?.ca),
          )
          progress.response_received = true
          const body = yield* store.artifact(assessment.owner, id, "http.response.body", response.body, response.type)
          const capture: Capture = {
            format: "opencyber-http-v1",
            execution: id,
            request_artifact: requestArtifact[0]!.id,
            response_body: body[0]!.id,
            url: target.href,
            status: response.status,
            http_version: response.version,
            headers: response.headers,
            bytes: response.body.byteLength,
            sha256: ForkCyberStore.digest(response.body),
            address: addresses[0]!.address,
            family: addresses[0]!.family,
            resolved_addresses: addresses,
            media_type: response.type,
            capture_truncated: response.truncated,
            response_complete: !response.truncated,
            request_method: current.method ?? "GET",
            request_bytes: prepared.body?.byteLength ?? 0,
            ttfb_ms: response.ttfb_ms,
            ...(response.tls === undefined ? {} : { tls: response.tls }),
            elapsed_ms: Date.now() - started,
            scope: admitted.assessment.manifest,
            admitted_at: admitted.at,
          }
          const output = yield* store.finish(assessment.owner, id, "completed", capture)
          return { output: output[0]!.id, capture, location: response.location }
        }).pipe(Effect.timeout(current.timeout_ms ?? 30000))
      }).pipe(
        Effect.onInterrupt(() =>
          store
            .finish(
              assessment.owner,
              id,
              "error",
              {
                response_complete: false,
                termination: "interrupted",
                diagnostic: new ForkCyberDiagnostics.Failure({
                  category: "interruption",
                  operation: tool,
                  message: "HTTP execution interrupted",
                  target_started: progress.target_started,
                  effects: progress.target_started ? "unknown" : "not_started",
                  recovery: "Reconcile this execution before repeating a request.",
                  details: { execution: id, response_complete: false, termination: "interrupted" },
                }).diagnostic,
              },
              "interrupted",
            )
            .pipe(Effect.asVoid),
        ),
        Effect.result,
      )
      if (result._tag === "Failure") {
        const timeout = isTimeout(result.failure)
        const cause =
          result.failure instanceof Error && result.failure.cause instanceof Error
            ? result.failure.cause
            : result.failure
        const message =
          result.failure instanceof Error && result.failure.cause instanceof Error
            ? result.failure.cause.message
            : String(result.failure)
        const termination = timeout ? "timeout" : progress.response_received ? "capture_error" : "transport_error"
        const failure =
          cause instanceof ForkCyberDiagnostics.Failure
            ? cause
            : new ForkCyberDiagnostics.Failure({
                category: progress.response_received ? "capture" : "transport",
                operation: tool,
                message: timeout
                  ? `HTTP execution ${id} timed out after ${current.timeout_ms ?? 30000} ms`
                  : `HTTP execution ${id} failed: ${message}`,
                target_started: progress.target_started,
                effects: progress.target_started ? "unknown" : "not_started",
                recovery: progress.target_started
                  ? "Read evidence for this execution and reconcile possible effects before retrying."
                  : "Inspect the destination, scope, resolver and transport configuration before retrying.",
                details: {
                  execution: id,
                  response_complete: false,
                  termination,
                  ...(timeout ? { timeout_ms: current.timeout_ms ?? 30000 } : {}),
                },
              })
        yield* store.finish(
          assessment.owner,
          id,
          "error",
          { diagnostic: failure.diagnostic, response_complete: false, termination },
          timeout ? "timeout" : undefined,
        )
        return yield* Effect.fail(failure)
      }
      hops.push({ output: result.success.output, capture: result.success.capture })
      if (
        ![301, 302, 303, 307, 308].includes(result.success.capture.status) ||
        !result.success.location ||
        hop >= (input.redirects ?? 5)
      )
        return hops
      const next = yield* Effect.try(() => url(new URL(result.success.location!, current.url).href))
      const crossOrigin = next.origin !== new URL(current.url).origin
      const toGet =
        (result.success.capture.status === 303 && current.method !== "HEAD") ||
        ([301, 302].includes(result.success.capture.status) && current.method === "POST")
      if (crossOrigin && current.body && !toGet)
        return yield* Effect.fail(
          new Error(`Refused to forward a request body across origins; evidence: ${result.success.output}`),
        )
      current = {
        ...current,
        url: next.href,
        ...(crossOrigin ? { headers: {} } : {}),
        ...(toGet
          ? {
              method: "GET",
              body: undefined,
              headers: crossOrigin
                ? {}
                : Object.fromEntries(
                    Object.entries(current.headers ?? {}).filter(([key]) => !key.toLowerCase().startsWith("content-")),
                  ),
            }
          : {}),
      }
    }
  })

export const readCapture = Effect.fn(function* (store: Store, owner: string, id: string) {
  const artifact = yield* store.readArtifact(owner, id)
  if (artifact.kind !== "output") return yield* Effect.fail(new Error("Expected an HTTP output artifact"))
  return yield* Schema.decodeUnknownEffect(Schema.fromJsonString(Capture))(artifact.bytes.toString("utf8"))
})

export const replay = Effect.fn(function* (
  store: Store,
  resolve: () => Effect.Effect<Assessment, Error>,
  source: string,
  changes: Partial<Request>,
) {
  const assessment = yield* resolve()
  const capture = yield* readCapture(store, assessment.owner, source)
  const artifact = yield* store.readArtifact(assessment.owner, capture.request_artifact)
  const request = yield* Schema.decodeUnknownEffect(Schema.fromJsonString(Request))(artifact.bytes.toString("utf8"))
  if (changes.url && (yield* Effect.try(() => url(changes.url!).origin !== url(request.url).origin)))
    return yield* Effect.fail(
      new Error("Replay URL changes must stay on the original origin; use a new request for another origin"),
    )
  return yield* run(store, resolve, { ...request, ...changes }, source)
})

export const compare = Effect.fn(function* (store: Store, owner: string, left: string, right: string) {
  const first = yield* readCapture(store, owner, left)
  const second = yield* readCapture(store, owner, right)
  const readBody = (capture: Capture) =>
    store.readArtifact(owner, capture.response_body).pipe(
      Effect.map((artifact) => ({ ok: true as const, artifact })),
      Effect.catch((error) => Effect.succeed({ ok: false as const, error })),
    )
  const [firstBodyResult, secondBodyResult] = yield* Effect.all([readBody(first), readBody(second)], {
    concurrency: 2,
  })
  for (const result of [firstBodyResult, secondBodyResult])
    if (!result.ok && /integrity/i.test(String(result.error))) return yield* Effect.fail(result.error)
  const firstBody = firstBodyResult.ok ? firstBodyResult.artifact : undefined
  const secondBody = secondBodyResult.ok ? secondBodyResult.artifact : undefined
  if (firstBody && firstBody.sha256 !== first.sha256)
    return yield* Effect.fail(new Error("HTTP body does not match its captured digest"))
  if (secondBody && secondBody.sha256 !== second.sha256)
    return yield* Effect.fail(new Error("HTTP body does not match its captured digest"))

  const incomplete: Array<{ side: "left" | "right"; reasons: string[] }> = []
  const leftReasons: string[] = []
  const rightReasons: string[] = []
  if (first.capture_truncated) leftReasons.push("capture_truncated")
  if (second.capture_truncated) rightReasons.push("capture_truncated")
  if (!firstBody) leftReasons.push("body_artifact_unavailable")
  if (!secondBody) rightReasons.push("body_artifact_unavailable")
  if (leftReasons.length > 0) incomplete.push({ side: "left", reasons: leftReasons })
  if (rightReasons.length > 0) incomplete.push({ side: "right", reasons: rightReasons })

  const leftBytes = firstBody?.bytes
  const rightBytes = secondBody?.bytes
  const common = Math.min(leftBytes?.length ?? 0, rightBytes?.length ?? 0)
  const mismatch =
    leftBytes && rightBytes
      ? leftBytes.subarray(0, common).findIndex((byte, index) => byte !== rightBytes[index])
      : -1
  const firstDifferentByte =
    !leftBytes || !rightBytes ? null : mismatch !== -1 ? mismatch : leftBytes.length === rightBytes.length ? null : common

  const headerMap = (headers: readonly string[]) => {
    const redacted = ForkCyberRedaction.headers(headers)
    return Object.fromEntries(
      Object.entries(redacted)
        .map(([name, values]): [string, string[]] => [name.toLowerCase(), [...values].sort()])
        .sort(([left], [right]) => left.localeCompare(right)),
    )
  }
  const leftHeaders = headerMap(first.headers)
  const rightHeaders = headerMap(second.headers)
  const headerNames = [...new Set([...Object.keys(leftHeaders), ...Object.keys(rightHeaders)])].sort()
  const headerDifferences = headerNames.flatMap((name) => {
    const leftValues = leftHeaders[name]
    const rightValues = rightHeaders[name]
    return JSON.stringify(leftValues ?? []) === JSON.stringify(rightValues ?? [])
      ? []
      : [{ name, left: leftValues ?? null, right: rightValues ?? null }]
  })
  const exactHeaders = JSON.stringify(first.headers) === JSON.stringify(second.headers)
  // Framing headers derived from the body change when formatting changes; they are reported but do not turn a
  // whitespace-only body edit into a semantic header change.
  const framingHeaders = new Set(["content-length", "transfer-encoding"])
  const semanticHeaders = headerDifferences.every((difference) => framingHeaders.has(difference.name))
  const body = compareBodies(leftBytes, rightBytes, first.media_type, second.media_type)
  const sameStatus = first.status === second.status
  const verdict =
    incomplete.length > 0
      ? "inconclusive"
      : sameStatus && exactHeaders && body.byte_equal
        ? "identical"
        : sameStatus && semanticHeaders && body.semantic_equal === true
          ? "format_only_difference"
          : "different"
  const captureSummary = (capture: Capture) => ({
    artifact: capture.execution,
    execution: capture.execution,
    url: capture.url,
    method: capture.request_method ?? null,
    status: capture.status,
    http_version: capture.http_version,
    media_type: capture.media_type ?? null,
    bytes: capture.bytes,
    sha256: capture.sha256,
    address: capture.address,
    family: capture.family ?? null,
    resolved_addresses: capture.resolved_addresses ?? [],
    elapsed_ms: capture.elapsed_ms,
    ttfb_ms: capture.ttfb_ms ?? null,
    capture_truncated: capture.capture_truncated === true,
    response_complete: capture.response_complete ?? capture.capture_truncated !== true,
    tls: capture.tls ?? null,
  })
  return {
    left,
    right,
    status: [first.status, second.status],
    same_status: sameStatus,
    same_body: body.byte_equal,
    bytes: [first.bytes, second.bytes],
    same_headers: exactHeaders,
    same_headers_semantic: semanticHeaders,
    header_differences: headerDifferences,
    body,
    format_only_difference: verdict === "format_only_difference",
    verdict,
    complete: incomplete.length === 0,
    incomplete_captures: incomplete,
    first_different_byte: firstDifferentByte,
    captures: {
      left: { ...captureSummary(first), artifact: left },
      right: { ...captureSummary(second), artifact: right },
    },
    local: true,
    network_used: false,
    ignored: [
      "Header order and header name casing are ignored for semantic header comparison; same_headers still compares raw pairs.",
      "Framing headers content-length and transfer-encoding are reported but ignored for the semantic header verdict because body formatting changes them.",
      "JSON object key order and whitespace are ignored for semantic body comparison; same_body still compares raw captured bytes.",
      "Text line endings, trailing whitespace and surrounding whitespace are reported as format differences, not content differences.",
      "Dynamic header values such as Date or Server are reported as differences and are not interpreted as vulnerability proof.",
      ...(incomplete.length > 0 ? ["Missing or truncated capture bytes: equality applies only to the captured portion."] : []),
    ],
    interpretation:
      "Response similarity is evidence to investigate, not proof of an authorization vulnerability. Validate identities, object ownership and negative controls.",
  }
})

function compareBodies(
  left: Uint8Array | undefined,
  right: Uint8Array | undefined,
  leftType: string | undefined,
  rightType: string | undefined,
) {
  if (!left || !right)
    return {
      analysis: "inconclusive" as const,
      byte_equal: false,
      semantic_equal: null,
      format_only_difference: false,
      differences: ["body_artifact_unavailable"],
      json_difference_paths: [] as string[],
    }
  const byteEqual = Buffer.from(left).equals(Buffer.from(right))
  const base = { byte_equal: byteEqual, media_type: [leftType ?? null, rightType ?? null] }
  if (byteEqual)
    return {
      ...base,
      analysis: "bytes_identical" as const,
      semantic_equal: true,
      format_only_difference: false,
      differences: [] as string[],
      json_difference_paths: [] as string[],
    }
  const decode = (bytes: Uint8Array) => (isUtf8(bytes) ? new TextDecoder().decode(bytes) : undefined)
  const firstText = decode(left)
  const secondText = decode(right)
  if (firstText === undefined || secondText === undefined)
    return {
      ...base,
      analysis: "binary_difference" as const,
      semantic_equal: false,
      format_only_difference: false,
      differences: ["binary_bytes_changed"],
      json_difference_paths: [] as string[],
    }
  const decodeJson = Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Json))
  const firstJson = decodeJson(firstText)
  const secondJson = decodeJson(secondText)
  if (Option.isSome(firstJson) && Option.isSome(secondJson)) {
    const semanticEqual = canonicalJson(firstJson.value) === canonicalJson(secondJson.value)
    return {
      ...base,
      analysis: semanticEqual ? ("json_format_only" as const) : ("semantic_difference" as const),
      semantic_equal: semanticEqual,
      format_only_difference: semanticEqual,
      differences: semanticEqual
        ? [
            ...(JSON.stringify(firstJson.value) === JSON.stringify(secondJson.value) ? [] : ["json_key_order"]),
            "json_whitespace",
          ]
        : ["json_value_changed"],
      json_difference_paths: semanticEqual ? [] : jsonDifferencePaths(firstJson.value, secondJson.value),
    }
  }
  const leftText = firstText.replace(/\r\n/g, "\n")
  const rightText = secondText.replace(/\r\n/g, "\n")
  if (leftText === rightText)
    return {
      ...base,
      analysis: "text_format_only" as const,
      semantic_equal: true,
      format_only_difference: true,
      differences: ["line_endings"],
      json_difference_paths: [] as string[],
    }
  const leftNoTrailing = leftText
    .split("\n")
    .map((line) => line.replace(/[ \t]+$/g, ""))
    .join("\n")
  const rightNoTrailing = rightText
    .split("\n")
    .map((line) => line.replace(/[ \t]+$/g, ""))
    .join("\n")
  if (leftNoTrailing === rightNoTrailing)
    return {
      ...base,
      analysis: "text_format_only" as const,
      semantic_equal: true,
      format_only_difference: true,
      differences: ["line_endings", "trailing_whitespace"],
      json_difference_paths: [] as string[],
    }
  if (leftNoTrailing.trim() === rightNoTrailing.trim())
    return {
      ...base,
      analysis: "text_format_only" as const,
      semantic_equal: true,
      format_only_difference: true,
      differences: ["surrounding_whitespace"],
      json_difference_paths: [] as string[],
    }
  if (leftNoTrailing.replace(/\s+/g, " ").trim() === rightNoTrailing.replace(/\s+/g, " ").trim())
    return {
      ...base,
      analysis: "text_format_only" as const,
      semantic_equal: true,
      format_only_difference: true,
      differences: ["whitespace"],
      json_difference_paths: [] as string[],
    }
  return {
    ...base,
    analysis: "semantic_difference" as const,
    semantic_equal: false,
    format_only_difference: false,
    differences: ["text_content_changed"],
    json_difference_paths: [] as string[],
  }
}

function canonicalJson(value: typeof Schema.Json.Type): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`
  if (value !== null && typeof value === "object") {
    const record = value as { readonly [key: string]: typeof Schema.Json.Type }
    return `{${Object.keys(record)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key]!)}`)
      .join(",")}}`
  }
  return JSON.stringify(value) ?? "null"
}

function jsonDifferencePaths(
  left: typeof Schema.Json.Type,
  right: typeof Schema.Json.Type,
  path = "$",
  depth = 0,
): string[] {
  if (depth > 8) return [`${path}:depth_limit`]
  if (left === right) return []
  if (left === null || right === null || typeof left !== "object" || typeof right !== "object") {
    if (JSON.stringify(left) === JSON.stringify(right)) return []
    return [path]
  }
  if (Array.isArray(left) !== Array.isArray(right)) return [path]
  if (Array.isArray(left) && Array.isArray(right)) {
    const length = Math.max(left.length, right.length)
    return Array.from({ length }, (_, index) =>
      jsonDifferencePaths(left[index] ?? null, right[index] ?? null, `${path}[${index}]`, depth + 1),
    )
      .flat()
      .slice(0, 32)
  }
  const leftRecord = left as Record<string, typeof Schema.Json.Type>
  const rightRecord = right as Record<string, typeof Schema.Json.Type>
  const keys = [...new Set([...Object.keys(leftRecord), ...Object.keys(rightRecord)])].sort()
  return keys
    .flatMap((key) => jsonDifferencePaths(leftRecord[key] ?? null, rightRecord[key] ?? null, `${path}.${key}`, depth + 1))
    .slice(0, 32)
}

function matches(address: string, cidr: string) {
  if (!isIP(address) || !cidr.includes("/")) return false
  const [network, prefix] = ForkCyberScope.normalize(cidr).split("/")
  const list = new BlockList()
  list.addSubnet(network!, Number(prefix), isIP(network!) === 4 ? "ipv4" : "ipv6")
  return list.check(address, isIP(address) === 4 ? "ipv4" : "ipv6")
}

function sameHost(first: string, second: string) {
  if (first === second) return true
  if (!isIP(first) || !isIP(second)) return false
  const list = new BlockList()
  list.addAddress(second, isIP(second) === 4 ? "ipv4" : "ipv6")
  return list.check(first, isIP(first) === 4 ? "ipv4" : "ipv6")
}

function prepareRequest(input: Request) {
  const headers: Record<string, string> = { "accept-encoding": "identity" }
  const seen = new Set<string>()
  if (Object.keys(input.headers ?? {}).length > 64) throw new Error("At most 64 request headers are supported")
  for (const [name, value] of Object.entries(input.headers ?? {})) {
    http.validateHeaderName(name)
    http.validateHeaderValue(name, value)
    const key = name.toLowerCase()
    if (
      seen.has(key) ||
      [
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "upgrade",
        "proxy-authorization",
        "expect",
      ].includes(key)
    )
      throw new Error(`Unsupported or duplicate HTTP header: ${name}`)
    seen.add(key)
    headers[key] = value
  }
  if (input.body !== undefined && ["GET", "HEAD"].includes(input.method ?? "GET"))
    throw new Error("GET and HEAD bodies are not supported")
  const body =
    input.body === undefined
      ? undefined
      : typeof input.body === "string"
        ? Buffer.from(input.body)
        : Buffer.from(input.body.base64, "base64")
  if ((body?.byteLength ?? 0) > 1024 * 1024) throw new Error("Request body exceeds 1 MiB")
  return { headers, body }
}

function exchange(
  target: URL,
  input: Request,
  prepared: ReturnType<typeof prepareRequest>,
  address: string,
  signal: AbortSignal,
  ca?: string,
) {
  return new Promise<{
    status: number
    version: string
    headers: string[]
    body: Buffer
    type: string
    location?: string
    truncated: boolean
    ttfb_ms: number
    tls?: Tls
  }>((resolve, reject) => {
    let done = false
    let began = Date.now()
    let ttfb = 0
    const finish = (value: {
      status: number
      version: string
      headers: string[]
      body: Buffer
      type: string
      location?: string
      truncated: boolean
      ttfb_ms: number
      tls?: Tls
    }) => {
      if (done) return
      done = true
      resolve(value)
    }
    const fail = (error: Error) => {
      if (done) return
      done = true
      reject(error)
    }
    const request = (target.protocol === "https:" ? https : http).request(
      target,
      {
        method: input.method ?? "GET",
        headers: prepared.headers,
        agent: false,
        rejectUnauthorized: true,
        ...(ca === undefined ? {} : { ca }),
        signal,
        lookup: (_hostname, options, callback) => {
          const family = isIP(address)
          if (options.all) callback(null, [{ address, family }])
          else callback(null, address, family)
        },
      },
      (response) => {
        ttfb = Date.now() - began
        const chunks: Buffer[] = []
        const limit = input.max_bytes ?? 1024 * 1024
        let bytes = 0
        const tlsMetadata = tlsInfo(response.socket)
        const snapshot = (truncated: boolean) => ({
          status: response.statusCode!,
          version: response.httpVersion,
          headers: response.rawHeaders,
          body: Buffer.concat(chunks),
          type: response.headers["content-type"] ?? "application/octet-stream",
          location: response.headers.location,
          truncated,
          ttfb_ms: ttfb,
          ...(tlsMetadata === undefined ? {} : { tls: tlsMetadata }),
        })
        response.on("data", (chunk: Buffer) => {
          if (done) return
          const remaining = limit - bytes
          if (chunk.byteLength > remaining) {
            if (remaining > 0) chunks.push(chunk.subarray(0, remaining))
            finish(snapshot(true))
            response.destroy()
            request.destroy()
            return
          }
          bytes += chunk.byteLength
          chunks.push(chunk)
        })
        response.on("error", fail)
        response.on("aborted", () => fail(new Error("HTTP response was interrupted before completion")))
        response.on("end", () => finish(snapshot(false)))
      },
    )
    began = Date.now()
    request.on("error", fail)
    request.on("upgrade", (_response, socket) => {
      socket.destroy()
      fail(new Error("Protocol upgrades are not supported"))
    })
    request.end(prepared.body)
  })
}

function tlsInfo(socket: unknown): Tls | undefined {
  if (!(socket instanceof tls.TLSSocket)) return undefined
  const peer = socket.getPeerCertificate()
  const cipher = socket.getCipher()
  return {
    protocol: socket.getProtocol() ?? null,
    cipher: cipher?.name ?? null,
    cipher_version: cipher?.version ?? null,
    authorized: socket.authorized,
    authorization_error: socket.authorizationError ? String(socket.authorizationError) : null,
    servername: typeof socket.servername === "string" ? socket.servername : null,
    subject: peer?.subject ? JSON.stringify(peer.subject) : null,
    issuer: peer?.issuer ? JSON.stringify(peer.issuer) : null,
    valid_from: peer?.valid_from ?? null,
    valid_to: peer?.valid_to ?? null,
    san: peer?.subjectaltname ?? null,
    fingerprint256: peer?.fingerprint256 ?? null,
  }
}

function isTimeout(error: unknown) {
  return (
    typeof error === "object" &&
    error !== null &&
    "_tag" in error &&
    (error as { _tag?: unknown })._tag === "TimeoutError"
  )
}
