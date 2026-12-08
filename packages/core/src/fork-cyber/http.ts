export * as ForkCyberHttp from "./http.js"

import { Effect, Schema } from "effect"
import { lookup } from "node:dns/promises"
import http from "node:http"
import https from "node:https"
import { BlockList, isIP } from "node:net"
import { ForkCyberScope } from "./scope.js"
import { ForkCyberStore } from "./store.js"
import { ForkCyberDiagnostics } from "./diagnostics.js"
import { ForkCyberRoles } from "./roles.js"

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
      // A plain object is serialized as JSON. The struct above owns the reserved {base64} shape, so an oversized or
      // malformed base64 object cannot fall through to this variant.
      Schema.Record(Schema.String, Schema.Unknown).check(
        Schema.makeFilter(
          (value) =>
            !("base64" in value) ||
            "Use body_json for a JSON object that contains a base64 field, or the {base64} shape for a base64 body",
        ),
      ),
    ]),
  ),
  // Use this for top-level arrays or when the body is not an object. body and body_json are mutually exclusive.
  body_json: Schema.optional(Schema.Unknown),
  // A label for one encrypted cookie jar bound to this request's origin.
  session: Schema.optional(Schema.String.check(Schema.isPattern(/^[a-z][a-z0-9-]{0,62}$/))),
  timeout_ms: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 1, maximum: 120000 }))),
  max_bytes: Schema.optional(
    Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 1, maximum: 4 * 1024 * 1024 })),
  ),
  redirects: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 0, maximum: 10 }))),
})
export type Request = typeof Request.Type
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
    const tool = options?.tool ?? "http_request"
    let current = input
    const hops: { output: string; capture: Capture }[] = []
    for (let hop = 0; ; hop++) {
      const assessment = yield* resolve()
      const role = assessment.agent
      if (
        !assessment.manifest.unrestricted &&
        (!ForkCyberRoles.allowed(role, "http_request") ||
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
                diagnostic: new ForkCyberDiagnostics.Failure({
                  category: "interruption",
                  operation: tool,
                  message: "HTTP execution interrupted",
                  target_started: progress.target_started,
                  effects: progress.target_started ? "unknown" : "not_started",
                  recovery: "Reconcile this execution before repeating a request.",
                  details: { execution: id },
                }).diagnostic,
              },
              "interrupted",
            )
            .pipe(Effect.asVoid),
        ),
        Effect.result,
      )
      if (result._tag === "Failure") {
        const cause =
          result.failure instanceof Error && result.failure.cause instanceof Error
            ? result.failure.cause
            : result.failure
        const message =
          result.failure instanceof Error && result.failure.cause instanceof Error
            ? result.failure.cause.message
            : String(result.failure)
        const failure =
          cause instanceof ForkCyberDiagnostics.Failure
            ? cause
            : new ForkCyberDiagnostics.Failure({
                category: progress.response_received ? "capture" : "transport",
                operation: tool,
                message: `HTTP execution ${id} failed: ${message}`,
                target_started: progress.target_started,
                effects: progress.target_started ? "unknown" : "not_started",
                recovery: progress.target_started
                  ? "Read evidence for this execution and reconcile possible effects before retrying."
                  : "Inspect the destination, scope, resolver and transport configuration before retrying.",
                details: { execution: id },
              })
        yield* store.finish(assessment.owner, id, "error", { diagnostic: failure.diagnostic })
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
  if (changes.session !== undefined)
    return yield* Effect.fail(
      new Error("http_replay does not attach a session jar; repeat with http_request and the same session label"),
    )
  if (changes.url && (yield* Effect.try(() => url(changes.url!).origin !== url(request.url).origin)))
    return yield* Effect.fail(
      new Error("Replay URL changes must stay on the original origin; use a new request for another origin"),
    )
  return yield* run(store, resolve, { ...request, ...changes }, source)
})

export const compare = Effect.fn(function* (store: Store, owner: string, left: string, right: string) {
  const first = yield* readCapture(store, owner, left)
  const second = yield* readCapture(store, owner, right)
  const firstBody = yield* store.readArtifact(owner, first.response_body)
  const secondBody = yield* store.readArtifact(owner, second.response_body)
  if (firstBody.sha256 !== first.sha256 || secondBody.sha256 !== second.sha256)
    return yield* Effect.fail(new Error("HTTP body does not match its captured digest"))
  const common = Math.min(firstBody.bytes.length, secondBody.bytes.length)
  const mismatch = firstBody.bytes.subarray(0, common).findIndex((byte, index) => byte !== secondBody.bytes[index])
  return {
    left,
    right,
    status: [first.status, second.status],
    same_status: first.status === second.status,
    same_body: first.sha256 === second.sha256,
    bytes: [first.bytes, second.bytes],
    same_headers: JSON.stringify(first.headers) === JSON.stringify(second.headers),
    first_different_byte: mismatch !== -1 ? mismatch : first.bytes === second.bytes ? null : common,
    interpretation:
      "Response similarity is evidence to investigate, not proof of an authorization vulnerability. Validate identities, object ownership and negative controls.",
  }
})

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
  if (input.body !== undefined && input.body_json !== undefined) throw new Error("Use body or body_json, not both")
  if ((input.body !== undefined || input.body_json !== undefined) && ["GET", "HEAD"].includes(input.method ?? "GET"))
    throw new Error("GET and HEAD bodies are not supported")
  const encoded =
    typeof input.body === "object" &&
    input.body !== null &&
    "base64" in input.body &&
    typeof input.body.base64 === "string"
      ? input.body.base64
      : undefined
  const base64 = encoded !== undefined && Object.keys(input.body as Record<string, unknown>).length === 1
  const json = input.body_json !== undefined || (typeof input.body === "object" && input.body !== null && !base64)
  const body =
    input.body === undefined
      ? input.body_json === undefined
        ? undefined
        : Buffer.from(JSON.stringify(input.body_json))
      : typeof input.body === "string"
        ? Buffer.from(input.body)
        : base64
          ? Buffer.from(encoded!, "base64")
          : Buffer.from(JSON.stringify(input.body))
  if (json) {
    const contentType = headers["content-type"]
    if (contentType === undefined) headers["content-type"] = "application/json"
    else if (!contentType.toLowerCase().includes("application/json"))
      throw new Error("A JSON body requires Content-Type: application/json; pass a string for other content types")
  }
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
  }>((resolve, reject) => {
    let done = false
    const finish = (value: {
      status: number
      version: string
      headers: string[]
      body: Buffer
      type: string
      location?: string
      truncated: boolean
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
        const chunks: Buffer[] = []
        const limit = input.max_bytes ?? 1024 * 1024
        let bytes = 0
        const snapshot = (truncated: boolean) => ({
          status: response.statusCode!,
          version: response.httpVersion,
          headers: response.rawHeaders,
          body: Buffer.concat(chunks),
          type: response.headers["content-type"] ?? "application/octet-stream",
          location: response.headers.location,
          truncated,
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
    request.on("error", fail)
    request.on("upgrade", (_response, socket) => {
      socket.destroy()
      fail(new Error("Protocol upgrades are not supported"))
    })
    request.end(prepared.body)
  })
}
