export * as ForkCyberProxy from "./proxy.js"

import { Effect, Schema } from "effect"
import { createHash } from "node:crypto"
import http from "node:http"
import type { IncomingMessage, ServerResponse } from "node:http"
import type { Duplex } from "node:stream"
import { isIP } from "node:net"
import type { Socket } from "node:net"
import tls from "node:tls"
import { brotliDecompressSync, gunzipSync, inflateSync } from "node:zlib"
import { ForkCyberDiagnostics } from "./diagnostics.js"
import { ForkCyberHttp } from "./http.js"
import { ForkCyberRedaction } from "./redaction.js"

export const Method = Schema.Literals(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
export type Method = typeof Method.Type
export const Phase = Schema.Literals(["request", "response"])
export type Phase = typeof Phase.Type
export const Intercept = Schema.Literals(["off", "request", "response", "both"])
export type Intercept = typeof Intercept.Type

const HeaderName = Schema.String.check(Schema.isPattern(/^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/))
const HeaderValue = Schema.String.check(
  Schema.isMaxLength(8192),
  Schema.makeFilter((value) => !/[\r\n]/.test(value) || "Header values cannot contain a line break"),
)
export const HeaderEdit = Schema.Struct({ name: HeaderName, value: HeaderValue })
export type HeaderEdit = typeof HeaderEdit.Type
const base64Body = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/
export const Body = Schema.Union([
  Schema.String.check(
    Schema.isMaxLength(1024 * 1024, {
      toJsonSchema: () => ({ description: "Text body, at most 1 MiB when UTF-8 encoded." }),
    }),
  ),
  Schema.Struct({
    base64: Schema.String.check(
      Schema.isMaxLength(1398104, {
        toJsonSchema: () => ({ description: "Base64 body, at most 1 MiB after decoding." }),
      }),
      Schema.isPattern(base64Body, { toJsonSchema: () => ({ pattern: base64Body.source }) }),
    ),
  }),
])
export type Body = typeof Body.Type

export const RequestEdit = Schema.Struct({
  method: Schema.optional(Method),
  url: Schema.optional(Schema.String.check(Schema.isMaxLength(8192))),
  headers: Schema.optional(Schema.Array(HeaderEdit).check(Schema.isMaxLength(64))),
  remove_headers: Schema.optional(Schema.Array(HeaderName).check(Schema.isMaxLength(64))),
  body: Schema.optional(Body),
})
export type RequestEdit = typeof RequestEdit.Type

export const ResponseEdit = Schema.Struct({
  status: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 100, maximum: 599 }))),
  headers: Schema.optional(Schema.Array(HeaderEdit).check(Schema.isMaxLength(64))),
  remove_headers: Schema.optional(Schema.Array(HeaderName).check(Schema.isMaxLength(64))),
  body: Schema.optional(Body),
})
export type ResponseEdit = typeof ResponseEdit.Type

export const Synthetic = Schema.Struct({
  status: Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 100, maximum: 599 })),
  headers: Schema.optional(Schema.Array(HeaderEdit).check(Schema.isMaxLength(64))),
  body: Schema.optional(Body),
})
export type Synthetic = typeof Synthetic.Type

const Match = Schema.Struct({
  url_prefix: Schema.optional(Schema.String.check(Schema.isMaxLength(8192))),
  methods: Schema.optional(Schema.Array(Method).check(Schema.isMaxLength(8))),
  header: Schema.optional(
    Schema.Struct({
      name: HeaderName,
      contains: Schema.optional(Schema.String.check(Schema.isMaxLength(2048))),
    }),
  ),
  body_contains: Schema.optional(Schema.String.check(Schema.isMaxLength(4096))),
})
export const Rule = Schema.Struct({
  phase: Phase,
  match: Match,
  set_headers: Schema.optional(Schema.Array(HeaderEdit).check(Schema.isMaxLength(32))),
  remove_headers: Schema.optional(Schema.Array(HeaderName).check(Schema.isMaxLength(32))),
  replace_body: Schema.optional(
    Schema.Struct({
      search: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(4096)),
      replace: Schema.String.check(Schema.isMaxLength(8192)),
    }),
  ),
}).check(
  Schema.makeFilter(
    (value) =>
      value.set_headers !== undefined ||
      value.remove_headers !== undefined ||
      value.replace_body !== undefined ||
      "A rule needs set_headers, remove_headers or replace_body",
  ),
)
export type Rule = typeof Rule.Type

export const HistoryOutcome = Schema.Literals([
  "pending",
  "forwarded",
  "dropped",
  "synthetic",
  "timed_out",
  "error",
])
export const HistoryFilter = Schema.Struct({
  url_contains: Schema.optional(Schema.String.check(Schema.isMaxLength(2048))),
  host: Schema.optional(Schema.String.check(Schema.isMaxLength(255))),
  method: Schema.optional(Method),
  status: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 100, maximum: 599 }))),
  outcome: Schema.optional(HistoryOutcome),
  phase: Schema.optional(Phase),
  edited: Schema.optional(Schema.Boolean),
})
export type HistoryFilter = typeof HistoryFilter.Type

export type ResponseSource = "original" | "modified" | "synthetic" | "not_available"
export type RequestSource = "original" | "modified"

export type FlowSummary = {
  id: string
  phase: Phase
  method: string
  url: string
  status: number | null
  evidence: string | null
  execution: string | null
  edited_artifact: string | null
  intercepted: boolean
  edited: boolean
  request_source: RequestSource
  response_source: ResponseSource
  request_modified: boolean
  response_modified: boolean
  request_rules_applied: number[]
  response_rules_applied: number[]
  outcome: string
  error: string | null
  created_at: number
  body: {
    bytes: number
    sha256: string
    text: string | null
    truncated: boolean
  }
}

export type Flow = {
  id: string
  phase: Phase
  method: string
  url: string
  status: number | null
  headers: { name: string; value: string }[]
  body: {
    bytes: number
    sha256: string
    text: string | null
    base64: string | null
    truncated: boolean
  }
  evidence: string | null
  execution: string | null
  edited_artifact: string | null
  intercepted: boolean
  edited: boolean
  request_source: RequestSource
  response_source: ResponseSource
  request_modified: boolean
  response_modified: boolean
  request_rules_applied: number[]
  response_rules_applied: number[]
  outcome: string
  error: string | null
  created_at: number
}

export type Options = {
  directory: string
  store: ForkCyberHttp.Store
  resolve: () => Effect.Effect<ForkCyberHttp.Assessment, Error>
  intercept?: Intercept
  pause?: readonly string[]
  port?: number
  hold_ms?: number
  max_flows?: number
  upstream_ca?: string
}

export type Server = {
  readonly url: string
  readonly ca_file: string
  readonly ca_pem: string
  readonly ca_spki: string
  readonly leaf_spki: string
  readonly intercept: () => Intercept
  readonly setIntercept: (mode: Intercept) => number
  readonly status: () => {
    running: boolean
    url: string
    bind: string
    port: number
    loopback_only: boolean
    ca_file: string
    ca_spki: string
    leaf_spki: string
    intercept: Intercept
    pause: string[]
    hold_ms: number
    pending: number
    flows: number
    rules: number
    protocols: {
      supported: string[]
      unsupported: { websocket: number; upgrade: number; http2: number; parse_error: number }
      last_unsupported: { protocol: string; detail: string; at: number } | null
    }
  }
  readonly next: (phase?: Phase, timeout_ms?: number) => Promise<Flow | null>
  readonly forward: (id: string, input: { request?: RequestEdit; response?: ResponseEdit }) => Promise<void>
  readonly drop: (id: string) => Promise<void>
  readonly respond: (id: string, response: Synthetic) => Promise<void>
  readonly rules: (rules: readonly Rule[]) => void
  readonly history: (
    offset: number,
    limit: number,
    filter?: HistoryFilter,
    detail?: "summary" | "full",
  ) => (FlowSummary | Flow)[]
  readonly get: (id: string) => Flow | undefined
  readonly stop: () => Promise<void>
}

type Decision =
  | { type: "forward"; request?: RequestEdit; response?: ResponseEdit }
  | { type: "drop" }
  | { type: "respond"; response: Synthetic }

type FlowRecord = {
  id: string
  phase: Phase
  method: Method
  url: string
  headers: [string, string][]
  body: Buffer
  status: number | null
  evidence: string | null
  execution: string | null
  edited_artifact: string | null
  intercepted: boolean
  outcome: "pending" | "forwarded" | "dropped" | "synthetic" | "timed_out" | "error"
  error: string | null
  edited: boolean
  request_modified: boolean
  response_modified: boolean
  request_rules_applied: number[]
  response_rules_applied: number[]
  response_source: ResponseSource
  compressed: boolean
  created_at: number
  settled: boolean
  handed: boolean
  timer: ReturnType<typeof setTimeout> | undefined
  decide: (decision: Decision) => void
  assessment: { owner: string; session: string; agent: string }
}

type IncomingFlow = {
  id: string
  phase: Phase
  method: Method
  url: string
  headers: [string, string][]
  body: Buffer
  status: number | null
  evidence: string | null
  execution: string | null
  edited_artifact: string | null
  compressed: boolean
  created_at: number
  request_modified?: boolean
  response_modified?: boolean
  request_rules_applied?: number[]
  response_rules_applied?: number[]
  response_source?: ResponseSource
}

type UnsupportedProtocol = {
  protocol: "websocket" | "upgrade" | "http2" | "parse_error"
  detail: string
  at: number
}

const reservedRequest = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "upgrade",
  "proxy-authorization",
  "proxy-connection",
  "keep-alive",
  "te",
  "trailer",
  "expect",
  "accept-encoding",
])
const reservedResponse = new Set([
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "proxy-connection",
  "upgrade",
  "trailer",
  "te",
  "content-encoding",
])
const hopByHop = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
])
const previewBytes = 16 * 1024

export async function start(options: Options): Promise<Server> {
  // Certificate generation pulls tsyringe and a WebCrypto polyfill. Load it only when the proxy actually starts.
  const { ForkCyberProxyCa } = await import("./proxy-ca.js")
  const ca = await ForkCyberProxyCa.load(options.directory)
  const store = options.store
  const hold = options.hold_ms ?? 120_000
  const maximumFlows = options.max_flows ?? 1000
  const maximumTunnels = 64
  const pause = options.pause ?? []
  const flows: FlowRecord[] = []
  const pending = new Map<string, FlowRecord>()
  const waiters = new Set<() => void>()
  const tunnels = new WeakMap<Socket, { host: string; port: number }>()
  const sockets = new Set<Socket>()
  let rules: Rule[] = []
  let intercept = options.intercept ?? "request"
  let activeTunnels = 0
  let stopped = false
  let port = 0
  const unsupported = { websocket: 0, upgrade: 0, http2: 0, parse_error: 0 }
  let lastUnsupported: UnsupportedProtocol | null = null
  const recordUnsupported = (protocol: UnsupportedProtocol["protocol"], detail: string) => {
    unsupported[protocol] += 1
    lastUnsupported = { protocol, detail, at: Date.now() }
  }
  const rejectProtocol = (
    socket: Duplex,
    protocol: UnsupportedProtocol["protocol"],
    detail: string,
    status: 501 | 505 | 400 = 501,
  ) => {
    recordUnsupported(protocol, detail)
    if (!socket.writable) {
      socket.destroy()
      return
    }
    const body = ForkCyberRedaction.text(detail)
    const reason = status === 505 ? "HTTP Version Not Supported" : status === 400 ? "Bad Request" : "Not Implemented"
    socket.end(
      `HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: ${Buffer.byteLength(body)}\r\nX-OpenCyber-Protocol: ${protocol}\r\n\r\n${body}`,
    )
  }

  const wake = () => {
    for (const waiter of [...waiters]) waiter()
    waiters.clear()
  }

  const settle = (flow: FlowRecord, decision: Decision) => {
    if (flow.settled) return
    if (flow.timer !== undefined) clearTimeout(flow.timer)
    flow.settled = true
    pending.delete(flow.id)
    if (decision.type === "drop") flow.outcome = "dropped"
    if (decision.type === "respond") flow.outcome = "synthetic"
    if (decision.type === "forward") flow.outcome = flow.outcome === "pending" ? "forwarded" : flow.outcome
    if (decision.type === "forward" && (decision.request !== undefined || decision.response !== undefined))
      flow.edited = true
    flow.decide(decision)
    wake()
  }

  const arm = (flow: FlowRecord) => {
    if (flow.timer !== undefined) clearTimeout(flow.timer)
    flow.timer = setTimeout(() => {
      if (flow.settled) return
      flow.outcome = "timed_out"
      settle(flow, { type: "forward" })
    }, hold)
  }

  const enqueue = async (
    assessment: { owner: string; session: string; agent: string },
    flow: IncomingFlow,
  ): Promise<{ flow: FlowRecord; decision: Promise<Decision> }> => {
    let decide!: (decision: Decision) => void
    const decision = new Promise<Decision>((resolve) => {
      decide = resolve
    })
    const record: FlowRecord = {
      ...flow,
      intercepted: true,
      outcome: "pending",
      error: null,
      edited: false,
      request_modified: flow.request_modified ?? false,
      response_modified: flow.response_modified ?? false,
      request_rules_applied: flow.request_rules_applied ?? [],
      response_rules_applied: flow.response_rules_applied ?? [],
      response_source: flow.response_source ?? "not_available",
      edited_artifact: null,
      settled: false,
      handed: false,
      timer: undefined,
      decide,
      assessment,
    }
    arm(record)
    pending.set(record.id, record)
    flows.push(record)
    trim()
    wake()
    return { flow: record, decision }
  }

  const trim = () => {
    while (flows.length > maximumFlows) {
      const index = flows.findIndex((flow) => flow.settled)
      if (index === -1) return
      flows.splice(index, 1)
    }
  }

  const requireFlow = (id: string) => {
    const flow = pending.get(id)
    if (flow === undefined)
      throw invalid(
        `Flow ${id} is not pending; it may have been forwarded, dropped or timed out`,
        "Read history to find the current state, or start a new request through the client.",
      )
    return flow
  }

  const passive = (assessment: { owner: string; session: string; agent: string }, flow: IncomingFlow): FlowRecord => {
    const record: FlowRecord = {
      ...flow,
      intercepted: false,
      outcome: "forwarded",
      error: null,
      edited: false,
      request_modified: flow.request_modified ?? false,
      response_modified: flow.response_modified ?? false,
      request_rules_applied: flow.request_rules_applied ?? [],
      response_rules_applied: flow.response_rules_applied ?? [],
      response_source: flow.response_source ?? "not_available",
      settled: true,
      handed: true,
      timer: undefined,
      decide: () => {},
      assessment,
    }
    flows.push(record)
    trim()
    return record
  }

  const server = http.createServer((request, response) => {
    void serve(request, response).catch((error: unknown) => {
      if (!response.headersSent) writeError(response, 502, message(error))
      else response.destroy()
    })
  })
  const mitm = http.createServer((request, response) => {
    void serve(request, response).catch((error: unknown) => {
      if (!response.headersSent) writeError(response, 502, message(error))
      else response.destroy()
    })
  })
  const track = (socket: Socket) => {
    sockets.add(socket)
    socket.on("close", () => sockets.delete(socket))
  }
  server.on("connection", track)
  mitm.on("connection", track)
  const rejectUpgrade = (request: IncomingMessage, socket: Duplex) => {
    const header = String(request.headers.upgrade ?? "").toLowerCase()
    const protocol: UnsupportedProtocol["protocol"] = header.includes("websocket")
      ? "websocket"
      : header.includes("h2c")
        ? "http2"
        : "upgrade"
    rejectProtocol(
      socket,
      protocol,
      `Protocol upgrade (${header || "unsupported"}) is not supported; this proxy supports HTTP/1.1 only.`,
      protocol === "http2" ? 505 : 501,
    )
    void request.resume()
  }
  server.on("upgrade", rejectUpgrade)
  mitm.on("upgrade", rejectUpgrade)
  const clientError = (error: Error, socket: Duplex) => {
    const rawPacket =
      typeof error === "object" && error !== null && "rawPacket" in error
        ? (error as { rawPacket?: unknown }).rawPacket
        : undefined
    const prefix = Buffer.isBuffer(rawPacket) ? rawPacket.toString("latin1", 0, 64) : ""
    if (prefix.startsWith("PRI * HTTP/2.0") || /HTTP\/2(?:\.0)?/i.test(error.message)) {
      rejectProtocol(socket, "http2", "HTTP/2 is not supported; this proxy supports HTTP/1.1 only.", 505)
      return
    }
    recordUnsupported("parse_error", `Unsupported or malformed HTTP/1.1 request: ${error.message}`)
    if (!socket.writable) return
    socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
  }
  server.on("clientError", clientError)
  mitm.on("clientError", clientError)
  server.on("connect", (request, socket, head) => {
    void tunnel(request, socket, head).catch(() => socket.destroy())
  })

  const resolveAssessment = async () => Effect.runPromise(options.resolve())

  const tunnel = async (request: IncomingMessage, socket: Duplex, head: Buffer) => {
    if (stopped) return socket.destroy()
    if (head.length > 0) socket.unshift(head)
    const target = connectTarget(request.url)
    if (target === undefined) {
      socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
      return
    }
    if (activeTunnels >= maximumTunnels) {
      socket.end("HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
      return
    }
    activeTunnels++
    socket.once("close", () => {
      activeTunnels--
    })
    let assessment: ForkCyberHttp.Assessment
    try {
      assessment = await resolveAssessment()
      ForkCyberHttp.authorize(new URL(`https://${formatHost(target.host)}:${target.port}/`), assessment.manifest)
    } catch (error) {
      socket.end(
        `HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\nX-OpenCyber-Reason: ${reason(error)}\r\n\r\n`,
      )
      return
    }
    try {
      const leaf = await ca.leaf(target.host)
      socket.write("HTTP/1.1 200 Connection Established\r\n\r\n")
      const context = tls.createSecureContext({ cert: leaf.certificate, key: leaf.key })
      const secure = new tls.TLSSocket(socket as Socket, {
        isServer: true,
        secureContext: context,
        ALPNProtocols: ["http/1.1"],
      })
      secure.on("error", () => socket.destroy())
      tunnels.set(secure, target)
      mitm.emit("connection", secure)
    } catch {
      socket.destroy()
    }
  }

  const serve = async (request: IncomingMessage, response: ServerResponse) => {
    if (stopped) return response.destroy()
    let target = requestTarget(request, tunnels)
    if (target === undefined) {
      writeError(response, 400, "This proxy accepts absolute HTTP requests and HTTPS CONNECT tunnels")
      return
    }
    let method = (request.method ?? "GET") as Method
    if (!Method.literals.includes(method)) {
      writeError(response, 501, `Unsupported method ${method}`)
      return
    }
    const assessment = await resolveAssessment()
    let body: Buffer
    try {
      body = await readBody(request, 1024 * 1024)
    } catch (error) {
      writeError(response, 413, message(error))
      return
    }
    let headers = rawHeaders(request)
    const requestRules = applyRules(rules, "request", target.href, method, headers, body)
    headers = requestRules.headers
    body = requestRules.body
    let requestFlow: FlowRecord | undefined
    const requestPaused = pauses(target.href, pause)
    if ((intercept === "request" || intercept === "both") && requestPaused) {
      const queued = await enqueue(assessment, {
        id: crypto.randomUUID(),
        phase: "request",
        method,
        url: target.href,
        headers,
        body,
        status: null,
        evidence: null,
        execution: null,
        edited_artifact: null,
        compressed: false,
        created_at: Date.now(),
        request_rules_applied: [...requestRules.applied],
        request_modified: requestRules.applied.length > 0,
      })
      requestFlow = queued.flow
      const decision = await queued.decision
      if (decision.type === "drop") {
        requestFlow.response_source = "not_available"
        await recordOutcome(requestFlow, "dropped")
        response.destroy()
        return
      }
      if (decision.type === "respond") {
        const synthetic = applySynthetic(decision.response)
        requestFlow.status = synthetic.status
        requestFlow.response_source = "synthetic"
        await recordOutcome(requestFlow, "synthetic", synthetic.body)
        writeResponse(response, method, synthetic.status, synthetic.headers, synthetic.body)
        return
      }
      if (decision.type === "forward" && decision.request !== undefined) {
        const edited = applyRequest(decision.request, method, target, headers, body)
        method = edited.method
        target = edited.target
        headers = edited.headers
        body = edited.body
      }
    } else {
      requestFlow = passive(assessment, {
        id: crypto.randomUUID(),
        phase: "request",
        method,
        url: target.href,
        headers,
        body,
        status: null,
        evidence: null,
        execution: null,
        edited_artifact: null,
        compressed: false,
        created_at: Date.now(),
        request_rules_applied: [...requestRules.applied],
        request_modified: requestRules.applied.length > 0,
      })
    }

    if (requestFlow) {
      requestFlow.method = method
      requestFlow.url = target.href
      requestFlow.headers = sentRequestHeaders(headers, body, target.host)
      requestFlow.body = body
      requestFlow.request_rules_applied = [...requestRules.applied]
      requestFlow.request_modified = requestFlow.edited || requestRules.applied.length > 0
      if (requestFlow.request_modified) requestFlow.edited = true
    }

    if ((method === "GET" || method === "HEAD") && body.byteLength > 0) {
      if (requestFlow) {
        requestFlow.outcome = "error"
        requestFlow.error = "GET and HEAD bodies are not supported"
        requestFlow.response_source = "not_available"
      }
      writeError(response, 400, "GET and HEAD bodies are not supported")
      return
    }
    let hops: readonly { output: string; capture: ForkCyberHttp.Capture }[]
    try {
      hops = await Effect.runPromise(
        ForkCyberHttp.run(
          store,
          options.resolve,
          {
            url: target.href,
            method,
            headers: requestHeaders(headers),
            ...(body.byteLength === 0 ? {} : { body: { base64: body.toString("base64") } }),
            redirects: 0,
            timeout_ms: 30000,
            max_bytes: 4 * 1024 * 1024,
          },
          undefined,
          {
            tool: "proxy",
            provenance: {
              capture: "proxy-mitm-v1",
              operation_class: "validation",
              flow: requestFlow?.id ?? null,
              rules: requestRules.applied,
            },
            ...(options.upstream_ca === undefined ? {} : { ca: options.upstream_ca }),
          },
        ),
      )
    } catch (error) {
      if (requestFlow) {
        requestFlow.outcome = "error"
        requestFlow.error = message(error)
        requestFlow.response_source = "not_available"
      }
      writeError(response, 502, message(error))
      return
    }
    const hop = hops[0]
    if (hop === undefined) {
      if (requestFlow) requestFlow.response_source = "not_available"
      writeError(response, 502, "The target returned no response")
      return
    }
    if (requestFlow) {
      requestFlow.status = hop.capture.status
      requestFlow.evidence = hop.output
      requestFlow.execution = hop.capture.execution
      if (requestFlow.request_modified || requestRules.applied.length > 0)
        requestFlow.edited_artifact = hop.capture.request_artifact
    }
    const artifact = await Effect.runPromise(store.readArtifact(assessment.owner, hop.capture.response_body))
    const decoded = decodeBody(pairs(hop.capture.headers), artifact.bytes)
    const decodedHeaders = decoded.headers
    let responseHeaders = decoded.headers
    let responseBody = decoded.body
    let status = hop.capture.status
    if (status === 101) {
      if (requestFlow) requestFlow.response_source = "not_available"
      writeError(response, 502, "Protocol upgrades are not supported")
      return
    }
    const responseRules = applyRules(rules, "response", target.href, method, responseHeaders, responseBody)
    responseHeaders = responseRules.headers
    responseBody = responseRules.body
    const rulesEditedBody = !responseBody.equals(decoded.body)
    const rulesEditedHeaders = JSON.stringify(responseHeaders) !== JSON.stringify(decodedHeaders)
    const rulesEditedResponse = rulesEditedBody || rulesEditedHeaders
    const compressed = decoded.compressed && !decoded.decoded && !rulesEditedBody
    let responseFlow: FlowRecord | undefined
    let responseBodyEdited = false
    if ((intercept === "response" || intercept === "both") && pauses(target.href, pause)) {
      const queued = await enqueue(assessment, {
        id: crypto.randomUUID(),
        phase: "response",
        method,
        url: target.href,
        headers: responseHeaders,
        body: responseBody,
        status,
        evidence: hop.output,
        execution: hop.capture.execution,
        edited_artifact: null,
        compressed,
        created_at: Date.now(),
        request_rules_applied: [...requestRules.applied],
        request_modified: requestFlow?.request_modified ?? requestRules.applied.length > 0,
        response_rules_applied: [...responseRules.applied],
        response_modified: rulesEditedResponse,
        response_source: rulesEditedResponse ? "modified" : "original",
      })
      responseFlow = queued.flow
      const decision = await queued.decision
      if (decision.type === "drop") {
        responseFlow.outcome = "dropped"
        responseFlow.response_source = "not_available"
        response.destroy()
        return
      }
      if (decision.type === "forward" && decision.response !== undefined) {
        if (compressed && decision.response.body !== undefined)
          throw invalid("The upstream response is compressed; forward it unmodified or replay it")
        responseBodyEdited = decision.response.body !== undefined
        const edited = applyResponse(decision.response, status, responseHeaders, responseBody)
        status = edited.status
        responseHeaders = edited.headers
        responseBody = edited.body
        responseFlow.headers = sentResponseHeaders(responseHeaders, responseBody, status, method)
        responseFlow.body = responseBody
      }
    }
    if (hop.capture.capture_truncated) {
      responseHeaders = [...responseHeaders, ["x-opencyber-truncated", "true"]]
      if (responseFlow) responseFlow.headers = sentResponseHeaders(responseHeaders, responseBody, status, method)
    }
    const visibleFlow = responseFlow ?? requestFlow
    const responseModified = responseBodyEdited || rulesEditedResponse
    if (responseFlow) {
      responseFlow.status = status
      responseFlow.evidence = hop.output
      responseFlow.execution = hop.capture.execution
    }
    for (const flow of [responseFlow, requestFlow]) {
      if (!flow) continue
      flow.response_rules_applied = [...responseRules.applied]
      flow.response_modified = responseModified
      flow.response_source = responseModified ? "modified" : "original"
      if (responseModified) flow.edited = true
    }
    if (responseBodyEdited || rulesEditedBody) {
      const edited = await Effect.runPromise(
        store.artifact(
          assessment.owner,
          hop.capture.execution,
          "proxy.response.edited",
          responseBody,
          "application/octet-stream",
        ),
      )
      if (visibleFlow && edited[0]) visibleFlow.edited_artifact = edited[0].id
    }
    writeResponse(response, method, status, responseHeaders, responseBody)
  }

  const recordOutcome = async (flow: FlowRecord, outcome: "dropped" | "synthetic", body?: Buffer) => {
    const id = crypto.randomUUID()
    const { owner, session, agent } = flow.assessment
    await Effect.runPromise(
      store.start({
        id,
        owner,
        session,
        agent,
        tool: "proxy",
        input: {
          flow: flow.id,
          phase: flow.phase,
          method: flow.method,
          url: flow.url,
          headers: flow.headers,
          outcome,
          status: flow.status,
        },
        provenance: {
          capture: "proxy-mitm-v1",
          operation_class: "validation",
          intercepted: flow.intercepted,
          outcome,
        },
      }),
    )
    const stored =
      body === undefined
        ? undefined
        : await Effect.runPromise(store.artifact(owner, id, "proxy.response.body", body, "application/octet-stream"))
    const output = await Effect.runPromise(
      store.finish(owner, id, "completed", {
        outcome,
        status: flow.status,
        bytes: body?.byteLength ?? 0,
        body: stored?.[0]?.id ?? null,
      }),
    )
    if (output[0]) flow.evidence = output[0].id
  }

  const next = async (phase?: Phase, timeout_ms = 30000): Promise<Flow | null> => {
    const deadline = Date.now() + Math.max(1, Math.min(120000, timeout_ms))
    while (!stopped) {
      const flow = flows.find((item) => (phase === undefined || item.phase === phase) && !item.handed && !item.settled)
      if (flow) {
        flow.handed = true
        arm(flow)
        return snapshot(flow)
      }
      const remaining = deadline - Date.now()
      if (remaining <= 0) return null
      await new Promise<void>((resolve) => {
        const wake = () => {
          clearTimeout(timer)
          waiters.delete(wake)
          resolve()
        }
        const timer = setTimeout(wake, remaining)
        waiters.add(wake)
      })
    }
    return null
  }

  const forward = async (id: string, input: { request?: RequestEdit; response?: ResponseEdit }) => {
    const flow = requireFlow(id)
    if (flow.phase === "response" && input.request !== undefined)
      throw invalid("A response flow accepts response edits, not request edits")
    if (flow.phase === "request" && input.response !== undefined)
      throw invalid("A request flow accepts request edits; wait for its response flow to edit the response")
    if (input.request !== undefined) validateRequestEdit(input.request, flow.method)
    if (input.response !== undefined) {
      validateResponseEdit(input.response)
      if (flow.compressed && input.response.body !== undefined)
        throw invalid("The upstream response is compressed; forward it unmodified or replay it")
    }
    settle(flow, { type: "forward", request: input.request, response: input.response })
  }

  const drop = async (id: string) => settle(requireFlow(id), { type: "drop" })
  const respond = async (id: string, response: Synthetic) => {
    const flow = requireFlow(id)
    if (flow.phase !== "request") throw invalid("A synthetic response is only available for a request flow")
    applySynthetic(response)
    settle(flow, { type: "respond", response })
  }

  const history = (
    offset: number,
    limit: number,
    filter: HistoryFilter = {},
    detail: "summary" | "full" = "full",
  ) => {
    const selected = flows
      .slice()
      .reverse()
      .filter((flow) => matchesHistory(flow, filter))
      .slice(offset, offset + limit)
    return detail === "summary"
      ? selected.map((flow) => snapshot(flow, "summary"))
      : selected.map((flow) => snapshot(flow, "full"))
  }

  const get = (id: string) => {
    const flow = flows.find((item) => item.id === id)
    return flow === undefined ? undefined : (snapshot(flow, "full") as Flow)
  }

  const stop = async () => {
    if (stopped) return
    stopped = true
    for (const flow of [...pending.values()]) {
      if (!flow.settled) {
        flow.outcome = "dropped"
        settle(flow, { type: "drop" })
      }
    }
    wake()
    await Promise.all([close(server), close(mitm)])
    for (const socket of sockets) socket.destroy()
    sockets.clear()
  }

  const address = await listen(server, options.port ?? 0)
  port = address
  return {
    url: `http://127.0.0.1:${port}`,
    ca_file: ca.file,
    ca_pem: ca.pem,
    ca_spki: ca.spki,
    leaf_spki: ca.leaf_spki,
    intercept: () => intercept,
    setIntercept: (mode) => {
      intercept = mode
      if (mode !== "off") return 0
      // Turning interception off releases what is already paused. This is the Burp behavior and avoids a
      // manual forward loop for Chrome's background traffic.
      const paused = [...pending.values()]
      for (const flow of paused) settle(flow, { type: "forward" })
      return paused.length
    },
    status: () => ({
      running: !stopped,
      url: `http://127.0.0.1:${port}`,
      bind: "127.0.0.1",
      port,
      loopback_only: true,
      ca_file: ca.file,
      ca_spki: ca.spki,
      leaf_spki: ca.leaf_spki,
      intercept,
      pause: [...pause],
      hold_ms: hold,
      pending: pending.size,
      flows: flows.length,
      rules: rules.length,
      protocols: {
        supported: ["http/1.1"],
        unsupported: { ...unsupported },
        last_unsupported: lastUnsupported,
      },
    }),
    next,
    forward,
    drop,
    respond,
    rules: (next) => {
      for (const rule of next) {
        for (const header of rule.set_headers ?? []) validateHeader(header, rule.phase === "response")
        for (const name of rule.remove_headers ?? []) validateName(name)
      }
      rules = next.map((rule) => ({
        ...rule,
        match: { ...rule.match },
        set_headers: rule.set_headers?.map((header) => ({ ...header })),
        remove_headers: rule.remove_headers?.slice(),
        replace_body: rule.replace_body === undefined ? undefined : { ...rule.replace_body },
      }))
    },
    history,
    get,
    stop,
  }
}

function snapshot(flow: FlowRecord): Flow
function snapshot(flow: FlowRecord, detail: "full"): Flow
function snapshot(flow: FlowRecord, detail: "summary"): FlowSummary
function snapshot(flow: FlowRecord, detail: "summary" | "full" = "full"): Flow | FlowSummary {
  const shown = preview(flow.body)
  const common = {
    id: flow.id,
    phase: flow.phase,
    method: flow.method,
    url: ForkCyberRedaction.text(flow.url),
    status: flow.status,
    evidence: flow.evidence,
    execution: flow.execution,
    edited_artifact: flow.edited_artifact,
    intercepted: flow.intercepted,
    edited: flow.edited,
    request_source: flow.request_modified ? ("modified" as const) : ("original" as const),
    response_source: flow.response_source,
    request_modified: flow.request_modified,
    response_modified: flow.response_modified,
    request_rules_applied: [...flow.request_rules_applied],
    response_rules_applied: [...flow.response_rules_applied],
    outcome: flow.outcome,
    error: flow.error === null ? null : ForkCyberRedaction.text(flow.error),
    created_at: flow.created_at,
  }
  if (detail === "summary") {
    return {
      ...common,
      body: {
        bytes: shown.bytes,
        sha256: shown.sha256,
        text: shown.text === null ? null : shown.text.slice(0, 512),
        truncated: shown.truncated || (shown.text?.length ?? 0) > 512,
      },
    }
  }
  return { ...common, headers: redactHeaders(flow.headers), body: shown }
}

function matchesHistory(flow: FlowRecord, filter: HistoryFilter) {
  if (filter.url_contains !== undefined && !flow.url.includes(filter.url_contains)) return false
  if (filter.host !== undefined) {
    const host = new URL(flow.url).hostname.toLowerCase()
    const entry = filter.host.toLowerCase()
    if (host !== entry && !host.endsWith(`.${entry}`)) return false
  }
  if (filter.method !== undefined && flow.method !== filter.method) return false
  if (filter.status !== undefined && flow.status !== filter.status) return false
  if (filter.outcome !== undefined && flow.outcome !== filter.outcome) return false
  if (filter.phase !== undefined && flow.phase !== filter.phase) return false
  if (filter.edited !== undefined && flow.edited !== filter.edited) return false
  return true
}

function pauses(url: string, values: readonly string[]) {
  if (values.length === 0) return true
  const lower = url.toLowerCase()
  const target = new URL(url)
  const host = target.hostname.toLowerCase()
  const authority = target.host.toLowerCase()
  return values.some((value) => {
    const entry = value.toLowerCase()
    return lower.startsWith(entry) || host === entry || authority === entry || host.endsWith(`.${entry}`)
  })
}

function preview(body: Buffer) {
  const shown = body.subarray(0, previewBytes)
  let text: string | null = null
  try {
    text = ForkCyberRedaction.text(new TextDecoder("utf-8", { fatal: true }).decode(shown))
  } catch {
    text = null
  }
  return {
    bytes: body.byteLength,
    sha256: createHash("sha256").update(body).digest("hex"),
    text,
    base64: body.byteLength <= previewBytes ? body.toString("base64") : null,
    truncated: body.byteLength > previewBytes,
  }
}

function redactHeaders(headers: readonly [string, string][]) {
  const grouped = ForkCyberRedaction.headers(headers.flat())
  const seen = new Map<string, number>()
  return headers.map(([name, value]) => {
    const lower = name.toLowerCase()
    const index = seen.get(lower) ?? 0
    seen.set(lower, index + 1)
    return { name, value: grouped[lower]?.[index] ?? value }
  })
}

function applyRequest(edit: RequestEdit, method: Method, target: URL, headers: [string, string][], body: Buffer) {
  let nextMethod = edit.method ?? method
  let nextTarget = target
  if (edit.url !== undefined) {
    const parsed = parseUrl(edit.url)
    if (parsed === undefined) throw invalid("Use an absolute HTTP(S) URL without embedded credentials or a fragment")
    nextTarget = parsed
  }
  const nextHeaders = headers.map((entry): [string, string] => [entry[0], entry[1]])
  for (const header of edit.headers ?? []) setHeader(nextHeaders, header.name, header.value, false)
  for (const name of edit.remove_headers ?? []) removeHeader(nextHeaders, name)
  const nextBody = edit.body === undefined ? body : bodyFrom(edit.body)
  if ((nextMethod === "GET" || nextMethod === "HEAD") && nextBody.byteLength > 0)
    throw invalid("GET and HEAD bodies are not supported")
  return { method: nextMethod, target: nextTarget, headers: nextHeaders, body: nextBody }
}

function applyResponse(edit: ResponseEdit, status: number, headers: [string, string][], body: Buffer) {
  const nextHeaders = headers.map((entry): [string, string] => [entry[0], entry[1]])
  for (const header of edit.headers ?? []) setHeader(nextHeaders, header.name, header.value, true)
  for (const name of edit.remove_headers ?? []) removeHeader(nextHeaders, name)
  return {
    status: edit.status ?? status,
    headers: nextHeaders,
    body: edit.body === undefined ? body : bodyFrom(edit.body),
  }
}

function applySynthetic(response: Synthetic) {
  const headers: [string, string][] = [["content-type", "text/plain; charset=utf-8"]]
  for (const header of response.headers ?? []) setHeader(headers, header.name, header.value, true)
  return {
    status: response.status,
    headers,
    body: response.body === undefined ? Buffer.alloc(0) : bodyFrom(response.body),
  }
}

function validateRequestEdit(edit: RequestEdit, method: Method) {
  if (edit.url !== undefined) {
    const parsed = parseUrl(edit.url)
    if (parsed === undefined) throw invalid("Use an absolute HTTP(S) URL without embedded credentials or a fragment")
  }
  for (const header of edit.headers ?? []) validateHeader(header, false)
  for (const name of edit.remove_headers ?? []) validateName(name)
  const nextMethod = edit.method ?? method
  if (edit.body !== undefined) {
    const body = bodyFrom(edit.body)
    if ((nextMethod === "GET" || nextMethod === "HEAD") && body.byteLength > 0)
      throw invalid("GET and HEAD bodies are not supported")
  }
}

function validateResponseEdit(edit: ResponseEdit) {
  for (const header of edit.headers ?? []) validateHeader(header, true)
  for (const name of edit.remove_headers ?? []) validateName(name)
  if (edit.body !== undefined) bodyFrom(edit.body)
}

function validateHeader(header: HeaderEdit, response: boolean) {
  validateName(header.name)
  try {
    http.validateHeaderValue(header.name, header.value)
  } catch {
    throw invalid(`The ${header.name} header value is invalid`)
  }
  if ((response ? reservedResponse : reservedRequest).has(header.name.toLowerCase()))
    throw invalid(`The transport owns the ${header.name} header`)
}

function validateName(name: string) {
  try {
    http.validateHeaderName(name)
  } catch {
    throw invalid(`The ${name} header name is invalid`)
  }
}

function bodyFrom(input: Body): Buffer {
  const body = typeof input === "string" ? Buffer.from(input) : Buffer.from(input.base64, "base64")
  if (body.byteLength > 1024 * 1024) throw invalid("Request and response bodies are limited to 1 MiB")
  return body
}

function parseUrl(value: string) {
  try {
    const parsed = new URL(value)
    if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password || parsed.hash)
      return undefined
    return parsed
  } catch {
    return undefined
  }
}

function invalid(message: string, recovery?: string) {
  return new ForkCyberDiagnostics.Failure({
    category: "input",
    operation: "proxy",
    message,
    target_started: false,
    effects: "not_started",
    recovery:
      recovery ??
      "Correct the edit and forward the flow again. The flow remains pending until it is forwarded or dropped. Omit Host, Content-Length, Transfer-Encoding and Connection; the proxy recalculates framing from the body.",
  })
}

function requestHeaders(headers: readonly [string, string][]) {
  const record: Record<string, string> = {}
  for (const [name, value] of headers) {
    const lower = name.toLowerCase()
    if (reservedRequest.has(lower) || hopByHop.has(lower)) continue
    if (lower === "cookie" && record.cookie !== undefined) record.cookie = `${record.cookie}; ${value}`
    else record[lower] = value
  }
  return record
}

// History shows the request that was actually sent, not the stale framing headers of the paused flow.
function sentRequestHeaders(headers: readonly [string, string][], body: Buffer, host: string) {
  const sent = headers
    .filter(([name]) => {
      const lower = name.toLowerCase()
      return !hopByHop.has(lower) && !["host", "content-length", "expect", "accept-encoding"].includes(lower)
    })
    .map(([name, value]): [string, string] => [name, value])
  sent.unshift(["Host", host])
  if (body.byteLength > 0) sent.push(["Content-Length", String(body.byteLength)])
  return sent
}

function sentResponseHeaders(headers: readonly [string, string][], body: Buffer, status: number, method: string) {
  const sent = headers
    .filter(([name]) => !hopByHop.has(name.toLowerCase()) && name.toLowerCase() !== "content-length")
    .map(([name, value]): [string, string] => [name, value])
  if (method !== "HEAD" && status !== 204 && status !== 304) sent.push(["Content-Length", String(body.byteLength)])
  return sent
}

function rawHeaders(request: IncomingMessage): [string, string][] {
  const headers: [string, string][] = []
  for (let index = 0; index + 1 < request.rawHeaders.length; index += 2)
    headers.push([request.rawHeaders[index]!, request.rawHeaders[index + 1]!])
  return headers
}

function pairs(values: readonly string[]): [string, string][] {
  const headers: [string, string][] = []
  for (let index = 0; index + 1 < values.length; index += 2) headers.push([values[index]!, values[index + 1]!])
  return headers
}

function requestTarget(request: IncomingMessage, tunnels: WeakMap<Socket, { host: string; port: number }>) {
  const value = request.url ?? "/"
  if (/^https?:\/\//i.test(value)) {
    const target = new URL(value)
    if (target.hash) return undefined
    return target
  }
  const tunnel = tunnels.get(request.socket)
  if (tunnel === undefined) return undefined
  if (!value.startsWith("/")) return undefined
  return new URL(`https://${formatHost(tunnel.host)}:${tunnel.port}${value}`)
}

function connectTarget(value: string | undefined) {
  if (value === undefined) return undefined
  const separator = value.lastIndexOf(":")
  if (separator <= 0) return { host: value, port: 443 }
  const host = value.slice(0, separator)
  const port = Number(value.slice(separator + 1))
  if (!Number.isInteger(port) || port <= 0 || port > 65535) return undefined
  return { host: host.replace(/^\[|\]$/g, ""), port }
}

function formatHost(host: string) {
  return isIP(host) === 6 ? `[${host}]` : host
}

function writeResponse(
  response: ServerResponse,
  method: string,
  status: number,
  headers: readonly [string, string][],
  body: Buffer,
) {
  const empty = method === "HEAD" || status === 204 || status === 304
  const cleaned = headers.filter(([name]) => {
    const lower = name.toLowerCase()
    return !hopByHop.has(lower) && (lower !== "content-length" || method === "HEAD")
  })
  if (!empty) cleaned.push(["content-length", String(body.byteLength)])
  for (const [name, value] of cleaned) {
    const lower = name.toLowerCase()
    const current = response.getHeader(lower)
    if (current === undefined) response.setHeader(lower, value)
    else if (Array.isArray(current)) response.setHeader(lower, [...current, value])
    else response.setHeader(lower, [String(current), value])
  }
  response.writeHead(status)
  response.end(empty ? undefined : body)
}

function writeError(response: ServerResponse, status: number, detail: string) {
  if (response.headersSent) {
    response.destroy()
    return
  }
  const body = Buffer.from(ForkCyberRedaction.text(detail).slice(0, 2000))
  response.setHeader("content-type", "text/plain; charset=utf-8")
  response.setHeader("content-length", String(body.byteLength))
  response.writeHead(status)
  response.end(body)
}

function decodeBody(headers: readonly [string, string][], body: Buffer) {
  const value = header(headers, "content-encoding")
  if (value === undefined || value.toLowerCase() === "identity")
    return { headers: [...headers], body, decoded: false, compressed: false }
  try {
    if (value.toLowerCase() === "gzip" || value.toLowerCase() === "x-gzip")
      return {
        headers: removeHeaderValue(headers, "content-encoding"),
        body: gunzipSync(body),
        decoded: true,
        compressed: true,
      }
    if (value.toLowerCase() === "deflate")
      return {
        headers: removeHeaderValue(headers, "content-encoding"),
        body: inflateSync(body),
        decoded: true,
        compressed: true,
      }
    if (value.toLowerCase() === "br")
      return {
        headers: removeHeaderValue(headers, "content-encoding"),
        body: brotliDecompressSync(body),
        decoded: true,
        compressed: true,
      }
  } catch {
    return { headers: [...headers], body, decoded: false, compressed: true }
  }
  return { headers: [...headers], body, decoded: false, compressed: true }
}

function header(headers: readonly [string, string][], name: string) {
  const lower = name.toLowerCase()
  for (const [key, value] of headers) if (key.toLowerCase() === lower) return value
  return undefined
}

function removeHeaderValue(headers: readonly [string, string][], name: string) {
  const lower = name.toLowerCase()
  return headers
    .filter(([key]) => key.toLowerCase() !== lower)
    .reduce<[string, string][]>((result, entry) => {
      result.push([entry[0], entry[1]])
      return result
    }, [])
}

function setHeader(headers: [string, string][], name: string, value: string, response: boolean) {
  validateHeader({ name, value }, response)
  // Set-Cookie is the one response header that legitimately repeats; an override appends instead of replacing.
  if (name.toLowerCase() !== "set-cookie") removeHeader(headers, name)
  headers.push([name, value])
}

function removeHeader(headers: [string, string][], name: string) {
  const lower = name.toLowerCase()
  for (let index = headers.length - 1; index >= 0; index--)
    if (headers[index]![0].toLowerCase() === lower) headers.splice(index, 1)
}

function applyRules(
  rules: readonly Rule[],
  phase: Phase,
  url: string,
  method: string,
  headers: readonly [string, string][],
  body: Buffer,
) {
  let nextHeaders = headers.map((entry): [string, string] => [entry[0], entry[1]])
  let nextBody = body
  const applied: number[] = []
  for (const [index, rule] of rules.entries()) {
    if (rule.phase !== phase) continue
    if (!matches(rule.match, url, method, nextHeaders, nextBody)) continue
    for (const header of rule.set_headers ?? []) setHeader(nextHeaders, header.name, header.value, phase === "response")
    for (const name of rule.remove_headers ?? []) removeHeader(nextHeaders, name)
    if (rule.replace_body !== undefined)
      nextBody = replace(nextBody, rule.replace_body.search, rule.replace_body.replace)
    applied.push(index)
  }
  return { headers: nextHeaders, body: nextBody, applied }
}

function matches(
  match: Rule["match"],
  url: string,
  method: string,
  headers: readonly [string, string][],
  body: Buffer,
) {
  if (match.url_prefix !== undefined && !url.startsWith(match.url_prefix)) return false
  if (match.methods !== undefined && !match.methods.includes(method as Method)) return false
  if (match.header !== undefined) {
    const value = header(headers, match.header.name)
    if (value === undefined) return false
    if (match.header.contains !== undefined && !value.includes(match.header.contains)) return false
  }
  if (match.body_contains !== undefined) {
    const text = utf8(body)
    if (text === undefined || !text.includes(match.body_contains)) return false
  }
  return true
}

function replace(body: Buffer, search: string, replacement: string) {
  const text = utf8(body)
  if (text === undefined) return body
  return Buffer.from(text.split(search).join(replacement))
}

function utf8(body: Buffer) {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(body)
  } catch {
    return undefined
  }
}

function readBody(request: IncomingMessage, limit: number) {
  return new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = []
    let bytes = 0
    let failed = false
    request.on("data", (chunk: Buffer) => {
      if (failed) return
      bytes += chunk.byteLength
      if (bytes > limit) {
        failed = true
        reject(new Error(`Request body exceeds ${limit} bytes`))
        return
      }
      chunks.push(chunk)
    })
    request.on("end", () => {
      if (!failed) resolve(Buffer.concat(chunks))
    })
    request.on("error", (error) => {
      if (!failed) reject(error)
    })
  })
}

function listen(server: http.Server, port: number) {
  return new Promise<number>((resolve, reject) => {
    server.once("error", reject)
    server.listen(port, "127.0.0.1", () => {
      server.off("error", reject)
      const address = server.address()
      if (address === null || typeof address === "string") reject(new Error("Expected a TCP listener"))
      else resolve(address.port)
    })
  })
}

function close(server: http.Server) {
  return new Promise<void>((resolve) => {
    server.closeAllConnections?.()
    server.close(() => resolve())
  })
}

function message(error: unknown) {
  if (error instanceof Error && error.cause instanceof Error) return error.cause.message
  return error instanceof Error ? error.message : String(error)
}

function reason(error: unknown) {
  if (error instanceof ForkCyberDiagnostics.Failure) return error.diagnostic.category
  return "configuration"
}
