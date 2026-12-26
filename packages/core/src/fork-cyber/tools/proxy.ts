export * as ForkCyberProxyTools from "./proxy.js"

import { Effect, Schema } from "effect"
import path from "path"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberProxy } from "../proxy.js"
import { ForkCyberToolRuntime } from "./runtime.js"

const Action = Schema.Union([
  Schema.Struct({
    action: Schema.Literal("start"),
    port: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 1, maximum: 65535 }))),
    intercept: Schema.optional(ForkCyberProxy.Intercept),
    pause: Schema.optional(
      Schema.Array(Schema.String.check(Schema.isMaxLength(255))).check(Schema.isMaxLength(16)),
    ),
  }),
  Schema.Struct({ action: Schema.Literal("status") }),
  Schema.Struct({
    action: Schema.Literal("next"),
    phase: Schema.optional(ForkCyberProxy.Phase),
    timeout_ms: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 1, maximum: 120000 }))),
  }),
  Schema.Struct({
    action: Schema.Literal("forward"),
    flow: Schema.String,
    request: Schema.optional(ForkCyberProxy.RequestEdit),
    response: Schema.optional(ForkCyberProxy.ResponseEdit),
  }),
  Schema.Struct({ action: Schema.Literal("drop"), flow: Schema.String }),
  Schema.Struct({
    action: Schema.Literal("respond"),
    flow: Schema.String,
    ...ForkCyberProxy.Synthetic.fields,
  }),
  Schema.Struct({ action: Schema.Literal("intercept"), mode: ForkCyberProxy.Intercept }),
  Schema.Struct({
    action: Schema.Literal("rules"),
    rules: Schema.Array(ForkCyberProxy.Rule).check(Schema.isMaxLength(32)),
  }),
  Schema.Struct({
    action: Schema.Literal("history"),
    offset: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(0))),
    limit: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 1, maximum: 50 }))),
    filter: Schema.optional(ForkCyberProxy.HistoryFilter),
    detail: Schema.optional(Schema.Literals(["summary", "full"])),
  }),
  Schema.Struct({ action: Schema.Literal("get"), flow: Schema.String }),
  Schema.Struct({ action: Schema.Literal("stop") }),
])

export const register = Effect.fnUntraced(function* (runtime: ForkCyberToolRuntime.Runtime) {
  const store = runtime.store
  const global = runtime.global
  let running: ForkCyberProxy.Server | undefined

  // Keep the engine's message. Effect.tryPromise otherwise turns every rejection into "UnknownError".
  const attempt = <A>(run: () => Promise<A>) =>
    Effect.tryPromise({
      try: run,
      catch: (error) => (error instanceof Error ? error : new Error(String(error))),
    })

  yield* Effect.addFinalizer(() => attempt(() => running?.stop() ?? Promise.resolve()).pipe(Effect.orDie))

  const unavailable = () =>
    new ForkCyberDiagnostics.Failure({
      category: "configuration",
      operation: "proxy",
      message: "The intercepting proxy is not running",
      target_started: false,
      effects: "not_started",
      recovery: "Call proxy with action start first. The proxy stops when the plugin shuts down.",
    })

  yield* runtime.context.tool.transform((editor) => {
    editor.add({
      name: "proxy",
      options: { codemode: false },
      input: Action,
      description:
        'Operate a local intercepting HTTP(S) proxy and review its history. start binds 127.0.0.1 only (loopback_only true), returns proxy_url, bind, port, ca_file, ca_spki, leaf_spki, hold_ms, protocols, a browser setup object and a pause filter. The response CA private key stays in the proxy directory and is tightened to 0600 on POSIX; it is never included in evidence archives. intercept can be off, request, response or both (default request). pause is a list of hosts or URL prefixes; only matching URLs pause, and everything else forwards and is still recorded. Empty pause pauses everything. Use --noproxy "" for loopback because NO_PROXY often bypasses the proxy. Launch the client detached before calling next; in Code Mode the shell tool may not expose background, so use the host detached-process mechanism (for example PowerShell Start-Process with redirected output). Pass Start-Process -ArgumentList as one string so header values with spaces stay quoted. A foreground client blocks the turn and cannot be intercepted. When an external browser integration is already configured, run browser.pair_command first and give the operator the pairing code before running browser.command. Set intercept off while pairing, then restore request; OpenCyber does not install browser components. next waits for a paused exchange and returns its flow ID. forward resumes it; request and response headers are overrides, remove_headers removes names, and body replaces the stored body. Do not set Host, Content-Length, Transfer-Encoding or Connection: the transport owns them and recalculates framing after a body edit. drop closes the client connection. respond sends a synthetic response and never contacts the target. rules applies ordered header/body substitutions before interception, so traffic can flow unattended and be reviewed in history. history returns summaries by default and accepts filter (url_contains, host, method, status, outcome, phase, edited) and detail full; every flow reports request_source and response_source (original, modified, synthetic or not_available), request_modified, response_modified and applied rule indexes so an upstream response is distinguished from a modified or synthetic one; get returns one full flow by ID. Every forwarded hop uses the engagement scope, DNS pinning, shared max_rps and evidence capture. Headers and bodies are previews; sensitive values are redacted and the original bytes remain in evidence. A paused flow is held for hold_ms (120000 by default), then forwarded unchanged and recorded timed_out. It supports HTTP/1.1 over HTTP and HTTPS; WebSocket, h2c/HTTP/2 and other upgrade attempts receive an explicit error and are counted with parse errors in status.protocols.unsupported and last_unsupported. stop closes the listener, releases its port and drops pending flows. On Windows Schannel curl, add --ssl-no-revoke if revocation lookup fails; it does not disable chain verification. Bodies are limited to 1 MiB and responses to 4 MiB. It is local-only and lives until stop or plugin shutdown. Example: {"action":"start","pause":["app.example.test"]} then {"action":"next","phase":"request"} then {"action":"forward","flow":"...","request":{"headers":[{"name":"X-Test","value":"1"}]}}.',
      execute: (input, context) =>
        Effect.gen(function* () {
          if (input.action === "start") {
            if (running)
              return yield* Effect.fail(new Error("The intercepting proxy is already running; stop it first"))
            // Validate scope and role before binding a listener. The same assessment resolver runs for every hop.
            yield* runtime.httpAssessment(context, "proxy")
            const server = yield* attempt(() =>
              ForkCyberProxy.start({
                directory: path.join(global.data, "opencyber", "proxy"),
                store,
                resolve: () => runtime.httpAssessment(context, "proxy"),
                intercept: input.intercept ?? "request",
                pause: input.pause,
                port: input.port,
              }),
            )
            running = server
            const profile = path.join(global.data, "opencyber", "assessment-chrome")
            const extension = "https://chromewebstore.google.com/detail/mfnicocicmmlkpjnaffgihfjhdgjkdjg"
            const args = `--user-data-dir="${profile}" --proxy-server=${server.url} --proxy-bypass-list=127.0.0.1;localhost;::1 --ignore-certificate-errors-spki-list=${server.leaf_spki} --disable-quic --force-webrtc-ip-handling-policy=disable_non_proxied_udp --no-first-run --no-default-browser-check --disable-background-networking --disable-component-update --disable-sync --disable-default-apps --disable-client-side-phishing-detection --disable-domain-reliability --disable-breakpad --metrics-recording-only --disable-session-crashed-bubble --disable-features=OptimizationHints,OptimizationGuideModelDownloading,MediaRouter,Translate`
            const command =
              process.platform === "win32"
                ? `Start-Process chrome.exe -ArgumentList '${args} ${extension}'`
                : process.platform === "darwin"
                  ? `open -na "Google Chrome" --args ${args} ${extension}`
                  : `google-chrome ${args} ${extension}`
            const status = server.status()
            return {
              content: JSON.stringify({
                running: true,
                proxy_url: server.url,
                bind: status.bind,
                port: status.port,
                loopback_only: status.loopback_only,
                hold_ms: status.hold_ms,
                protocols: status.protocols,
                ca_file: server.ca_file,
                ca_pem: server.ca_pem,
                ca_spki: server.ca_spki,
                leaf_spki: server.leaf_spki,
                intercept: server.intercept(),
                pause: status.pause,
                browser: {
                  profile,
                  args: [
                    `--user-data-dir=${profile}`,
                    `--proxy-server=${server.url}`,
                    "--proxy-bypass-list=127.0.0.1;localhost;::1",
                    `--ignore-certificate-errors-spki-list=${server.leaf_spki}`,
                    "--disable-quic",
                    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--disable-background-networking",
                    "--disable-component-update",
                    "--disable-sync",
                    "--disable-default-apps",
                    "--disable-client-side-phishing-detection",
                    "--disable-domain-reliability",
                    "--disable-breakpad",
                    "--metrics-recording-only",
                    "--disable-session-crashed-bubble",
                    "--disable-features=OptimizationHints,OptimizationGuideModelDownloading,MediaRouter,Translate",
                  ],
                  command,
                  extension,
                  pair_command: "browse pair",
                  note: 'Run pair_command first, capture the pairing code, then run command and give the code to the operator. The code is valid for 10 minutes. Set intercept off while pairing an already-installed external browser extension, then set it back to request; OpenCyber never installs browser components. This keeps the proxy CA out of your personal browser. If the proxy restarts, relaunch this Chrome because its leaf key changes.',
                },
                note: 'Configure the client to use proxy_url and trust ca_file. For curl on a loopback target, pass --noproxy "" so NO_PROXY does not bypass the proxy. On Windows Schannel curl, add --ssl-no-revoke if revocation lookup fails. A paused request waits 120s before it is forwarded unchanged.',
              }),
            }
          }
          const server = running
          if (server === undefined) return yield* Effect.fail(unavailable())
          if (input.action === "status") return { content: JSON.stringify(server.status()) }
          if (input.action === "stop") {
            yield* attempt(() => server.stop())
            running = undefined
            return { content: JSON.stringify({ running: false }) }
          }
          if (input.action === "intercept") {
            const released = server.setIntercept(input.mode)
            return { content: JSON.stringify({ ...server.status(), released }) }
          }
          if (input.action === "rules") {
            yield* Effect.try({
              try: () => server.rules(input.rules),
              catch: (error) => (error instanceof Error ? error : new Error(String(error))),
            })
            return { content: JSON.stringify({ rules: input.rules.length }) }
          }
          if (input.action === "history") {
            const detail = input.detail ?? "summary"
            return {
              content: JSON.stringify({
                items: server.history(input.offset ?? 0, input.limit ?? 20, input.filter ?? {}, detail),
                limit: input.limit ?? 20,
                offset: input.offset ?? 0,
                detail,
              }),
            }
          }
          if (input.action === "get") {
            const flow = server.get(input.flow)
            if (flow === undefined)
              return yield* Effect.fail(
                new ForkCyberDiagnostics.Failure({
                  category: "input",
                  operation: "proxy",
                  message: `Flow ${input.flow} is not in history`,
                  target_started: false,
                  effects: "not_started",
                  recovery: "Use history to find a current flow ID. Old flows can be trimmed after the in-memory limit.",
                }),
              )
            return { content: JSON.stringify(flow) }
          }
          if (input.action === "next") {
            const flow = yield* attempt(() => server.next(input.phase, input.timeout_ms ?? 30000))
            return {
              content: JSON.stringify(
                flow === null
                  ? {
                      waiting: true,
                      phase: input.phase ?? null,
                      hint: 'Call next again after the client sends a request. If the client already ran, confirm it used proxy_url; with curl on a loopback target add --noproxy "".',
                    }
                  : flow,
              ),
            }
          }
          if (input.action === "forward") {
            yield* attempt(() => server.forward(input.flow, { request: input.request, response: input.response }))
            return {
              content: JSON.stringify({
                flow: input.flow,
                forwarded: true,
                edited: input.request !== undefined || input.response !== undefined,
                request_source: input.request !== undefined ? "modified" : "original",
                response_source: input.response !== undefined ? "modified" : "original",
                note: "The client response may still be in progress. Read history or wait for the client before assuming the upstream result. response_source in history distinguishes upstream original, modified and synthetic responses.",
              }),
            }
          }
          if (input.action === "drop") {
            yield* attempt(() => server.drop(input.flow))
            return { content: JSON.stringify({ flow: input.flow, dropped: true }) }
          }
          yield* attempt(() =>
            server.respond(input.flow, {
              status: input.status,
              headers: input.headers,
              body: input.body,
            }),
          )
          return {
            content: JSON.stringify({
              flow: input.flow,
              synthetic: true,
              response_source: "synthetic",
              response_modified: false,
              traffic_sent_to_target: false,
              status: input.status,
            }),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "proxy"))),
    })
  })
})

export type Action = typeof Action.Type
