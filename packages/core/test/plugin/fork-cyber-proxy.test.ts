import { expect, test } from "bun:test"
import { Effect } from "effect"
import fs from "node:fs/promises"
import { readFileSync } from "node:fs"
import http from "node:http"
import type { IncomingHttpHeaders } from "node:http"
import https from "node:https"
import path from "node:path"
import tls from "node:tls"
import { ForkCyberProxy } from "@opencode/core/fork-cyber/proxy"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { tmpdirScoped } from "../fixture/tmpdir"

const manifest = {
  engagement: "proxy-lab",
  authorized_by: "operator",
  authorization_ref: "fixture",
  scope: { domains: ["127.0.0.1", "localhost"], cidrs: [], excluded: [] },
  rules_of_engagement: { no_dos: true, max_rps: 100, window: "test", contact: "operator" },
}

const assessment = { owner: "owner", session: "session", agent: "build", manifest }
const resolve = () => Effect.succeed(assessment)

type Lab = { server: http.Server | https.Server; url: string }

const lab = (handler: http.RequestListener, secure = false) =>
  Effect.acquireRelease(
    Effect.promise(
      () =>
        new Promise<Lab>((done) => {
          const server = secure
            ? https.createServer(
                { key: fixture("fork-cyber-tls-key.pem"), cert: fixture("fork-cyber-tls-cert.pem") },
                handler,
              )
            : http.createServer(handler)
          server.listen(0, "127.0.0.1", () => {
            const address = server.address()
            if (!address || typeof address === "string") throw new Error("Expected TCP listener")
            done({ server, url: `${secure ? "https" : "http"}://127.0.0.1:${address.port}` })
          })
        }),
    ),
    ({ server }) =>
      Effect.promise(
        () =>
          new Promise<void>((done) => {
            server.closeAllConnections()
            server.close(() => done())
          }),
      ),
  )

const request = (
  proxy: string,
  target: string,
  input: { method?: string; headers?: Record<string, string>; body?: string } = {},
) =>
  new Promise<{ status: number; headers: IncomingHttpHeaders; body: string }>((done, fail) => {
    const address = new URL(proxy)
    const url = new URL(target)
    const body = input.body
    const outgoing = http.request(
      {
        host: address.hostname,
        port: Number(address.port),
        method: input.method ?? "GET",
        path: target,
        headers: {
          Host: url.host,
          ...(body === undefined ? {} : { "content-length": String(Buffer.byteLength(body)) }),
          ...(input.headers ?? {}),
        },
        agent: false,
      },
      (response) => {
        const chunks: Buffer[] = []
        response.on("data", (chunk: Buffer) => chunks.push(chunk))
        response.on("end", () =>
          done({ status: response.statusCode ?? 0, headers: response.headers, body: Buffer.concat(chunks).toString() }),
        )
      },
    )
    outgoing.on("error", fail)
    outgoing.end(body)
  })

const secureRequest = (
  proxy: string,
  target: string,
  ca: string,
  input: { method?: string; headers?: Record<string, string>; body?: string } = {},
) =>
  new Promise<{ status: number; headers: IncomingHttpHeaders; body: string }>((done, fail) => {
    const address = new URL(proxy)
    const url = new URL(target)
    const host = url.port === "" ? url.hostname : `${url.hostname}:${url.port}`
    const connect = http.request({
      host: address.hostname,
      port: Number(address.port),
      method: "CONNECT",
      path: host,
      headers: { Host: host },
      agent: false,
    })
    connect.on("error", fail)
    connect.on("connect", (response, socket) => {
      if (response.statusCode !== 200) {
        fail(new Error(`CONNECT returned ${response.statusCode}`))
        return
      }
      const client = tls.connect(
        {
          socket,
          ca,
          ...(url.hostname === "127.0.0.1" ? {} : { servername: url.hostname }),
        },
        () => {
          const body = input.body
          const headers = {
            Host: url.host,
            Connection: "close",
            ...(body === undefined ? {} : { "Content-Length": String(Buffer.byteLength(body)) }),
            ...(input.headers ?? {}),
          }
          client.write(
            `${input.method ?? "GET"} ${url.pathname}${url.search} HTTP/1.1\r\n${Object.entries(headers)
              .map(([name, value]) => `${name}: ${value}`)
              .join("\r\n")}\r\n\r\n${body ?? ""}`,
          )
        },
      )
      const chunks: Buffer[] = []
      let settled = false
      client.on("data", (chunk: Buffer) => {
        if (settled) return
        chunks.push(chunk)
        const data = Buffer.concat(chunks)
        const separator = data.indexOf("\r\n\r\n")
        if (separator === -1) return
        const head = data.subarray(0, separator).toString()
        const length = Number(/^content-length:\s*(\d+)$/im.exec(head)?.[1] ?? 0)
        if (data.byteLength - separator - 4 < length) return
        settled = true
        done(parse(data))
        client.destroy()
      })
      client.on("end", () => {
        if (!settled) done(parse(Buffer.concat(chunks)))
      })
      client.on("error", fail)
    })
    connect.end()
  })

function parse(input: Buffer) {
  const separator = input.indexOf("\r\n\r\n")
  const head = input.subarray(0, separator).toString()
  const body = input.subarray(separator + 4).toString()
  const [status, ...lines] = head.split("\r\n")
  const headers: IncomingHttpHeaders = {}
  for (const line of lines) {
    const at = line.indexOf(":")
    if (at === -1) continue
    headers[line.slice(0, at).toLowerCase()] = line.slice(at + 1).trim()
  }
  return { status: Number(status?.split(" ")[1] ?? 0), headers, body }
}

function fixture(name: string) {
  return readFileSync(path.resolve(import.meta.dir, "../fixture", name))
}

const open = (directory: string, store: Effect.Success<ReturnType<typeof ForkCyberStore.open>>) =>
  Effect.tryPromise(() =>
    ForkCyberProxy.start({
      directory: path.join(directory, "proxy"),
      store,
      resolve,
      intercept: "off",
    }),
  )

test("the proxy forwards plain HTTP and records evidence", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "proxy.sqlite"))
        const seen: { method: string; url: string; header: string; body: string }[] = []
        const target = yield* lab((incoming, response) => {
          const chunks: Buffer[] = []
          incoming.on("data", (chunk: Buffer) => chunks.push(chunk))
          incoming.on("end", () => {
            seen.push({
              method: incoming.method ?? "",
              url: incoming.url ?? "",
              header: String(incoming.headers["x-test"] ?? ""),
              body: Buffer.concat(chunks).toString(),
            })
            response.setHeader("x-lab", "ok")
            response.end("hello")
          })
        })
        const proxy = yield* open(tmp.path, store)
        yield* Effect.addFinalizer(() => Effect.tryPromise(() => proxy.stop()).pipe(Effect.orDie))
        expect(proxy.ca_spki).toMatch(/^[A-Za-z0-9+/]+=*$/)
        expect(proxy.leaf_spki).toMatch(/^[A-Za-z0-9+/]+=*$/)
        const reply = yield* Effect.tryPromise(() =>
          request(proxy.url, `${target.url}/hello?x=1`, {
            method: "POST",
            headers: { "x-test": "one" },
            body: "payload",
          }),
        )
        expect(reply.status).toBe(200)
        expect(reply.headers["x-lab"]).toBe("ok")
        expect(reply.body).toBe("hello")
        expect(seen).toEqual([{ method: "POST", url: "/hello?x=1", header: "one", body: "payload" }])
        expect(proxy.history(0, 10)).toMatchObject([
          {
            phase: "request",
            method: "POST",
            url: `${target.url}/hello?x=1`,
            status: 200,
            outcome: "forwarded",
            intercepted: false,
          },
        ])
        expect(proxy.history(0, 10)[0]?.evidence).toBeTruthy()
      }),
    ),
  )
})

test("the proxy pauses a request and forwards edited headers and body", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "proxy.sqlite"))
        const seen: { header: string; body: string }[] = []
        const target = yield* lab((incoming, response) => {
          const chunks: Buffer[] = []
          incoming.on("data", (chunk: Buffer) => chunks.push(chunk))
          incoming.on("end", () => {
            seen.push({
              header: String(incoming.headers["x-test"] ?? ""),
              body: Buffer.concat(chunks).toString(),
            })
            response.end("edited")
          })
        })
        const proxy = yield* open(tmp.path, store)
        yield* Effect.addFinalizer(() => Effect.tryPromise(() => proxy.stop()).pipe(Effect.orDie))
        proxy.setIntercept("request")
        const pending = Effect.runPromise(
          Effect.tryPromise(() =>
            request(proxy.url, `${target.url}/edit`, {
              method: "POST",
              headers: { "x-test": "one" },
              body: "original",
            }),
          ),
        )
        const flow = yield* Effect.promise(() => proxy.next("request", 2000))
        expect(flow).not.toBeNull()
        expect(flow).toMatchObject({ method: "POST", phase: "request", intercepted: true })
        yield* Effect.promise(() =>
          proxy.forward(flow!.id, {
            request: { headers: [{ name: "x-test", value: "two" }], body: "changed" },
          }),
        )
        const reply = yield* Effect.promise(() => pending)
        expect(reply.status).toBe(200)
        expect(reply.body).toBe("edited")
        expect(seen).toEqual([{ header: "two", body: "changed" }])
        expect(proxy.history(0, 10)[0]).toMatchObject({
          edited: true,
          outcome: "forwarded",
          status: 200,
          body: { text: "changed" },
        })
        expect(proxy.get(flow!.id)?.headers).toContainEqual({ name: "x-test", value: "two" })
        expect(proxy.history(0, 10)[0]?.edited_artifact).toBeTruthy()
      }),
    ),
  )
})

test("the proxy rejects a transport header with a clear input error and keeps the flow pending", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "proxy.sqlite"))
        const target = yield* lab((_incoming, response) => response.end("ok"))
        const proxy = yield* open(tmp.path, store)
        yield* Effect.addFinalizer(() => Effect.tryPromise(() => proxy.stop()).pipe(Effect.orDie))
        proxy.setIntercept("request")
        const pending = request(proxy.url, `${target.url}/framing`, { method: "POST" })
        const flow = yield* Effect.promise(() => proxy.next("request", 2000))
        const error = yield* Effect.promise(() =>
          proxy.forward(flow!.id, { request: { headers: [{ name: "Content-Length", value: "5" }] } }).then(
            () => undefined,
            (failure: unknown) => failure,
          ),
        )
        expect(error).toBeInstanceOf(Error)
        expect((error as Error).message).toContain("Content-Length")
        expect(proxy.status().pending).toBe(1)
        yield* Effect.promise(() => proxy.forward(flow!.id, { request: { body: "ok" } }))
        const reply = yield* Effect.promise(() => pending)
        expect(reply.status).toBe(200)
        expect(proxy.history(0, 10)[0]).toMatchObject({
          edited: true,
          outcome: "forwarded",
          body: { text: "ok" },
        })
        expect(proxy.history(0, 10)[0]?.edited_artifact).toBeTruthy()
      }),
    ),
  )
})

test("the proxy supports a synthetic response without reaching the target", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "proxy.sqlite"))
        let calls = 0
        const target = yield* lab((_incoming, response) => {
          calls++
          response.end("target")
        })
        const proxy = yield* open(tmp.path, store)
        yield* Effect.addFinalizer(() => Effect.tryPromise(() => proxy.stop()).pipe(Effect.orDie))
        proxy.setIntercept("request")
        const pending = Effect.runPromise(Effect.tryPromise(() => request(proxy.url, `${target.url}/synthetic`)))
        const flow = yield* Effect.promise(() => proxy.next("request", 2000))
        yield* Effect.promise(() =>
          proxy.respond(flow!.id, { status: 418, body: "teapot", headers: [{ name: "x-fixture", value: "yes" }] }),
        )
        const reply = yield* Effect.promise(() => pending)
        expect(reply.status).toBe(418)
        expect(reply.body).toBe("teapot")
        expect(reply.headers["x-fixture"]).toBe("yes")
        expect(calls).toBe(0)
        expect(proxy.history(0, 10)[0]).toMatchObject({ outcome: "synthetic", status: 418 })
        expect(proxy.history(0, 10)[0]?.evidence).toBeTruthy()
      }),
    ),
  )
})

test("the proxy terminates TLS with its own CA and forwards to a trusted upstream", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "proxy.sqlite"))
        const target = yield* lab((incoming, response) => {
          response.end(`secure ${incoming.url}`)
        }, true)
        const proxy = yield* Effect.tryPromise(() =>
          ForkCyberProxy.start({
            directory: path.join(tmp.path, "proxy"),
            store,
            resolve,
            intercept: "off",
            upstream_ca: fixture("fork-cyber-tls-cert.pem").toString(),
          }),
        )
        yield* Effect.addFinalizer(() => Effect.tryPromise(() => proxy.stop()).pipe(Effect.orDie))
        const reply = yield* Effect.tryPromise(() =>
          secureRequest(proxy.url, `https://localhost:${new URL(target.url).port}/secure`, proxy.ca_pem),
        )
        expect(reply.status).toBe(200)
        expect(reply.body).toBe("secure /secure")
        expect(proxy.history(0, 10)[0]).toMatchObject({ status: 200, outcome: "forwarded" })
      }),
    ),
  )
})

test("the proxy keeps the same CA across restarts", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "proxy.sqlite"))
        const first = yield* open(tmp.path, store)
        const pem = first.ca_pem
        const spki = first.ca_spki
        yield* Effect.promise(() => first.stop())
        const second = yield* open(tmp.path, store)
        yield* Effect.addFinalizer(() => Effect.tryPromise(() => second.stop()).pipe(Effect.orDie))
        expect(second.ca_pem).toBe(pem)
        expect(second.ca_spki).toBe(spki)
        expect(yield* Effect.tryPromise(() => fs.readFile(second.ca_file, "utf8"))).toBe(pem)
      }),
    ),
  )
})

test("the proxy releases pending flows when interception is turned off", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "proxy.sqlite"))
        const target = yield* lab((_incoming, response) => response.end("released"))
        const proxy = yield* open(tmp.path, store)
        yield* Effect.addFinalizer(() => Effect.tryPromise(() => proxy.stop()).pipe(Effect.orDie))
        proxy.setIntercept("request")
        const first = request(proxy.url, `${target.url}/one`)
        const second = request(proxy.url, `${target.url}/two`)
        const one = yield* Effect.promise(() => proxy.next("request", 2000))
        const two = yield* Effect.promise(() => proxy.next("request", 2000))
        expect(one).not.toBeNull()
        expect(two).not.toBeNull()
        expect(proxy.status().pending).toBe(2)
        const released = proxy.setIntercept("off")
        expect(released).toBe(2)
        expect(proxy.status().pending).toBe(0)
        expect((yield* Effect.promise(() => first)).body).toBe("released")
        expect((yield* Effect.promise(() => second)).body).toBe("released")
      }),
    ),
  )
})

test("the pause filter only holds matching hosts", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "proxy.sqlite"))
        const target = yield* lab((_incoming, response) => response.end("ok"))
        const proxy = yield* Effect.tryPromise(() =>
          ForkCyberProxy.start({
            directory: path.join(tmp.path, "proxy"),
            store,
            resolve,
            intercept: "request",
            pause: ["127.0.0.1"],
          }),
        )
        yield* Effect.addFinalizer(() => Effect.tryPromise(() => proxy.stop()).pipe(Effect.orDie))
        const port = new URL(target.url).port
        const passive = yield* Effect.tryPromise(() => request(proxy.url, `http://localhost:${port}/passive`))
        expect(passive.status).toBe(200)
        const pending = request(proxy.url, `${target.url}/paused`)
        const flow = yield* Effect.promise(() => proxy.next("request", 2000))
        expect(flow).toMatchObject({ method: "GET", url: `${target.url}/paused` })
        yield* Effect.promise(() => proxy.forward(flow!.id, {}))
        expect((yield* Effect.promise(() => pending)).status).toBe(200)
        expect(proxy.history(0, 10, { url_contains: "/passive" })[0]).toMatchObject({
          outcome: "forwarded",
          intercepted: false,
        })
      }),
    ),
  )
})

test("history supports summaries, filters and direct flow lookup", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "proxy.sqlite"))
        const target = yield* lab((_incoming, response) => response.end("ok"))
        const proxy = yield* open(tmp.path, store)
        yield* Effect.addFinalizer(() => Effect.tryPromise(() => proxy.stop()).pipe(Effect.orDie))
        const reply = yield* Effect.tryPromise(() => request(proxy.url, `${target.url}/filtered`))
        expect(reply.status).toBe(200)
        const summary = proxy.history(0, 10, { url_contains: "/filtered" }, "summary")
        expect(summary).toHaveLength(1)
        expect(summary[0]).toMatchObject({ method: "GET", status: 200, outcome: "forwarded" })
        expect(summary[0] !== undefined && "headers" in summary[0]).toBe(false)
        const flow = summary[0]!
        expect(proxy.get(flow.id)?.headers.length).toBeGreaterThan(0)
        expect(proxy.history(0, 10, { host: "127.0.0.1", status: 200 }, "summary")).toHaveLength(1)
        expect(proxy.history(0, 10, { url_contains: "/missing" }, "summary")).toHaveLength(0)
      }),
    ),
  )
})

test("the proxy drops a paused request without reaching the target", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "proxy.sqlite"))
        let calls = 0
        const target = yield* lab((_incoming, response) => {
          calls++
          response.end("target")
        })
        const proxy = yield* open(tmp.path, store)
        yield* Effect.addFinalizer(() => Effect.tryPromise(() => proxy.stop()).pipe(Effect.orDie))
        proxy.setIntercept("request")
        const pending = request(proxy.url, `${target.url}/drop`)
        const flow = yield* Effect.promise(() => proxy.next("request", 2000))
        yield* Effect.promise(() => proxy.drop(flow!.id))
        const outcome = yield* Effect.tryPromise(() =>
          pending.then(
            () => "resolved",
            () => "rejected",
          ),
        )
        expect(outcome).toBe("rejected")
        expect(calls).toBe(0)
        expect(proxy.history(0, 10)[0]).toMatchObject({ outcome: "dropped" })
        expect(proxy.history(0, 10)[0]?.evidence).toBeTruthy()
      }),
    ),
  )
})

test("the proxy pauses and edits a response before returning it to the client", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "proxy.sqlite"))
        let calls = 0
        const target = yield* lab((_incoming, response) => {
          calls++
          response.writeHead(201)
          response.end("upstream")
        })
        const proxy = yield* open(tmp.path, store)
        yield* Effect.addFinalizer(() => Effect.tryPromise(() => proxy.stop()).pipe(Effect.orDie))
        proxy.setIntercept("both")
        const pending = request(proxy.url, `${target.url}/response`)
        const incoming = yield* Effect.promise(() => proxy.next("request", 2000))
        yield* Effect.promise(() => proxy.forward(incoming!.id, {}))
        const outgoing = yield* Effect.promise(() => proxy.next("response", 2000))
        expect(outgoing).toMatchObject({ phase: "response", status: 201 })
        yield* Effect.promise(() =>
          proxy.forward(outgoing!.id, {
            response: {
              status: 202,
              headers: [{ name: "x-edited", value: "yes" }],
              body: "edited response",
            },
          }),
        )
        const reply = yield* Effect.promise(() => pending)
        expect(reply.status).toBe(202)
        expect(reply.headers["x-edited"]).toBe("yes")
        expect(reply.body).toBe("edited response")
        expect(calls).toBe(1)
        const response = proxy.get(outgoing!.id)
        expect(response).toMatchObject({
          status: 202,
          edited: true,
          outcome: "forwarded",
          body: { text: "edited response" },
        })
        expect(response?.headers).toContainEqual({ name: "Content-Length", value: "15" })
        expect(response?.edited_artifact).toBeTruthy()
      }),
    ),
  )
})

test("the proxy applies request and response rules before interception", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "proxy.sqlite"))
        let seen = ""
        const target = yield* lab((incoming, response) => {
          const chunks: Buffer[] = []
          incoming.on("data", (chunk: Buffer) => chunks.push(chunk))
          incoming.on("end", () => {
            seen = `${incoming.headers["x-test"]}:${Buffer.concat(chunks).toString()}`
            response.end("upstream")
          })
        })
        const proxy = yield* open(tmp.path, store)
        yield* Effect.addFinalizer(() => Effect.tryPromise(() => proxy.stop()).pipe(Effect.orDie))
        proxy.rules([
          {
            phase: "request",
            match: { url_prefix: target.url },
            set_headers: [{ name: "x-test", value: "rule" }],
            replace_body: { search: "original", replace: "rule-body" },
          },
          {
            phase: "response",
            match: { url_prefix: target.url },
            set_headers: [{ name: "x-rule", value: "yes" }],
            replace_body: { search: "upstream", replace: "rule-response" },
          },
        ])
        const reply = yield* Effect.tryPromise(() =>
          request(proxy.url, `${target.url}/rules`, { method: "POST", body: "original" }),
        )
        expect(seen).toBe("rule:rule-body")
        expect(reply.headers["x-rule"]).toBe("yes")
        expect(reply.body).toBe("rule-response")
      }),
    ),
  )
})

test("the proxy refuses an out-of-scope CONNECT before terminating TLS", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "proxy.sqlite"))
        const proxy = yield* Effect.tryPromise(() =>
          ForkCyberProxy.start({
            directory: path.join(tmp.path, "proxy"),
            store,
            resolve: () =>
              Effect.succeed({
                ...assessment,
                manifest: { ...manifest, scope: { domains: ["127.0.0.1"], cidrs: [], excluded: [] } },
              }),
            intercept: "off",
          }),
        )
        yield* Effect.addFinalizer(() => Effect.tryPromise(() => proxy.stop()).pipe(Effect.orDie))
        const error = yield* Effect.tryPromise({
          try: () => secureRequest(proxy.url, "https://localhost:443/", proxy.ca_pem),
          catch: (failure) => (failure instanceof Error ? failure.message : String(failure)),
        }).pipe(Effect.flip)
        expect(error).toContain("CONNECT returned 403")
      }),
    ),
  )
})
