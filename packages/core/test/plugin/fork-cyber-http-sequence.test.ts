import { expect, test } from "bun:test"
import { Effect, Schema } from "effect"
import { ForkCyberHttpSequence } from "@opencode/core/fork-cyber/http-sequence"
import { ForkCyberWebSession } from "@opencode/core/fork-cyber/web-session"

const origin = "https://app.example.test"
const owner = "owner"
const label = "alice"

const cipher: ForkCyberWebSession.Cipher = {
  seal: (value) => ({ nonce: "test", ciphertext: Buffer.from(value, "utf8").toString("base64") }),
  open: (sealed) => Buffer.from(sealed.ciphertext, "base64").toString("utf8"),
}

const cookie = (name: string, value: string): ForkCyberWebSession.Cookie => ({
  name,
  value,
  path: "/",
  expires: null,
  secure: false,
  http_only: true,
})

function provider(): ForkCyberWebSession.Provider & {
  records: Map<string, ForkCyberWebSession.Stored>
} {
  const records = new Map<string, ForkCyberWebSession.Stored>()
  return {
    records,
    read: (reader: string, name: string) => Effect.sync(() => records.get(`${reader}:${name}`)),
    write: (record: ForkCyberWebSession.Stored) =>
      Effect.sync(() => {
        records.set(`${record.owner}:${record.label}`, record)
      }),
  }
}

function session(
  input: { cookies?: ReadonlyArray<ForkCyberWebSession.Cookie>; headers?: Record<string, string> } = {},
) {
  const store = provider()
  const state: ForkCyberWebSession.State = {
    cookies: [...(input.cookies ?? [])],
    headers: input.headers ?? {},
  }
  store.records.set(`${owner}:${label}`, {
    owner,
    label,
    origin,
    sealed: cipher.seal(Schema.encodeSync(Schema.fromJsonString(ForkCyberWebSession.State))(state)),
    updated_at: 1,
  })
  return store
}

function executor(replies: ReadonlyArray<ForkCyberHttpSequence.Reply>) {
  const requests: ForkCyberHttpSequence.ExecutorRequest[] = []
  return {
    requests,
    run: (request: ForkCyberHttpSequence.ExecutorRequest) =>
      Effect.suspend(() => {
        requests.push(request)
        const reply = replies[requests.length - 1]
        return reply === undefined ? Effect.fail(new Error("Unexpected extra request")) : Effect.succeed(reply)
      }),
  }
}

test("a leased identity injects its jar and header values without exposing them", async () => {
  await Effect.runPromise(
    Effect.gen(function* () {
      const store = session({
        cookies: [cookie("sid", "secret-cookie-1")],
        headers: { Authorization: "Bearer secret-token-1" },
      })
      const lease = yield* ForkCyberWebSession.lease({ provider: store, cipher, owner, label, origin })
      const fake = executor([{ url: `${origin}/home`, status: 200, headers: [], body: "ok", evidence: "ev-home" }])
      const result = yield* ForkCyberHttpSequence.run(lease, fake.run, {
        steps: [{ name: "open", url: "/home" }],
      })
      expect(fake.requests).toHaveLength(1)
      expect(fake.requests[0]!.headers).toMatchObject({
        cookie: "sid=secret-cookie-1",
        authorization: "Bearer secret-token-1",
      })
      expect(result.verdict).toBe("passed")
      expect(result.extracted).toEqual([])
      expect(result.evidence).toEqual(["ev-home"])
      expect(result.lease.cookies).toEqual(["sid"])
      expect(result.lease.headers).toEqual(["authorization"])
      expect(JSON.stringify(result)).not.toContain("secret-cookie-1")
      expect(JSON.stringify(result)).not.toContain("secret-token-1")
      yield* lease.release()
      const restored = yield* ForkCyberWebSession.lease({ provider: store, cipher, owner, label, origin })
      expect(restored.describe().cookies).toEqual(["sid"])
      expect(restored.cookie("sid")).toBe("secret-cookie-1")
      yield* restored.release()
    }),
  )
})

test("a step captures a session cookie, extracts JSON values and applies them to the next request", async () => {
  await Effect.runPromise(
    Effect.gen(function* () {
      const lease = yield* ForkCyberWebSession.lease({ provider: session(), cipher, owner, label, origin })
      const fake = executor([
        {
          url: `${origin}/login`,
          status: 200,
          headers: ["Set-Cookie", "session=abc123; Path=/; HttpOnly", "Content-Type", "application/json"],
          body: JSON.stringify({ csrf: "tok-9", user: { id: 42 } }),
          evidence: "ev-login",
        },
        {
          url: `${origin}/account?id=42`,
          status: 200,
          headers: [],
          body: JSON.stringify({ ok: true }),
          evidence: "ev-account",
        },
      ])
      const result = yield* ForkCyberHttpSequence.run(lease, fake.run, {
        steps: [
          {
            name: "login",
            url: "/login",
            method: "POST",
            body: "user=alice",
            extract: [
              { name: "csrf", source: "json", selector: "csrf" },
              { name: "user_id", source: "json", selector: "user.id" },
            ],
          },
          {
            name: "account",
            url: "/account",
            apply: [
              { value: "csrf", target: "header", name: "X-CSRF-Token" },
              { value: "user_id", target: "query", name: "id" },
            ],
            assert: [
              { source: "status", operator: "equals", expected: "200" },
              { source: "json", selector: "ok", operator: "equals", expected: "true" },
            ],
          },
        ],
      })
      expect(fake.requests).toHaveLength(2)
      expect(fake.requests[1]!.url).toBe(`${origin}/account?id=42`)
      expect(fake.requests[1]!.headers).toMatchObject({
        cookie: "session=abc123",
        "x-csrf-token": "tok-9",
      })
      expect(result.verdict).toBe("passed")
      expect(result.extracted).toEqual(["csrf", "user_id"])
      expect(result.steps[0]!.extracted).toEqual(["csrf", "user_id"])
      expect(result.steps[1]!.extracted).toEqual([])
      expect(result.evidence).toEqual(["ev-login", "ev-account"])
      expect(lease.cookie("session")).toBe("abc123")
      expect(JSON.stringify(result)).not.toContain("tok-9")
      expect(JSON.stringify(result)).not.toContain("abc123")
      yield* lease.release()
    }),
  )
})

test("a failed assertion stops the sequence and leaves later steps unexecuted", async () => {
  await Effect.runPromise(
    Effect.gen(function* () {
      const lease = yield* ForkCyberWebSession.lease({ provider: session(), cipher, owner, label, origin })
      const fake = executor([{ url: `${origin}/start`, status: 200, headers: [], body: "ok", evidence: "ev-start" }])
      const result = yield* ForkCyberHttpSequence.run(lease, fake.run, {
        steps: [
          {
            name: "start",
            url: "/start",
            assert: [{ source: "status", operator: "equals", expected: "201" }],
          },
          { name: "after", url: "/after" },
        ],
      })
      expect(fake.requests).toHaveLength(1)
      expect(result.verdict).toBe("failed")
      expect(result.stopped_at).toBe(0)
      expect(result.steps).toHaveLength(2)
      expect(result.steps[0]).toMatchObject({
        outcome: "assertion_failed",
        status: 200,
        evidence: "ev-start",
      })
      expect(result.steps[0]!.assertions[0]!.passed).toBe(false)
      expect(result.steps[1]).toMatchObject({ outcome: "skipped", status: null, evidence: null })
      expect(result.reason).toContain("failed status equals")
      yield* lease.release()
    }),
  )
})

test("a step that changes origin is refused before any request", async () => {
  await Effect.runPromise(
    Effect.gen(function* () {
      const lease = yield* ForkCyberWebSession.lease({ provider: session(), cipher, owner, label, origin })
      const fake = executor([])
      const error = yield* ForkCyberHttpSequence.run(lease, fake.run, {
        steps: [
          { name: "first", url: "/one" },
          { name: "steal", url: "https://other.example.test/two" },
        ],
      }).pipe(Effect.flip)
      expect(String(error)).toContain("changes origin")
      expect(fake.requests).toHaveLength(0)
      yield* lease.release()
    }),
  )
})

test("a step cannot replace the leased identity's headers or cookie", async () => {
  await Effect.runPromise(
    Effect.gen(function* () {
      const lease = yield* ForkCyberWebSession.lease({
        provider: session({ cookies: [cookie("sid", "secret-cookie-3")] }),
        cipher,
        owner,
        label,
        origin,
      })
      const fake = executor([])
      const error = yield* ForkCyberHttpSequence.run(lease, fake.run, {
        steps: [{ name: "override", url: "/one", headers: { Cookie: "sid=attacker" } }],
      }).pipe(Effect.flip)
      expect(String(error)).toContain("reserved header cookie")
      expect(fake.requests).toHaveLength(0)
      yield* lease.release()
    }),
  )
})

test("an executor error is redacted and stops the sequence", async () => {
  await Effect.runPromise(
    Effect.gen(function* () {
      const lease = yield* ForkCyberWebSession.lease({
        provider: session({ cookies: [cookie("sid", "secret-cookie-2")] }),
        cipher,
        owner,
        label,
        origin,
      })
      const result = yield* ForkCyberHttpSequence.run(
        lease,
        () => Effect.fail(new Error("upstream rejected session=secret-cookie-2")),
        {
          steps: [
            { name: "first", url: "/one" },
            { name: "second", url: "/two" },
          ],
        },
      )
      expect(result.verdict).toBe("error")
      expect(result.stopped_at).toBe(0)
      expect(result.steps[0]!.outcome).toBe("error")
      expect(result.steps[0]!.error).toContain("[REDACTED]")
      expect(result.steps[0]!.error).not.toContain("secret-cookie-2")
      expect(result.steps[1]!.outcome).toBe("skipped")
      expect(JSON.stringify(result)).not.toContain("secret-cookie-2")
      yield* lease.release()
    }),
  )
})

test("a path placeholder cannot escape its segment", async () => {
  await Effect.runPromise(
    Effect.gen(function* () {
      const lease = yield* ForkCyberWebSession.lease({ provider: session(), cipher, owner, label, origin })
      const fake = executor([
        {
          url: `${origin}/token`,
          status: 200,
          headers: [],
          body: JSON.stringify({ id: ".." }),
          evidence: "ev-token",
        },
      ])
      const result = yield* ForkCyberHttpSequence.run(lease, fake.run, {
        steps: [
          {
            name: "token",
            url: "/token",
            extract: [{ name: "id", source: "json", selector: "id" }],
          },
          { name: "account", url: "/account/{{id}}" },
        ],
      })
      expect(fake.requests).toHaveLength(1)
      expect(result.verdict).toBe("error")
      expect(result.stopped_at).toBe(1)
      expect(result.steps[1]!.error).toContain("path segment")
      expect(result.steps[1]!.error).not.toContain("..")
      yield* lease.release()
    }),
  )
})

test("the default cipher binds the sealed state to its origin", () => {
  const key = Buffer.alloc(32, 7)
  const cipher = ForkCyberWebSession.aes(key, { owner, label, origin })
  const sealed = cipher.seal(JSON.stringify({ cookies: [], headers: {} }))
  expect(cipher.open(sealed)).toContain('"cookies"')
  const other = ForkCyberWebSession.aes(key, { owner, label, origin: "https://other.example.test" })
  expect(() => other.open(sealed)).toThrow()
})

test("the sequence bounds step count and per-step time", async () => {
  await Effect.runPromise(
    Effect.gen(function* () {
      const lease = yield* ForkCyberWebSession.lease({ provider: session(), cipher, owner, label, origin })
      const fake = executor([])
      const tooMany = yield* ForkCyberHttpSequence.run(lease, fake.run, {
        steps: Array.from({ length: 17 }, (_, index) => ({ name: `step-${index}`, url: "/" })),
      }).pipe(Effect.flip)
      expect(String(tooMany)).toContain("at most 16 steps")
      expect(fake.requests).toHaveLength(0)
      const slow = yield* ForkCyberHttpSequence.run(lease, () => Effect.never, {
        steps: [{ name: "slow", url: "/slow", timeout_ms: 25 }],
      })
      expect(slow.verdict).toBe("error")
      expect(slow.steps[0]!.error).toContain("timeout")
      expect(slow.completed_steps).toBe(0)
      expect(slow.last_completed_step).toBeNull()
      expect(slow.last_executed_step).toMatchObject({ index: 0, name: "slow", outcome: "error" })
      yield* lease.release()
    }),
  )
})

test("the sequence reports the last completed step and redacts extracted values from partial results", async () => {
  await Effect.runPromise(
    Effect.gen(function* () {
      const lease = yield* ForkCyberWebSession.lease({
        provider: session({ cookies: [cookie("sid", "cookie-secret-value")] }),
        cipher,
        owner,
        label,
        origin,
      })
      const observed: Array<{ index: number; outcome: string }> = []
      const fake = executor([
        {
          url: `${origin}/login`,
          status: 200,
          headers: ["Set-Cookie", "sid=rotated-secret; Path=/; HttpOnly"],
          body: JSON.stringify({ csrf: "csrf-secret-value" }),
          evidence: "ev-login",
          media_type: "application/json",
          bytes: 25,
          sha256: "login-sha",
          elapsed_ms: 12,
          response_complete: true,
        },
        {
          url: `${origin}/broken`,
          status: 500,
          headers: [],
          body: "boom",
          evidence: "ev-broken",
        },
        { url: `${origin}/never`, status: 200, headers: [], body: "never", evidence: "ev-never" },
      ])
      const result = yield* ForkCyberHttpSequence.run(
        lease,
        (request) => {
          const reply = fake.run(request)
          if (request.url.endsWith("/broken"))
            return reply.pipe(
              Effect.flatMap(() =>
                Effect.fail(new Error("target echoed cookie-secret-value csrf-secret-value rotated-secret")),
              ),
            )
          return reply
        },
        {
          steps: [
            {
              name: "login",
              url: "/login",
              method: "POST",
              extract: [{ name: "csrf", source: "json", selector: "csrf" }],
            },
            { name: "broken", url: "/broken" },
            { name: "never", url: "/never" },
          ],
        },
        { onStep: (step) => observed.push({ index: step.index, outcome: step.outcome }) },
      )
      expect(result.verdict).toBe("error")
      expect(result.stopped_at).toBe(1)
      expect(result.completed_steps).toBe(1)
      expect(result.last_completed_step).toEqual({
        index: 0,
        name: "login",
        method: "POST",
        path: "/login",
        outcome: "passed",
        status: 200,
      })
      expect(result.last_executed_step).toMatchObject({ index: 1, name: "broken", outcome: "error" })
      expect(result.steps[0]).toMatchObject({
        media_type: "application/json",
        bytes: 25,
        sha256: "login-sha",
        elapsed_ms: 12,
        response_complete: true,
      })
      expect(result.steps[2]!.outcome).toBe("skipped")
      expect(observed).toEqual([
        { index: 0, outcome: "passed" },
        { index: 1, outcome: "error" },
      ])
      const serialized = JSON.stringify(result)
      for (const secret of ["cookie-secret-value", "csrf-secret-value", "rotated-secret"])
        expect(serialized).not.toContain(secret)
      expect(lease.describe().cookies).toEqual(["sid"])
      expect(lease.describe()).not.toHaveProperty("headers.sid")
      yield* lease.release()
    }),
  )
})
