import { expect, test } from "bun:test"
import { Database } from "bun:sqlite"
import { Effect, Exit, Schema } from "effect"
import path from "node:path"
import { ForkCyberScope } from "@opencode/core/fork-cyber/scope"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { tmpdirScoped } from "../fixture/tmpdir"

const owner = "owner"
const label = "alice"
const origin = "https://app.example.test"

const manifest = {
  engagement: "web-session-lab",
  authorized_by: "operator",
  authorization_ref: "lab-plan",
  scope: { domains: ["app.example.test"], cidrs: [], excluded: [] },
  rules_of_engagement: {
    no_dos: true,
    max_rps: 1,
    window: "test",
    contact: "operator",
    web_identities: [
      { label, origin },
      { label: "bob", origin },
    ],
  },
}

test("a web identity must be declared in the engagement", () => {
  const decoded = Schema.decodeUnknownSync(ForkCyberScope.Manifest)(manifest)
  expect(ForkCyberScope.webIdentity(decoded, label, origin)?.label).toBe(label)
  expect(ForkCyberScope.webIdentity(decoded, label, "https://other.example.test")).toBeUndefined()
  expect(ForkCyberScope.webIdentity(decoded, "bob", origin)?.label).toBe("bob")
  expect(ForkCyberScope.webIdentity(decoded, "carol", origin)).toBeUndefined()
})

test("the session store refuses expired and revoked rows", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const file = path.join(tmp.path, "evidence.sqlite")
        const store = yield* ForkCyberStore.open(file)
        const db = new Database(file)
        const now = Date.now()
        yield* store.webSession.write({
          owner,
          label,
          origin,
          sealed: { nonce: "nonce", ciphertext: "ciphertext" },
          updated_at: now,
        })
        const read = yield* store.webSession.read(owner, label)
        expect(read?.origin).toBe(origin)
        expect(yield* store.webSession.read(owner, "missing")).toBeUndefined()

        db.run("UPDATE web_session SET expires_at = 1 WHERE owner = ? AND label = ?", [owner, label])
        expect(Exit.isFailure(yield* store.webSession.read(owner, label).pipe(Effect.exit))).toBe(true)
        expect(
          Exit.isFailure(
            yield* store.webSession
              .write({ owner, label, origin, sealed: { nonce: "new", ciphertext: "new" }, updated_at: now })
              .pipe(Effect.exit),
          ),
        ).toBe(true)

        db.run("UPDATE web_session SET expires_at = ? , revoked_at = ? WHERE owner = ? AND label = ?", [
          now + 60_000,
          now,
          owner,
          label,
        ])
        expect(Exit.isFailure(yield* store.webSession.read(owner, label).pipe(Effect.exit))).toBe(true)
      }),
    ),
  )
})
