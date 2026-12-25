import { expect, test } from "bun:test"
import { Database } from "bun:sqlite"
import { Effect, Exit, Schema } from "effect"
import { mkdir, rm, writeFile } from "node:fs/promises"
import path from "node:path"
import { ForkCyberScope } from "@opencode/core/fork-cyber/scope"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { ForkCyberStoreWebSession } from "@opencode/core/fork-cyber/store-web-session"
import { ForkCyberWebSession } from "@opencode/core/fork-cyber/web-session"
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

test("one audit cannot read or restore another audit's sealed web session state", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const file = path.join(tmp.path, "evidence.sqlite")
        const store = yield* ForkCyberStore.open(file)
        const state = path.join(tmp.path, "state")
        const key = yield* ForkCyberStoreWebSession.loadKey(state)
        const auditA = "audit-a"
        const auditB = "audit-b"
        const now = Date.now()
        const open = (audit: string, name: string) =>
          ForkCyberWebSession.lease({
            provider: store.webSession,
            cipher: ForkCyberWebSession.aes(key, { owner: audit, label: name, origin }),
            owner: audit,
            label: name,
            origin,
          })

        const a = yield* open(auditA, label)
        a.capture(new URL(origin), ["Set-Cookie", "sid=secret-owner-a; Path=/; HttpOnly"], now)
        yield* a.release()
        expect((yield* store.webSession.read(auditA, label))?.owner).toBe(auditA)
        expect(yield* store.webSession.read(auditB, label)).toBeUndefined()

        const b = yield* open(auditB, label)
        expect(b.describe()).toMatchObject({ label, origin, headers: [], cookies: [], restored: false })
        expect(b.cookie("sid", now)).toBeUndefined()
        b.capture(new URL(origin), ["Set-Cookie", "sid=secret-owner-b; Path=/; HttpOnly"], now)
        yield* b.release()

        const restoredA = yield* open(auditA, label)
        expect(restoredA.cookie("sid", now)).toBe("secret-owner-a")
        yield* restoredA.release()
        const restoredB = yield* open(auditB, label)
        expect(restoredB.cookie("sid", now)).toBe("secret-owner-b")
        yield* restoredB.release()

        const archiveB = yield* store.exportArchive(auditB)
        expect(archiveB.web_sessions.map((row) => row.owner)).toEqual([auditB])
        expect(JSON.stringify(archiveB.web_sessions)).not.toContain("secret-owner-a")

        const copied = yield* open(auditA, "bob")
        copied.capture(new URL(origin), ["Set-Cookie", "sid=secret-copied; Path=/; HttpOnly"], now)
        yield* copied.release()
        const db = new Database(file)
        db.run("UPDATE web_session SET owner = ? WHERE owner = ? AND label = ?", [auditB, auditA, "bob"])
        db.close()
        expect(yield* store.webSession.read(auditB, "bob")).toBeDefined()
        expect(Exit.isFailure(yield* open(auditB, "bob").pipe(Effect.exit))).toBe(true)
      }),
    ),
  )
})

test("web session storage reports only availability or a block reason", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const state = path.join(tmp.path, "state")
        expect(yield* ForkCyberStoreWebSession.status(state)).toEqual({ status: "available" })
        const key = yield* ForkCyberStoreWebSession.loadKey(state)
        expect(key.length).toBe(32)
        expect(yield* ForkCyberStoreWebSession.status(state)).toEqual({ status: "available" })

        const file = ForkCyberStoreWebSession.keyFile(state)
        yield* Effect.promise(() => writeFile(file, Buffer.alloc(16)))
        const invalid = yield* ForkCyberStoreWebSession.status(state)
        expect(invalid).toEqual({
          status: "blocked",
          reason: "The protected key file is invalid; it must contain 32 bytes.",
        })
        expect(JSON.stringify(invalid)).not.toContain(file)
        expect(JSON.stringify(invalid)).not.toContain("credential.key")

        yield* Effect.promise(() => rm(file, { force: true }))
        yield* Effect.promise(() => mkdir(file, { recursive: true }))
        const unreadable = yield* ForkCyberStoreWebSession.status(state)
        expect(unreadable.status).toBe("blocked")
        if (unreadable.status === "blocked") expect(unreadable.reason.length).toBeGreaterThan(0)
        expect(JSON.stringify(unreadable)).not.toContain(file)
      }),
    ),
  )
})
