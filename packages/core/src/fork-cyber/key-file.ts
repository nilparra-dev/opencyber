export * as ForkCyberKeyFile from "./key-file.js"

import { Effect } from "effect"
import { spawnSync } from "node:child_process"
import { randomBytes } from "node:crypto"
import { mkdir, readFile, unlink, writeFile } from "node:fs/promises"
import path from "node:path"

const keyBytes = 32

export type Status = { readonly status: "available" } | { readonly status: "blocked"; readonly reason: string }

// The key lives in the state directory, apart from the evidence database. POSIX enforces its mode; Windows has no
// mode bits, so createKey replaces the inherited ACL with one entry for the current user.
export const loadKey = Effect.fn("ForkCyberKeyFile.loadKey")(function* (file: string) {
  yield* Effect.tryPromise(() => mkdir(path.dirname(file), { recursive: true, mode: 0o700 }))
  const existing = yield* Effect.tryPromise(() => readFile(file)).pipe(Effect.result)
  const key = existing._tag === "Success" ? existing.success : yield* createKey(file)
  if (key.length !== keyBytes) return yield* Effect.fail(new Error("Credential key must be 32 bytes"))
  return key
})

// Read-only availability probe for capabilities. A missing file is provisioned on first use; an unreadable or
// malformed file blocks protected storage until the operator repairs it. Reasons never include key paths or values.
export const status = Effect.fn("ForkCyberKeyFile.status")(function* (file: string) {
  const existing = yield* Effect.tryPromise(() => readFile(file)).pipe(Effect.result)
  if (existing._tag === "Success")
    return existing.success.length === keyBytes
      ? ({ status: "available" } as const)
      : ({ status: "blocked", reason: "The protected key file is invalid; it must contain 32 bytes." } as const)
  const cause = "cause" in existing.failure ? existing.failure.cause : existing.failure
  const code =
    typeof cause === "object" && cause !== null && "code" in cause ? String(cause.code) : undefined
  if (code === "ENOENT") return { status: "available" } as const
  if (code === "EACCES" || code === "EPERM")
    return { status: "blocked", reason: "The protected key file is not readable by the operator." } as const
  return { status: "blocked", reason: "The protected key file could not be read." } as const
})

const createKey = Effect.fn("ForkCyberKeyFile.createKey")(function* (file: string) {
  const key = randomBytes(keyBytes)
  const written = yield* Effect.tryPromise(() => writeFile(file, key, { flag: "wx", mode: 0o600 })).pipe(Effect.result)
  if (written._tag === "Success") {
    if (process.platform === "win32") {
      const restricted = yield* Effect.try(() => restrict(file)).pipe(Effect.result)
      if (restricted._tag === "Failure") {
        // Never leave an unrestricted key behind for a later open to read.
        yield* Effect.tryPromise(() => unlink(file)).pipe(Effect.ignore)
        return yield* Effect.fail(restricted.failure)
      }
    }
    return key
  }
  // Another process created the key between the read and the write. Use the key it wrote.
  return yield* Effect.tryPromise(() => readFile(file))
})

// `whoami` and `icacls` are part of Windows, so a failure is a real failure. `createKey` removes the file before
// surfacing it, so a later open cannot use a key whose ACL was never restricted.
function restrict(file: string) {
  const who = spawnSync("whoami", ["/user", "/fo", "csv", "/nh"], { encoding: "utf8", windowsHide: true })
  const sid = who.status === 0 ? /"(S-1-[^"]+)"/.exec(who.stdout)?.[1] : undefined
  if (sid === undefined)
    throw new Error(`whoami could not resolve the current user SID: ${(who.stderr || who.stdout).trim()}`)
  const result = spawnSync("icacls", [file, "/inheritance:r", "/grant:r", `*${sid}:(F)`], {
    encoding: "utf8",
    windowsHide: true,
  })
  if (result.status !== 0)
    throw new Error(`icacls could not restrict the credential key: ${(result.stderr || result.stdout).trim()}`)
}
