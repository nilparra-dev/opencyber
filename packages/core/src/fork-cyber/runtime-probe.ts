export * as ForkCyberRuntimeProbe from "./runtime-probe.js"

import { spawn } from "node:child_process"
import { Effect, Schema } from "effect"
import { ForkCyberKali } from "./kali.js"

export type CommandResult = { stdout: Buffer; stderr: Buffer; code: number }
// Both probes are injected in tests and future backends. The defaults are the only places that spawn a process.
export type Docker = (args: readonly string[]) => Effect.Effect<CommandResult, Error>
export type VerifyInput = { reference: string; digest: string; issuer: string; identity: string }
export type Verify = (input: VerifyInput) => Effect.Effect<void, Error>
export type Probes = { docker?: Docker; verify?: Verify }

// A failed Docker operation is a value, not an exception: the caller decides whether a missing image is expected.
export const docker: Docker = (args) =>
  ForkCyberKali.command([...args], undefined, 300000, undefined, true).pipe(
    Effect.map((result) => ({ stdout: result.stdout, stderr: result.stderr, code: result.code })),
  )

// Keyless cosign verification. The identity and issuer are compared by cosign itself, so a valid signature from
// another workflow or repository does not pass.
export const verify: Verify = (input) =>
  Effect.tryPromise({
    try: (signal) =>
      new Promise<void>((resolve, reject) => {
        const child = spawn(
          "cosign",
          [
            "verify",
            "--certificate-identity",
            input.identity,
            "--certificate-oidc-issuer",
            input.issuer,
            input.reference,
          ],
          { windowsHide: true, stdio: ["ignore", "ignore", "pipe"] },
        )
        const stderr: Buffer[] = []
        let size = 0
        let settled = false
        const finish = (error?: Error) => {
          if (settled) return
          settled = true
          clearTimeout(timer)
          signal.removeEventListener("abort", abort)
          if (error) {
            reject(error)
            return
          }
          resolve()
        }
        const abort = () => {
          child.kill()
          finish(new Error("cosign verification interrupted"))
        }
        const timer = setTimeout(() => {
          child.kill()
          finish(new Error("cosign verification timed out"))
        }, 120000)
        signal.addEventListener("abort", abort, { once: true })
        child.once("error", (error) => {
          const code = (error as NodeJS.ErrnoException).code
          finish(
            code === "ENOENT"
              ? new Error("cosign is unavailable; install cosign and retry")
              : error,
          )
        })
        child.stderr.on("data", (chunk: Buffer) => {
          if (size >= 4096) return
          stderr.push(chunk.subarray(0, 4096 - size))
          size += chunk.length
        })
        child.once("close", (code) => {
          if (code === 0) return finish()
          finish(new Error(`cosign verify exited ${code}: ${Buffer.concat(stderr).toString().trim().slice(0, 2000)}`))
        })
        if (signal.aborted) abort()
      }),
    catch: (error) => (error instanceof Error ? error : new Error(String(error))),
  })

export function probes(): Probes {
  return { docker, verify }
}

export const Inspect = Schema.Array(
  Schema.Struct({
    Id: Schema.String,
    RepoDigests: Schema.Array(Schema.String),
  }),
).check(Schema.isMinLength(1))
export type Inspect = typeof Inspect.Type

export function parseInspect(stdout: Buffer): Effect.Effect<Inspect, Error> {
  return Schema.decodeUnknownEffect(Schema.fromJsonString(Inspect))(stdout.toString()).pipe(
    Effect.mapError((error) => new Error(`Unexpected docker image inspect output: ${String(error)}`)),
    Effect.map((value) => value.slice(0, 1)),
  )
}
