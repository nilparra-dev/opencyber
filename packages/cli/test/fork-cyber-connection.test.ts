import { expect, test } from "bun:test"
import fs from "node:fs/promises"
import os from "node:os"
import path from "node:path"
import { ForkCyberConnection, MODE_HEADER } from "../src/fork-cyber-connection"
import { requested } from "../src/fork-cyber-mode"
import { isolatedEnv } from "./fixture/environment"

test("reports both modes and rejects a mismatch with concrete recovery steps", () => {
  expect(
    ForkCyberConnection.mismatch({ url: "http://127.0.0.1:1", requested: "assessment", actual: "assessment" }),
  ).toBeUndefined()
  expect(ForkCyberConnection.mismatch({ url: "http://127.0.0.1:1", requested: "free", actual: "free" })).toBeUndefined()
  const toFree = ForkCyberConnection.mismatch({
    url: "http://127.0.0.1:1",
    requested: "free",
    actual: "assessment",
  })!
  expect(toFree).toContain('running "assessment"')
  expect(toFree).toContain('requested "free"')
  expect(toFree).toContain("opencyber --free")
  expect(toFree).toContain("OPENCYBER_MODE=free")
  expect(toFree).toContain("Refusing to connect")
  const toAssessment = ForkCyberConnection.mismatch({
    url: "http://127.0.0.1:1",
    requested: "assessment",
    actual: "free",
  })!
  expect(toAssessment).toContain('running "free"')
  expect(toAssessment).toContain('requested "assessment"')
  expect(toAssessment).toContain("opencyber --assessment")
  expect(toAssessment).toContain("OPENCYBER_MODE=assessment")
  const missing = ForkCyberConnection.mismatch({
    url: "http://127.0.0.1:1",
    requested: "assessment",
    actual: undefined,
  })!
  expect(missing).toContain("did not report an OpenCyber mode")
  expect(missing).toContain("opencyber --assessment")
})

test("requested mode comes from the cyber channel or an explicit public environment value", () => {
  expect(requested("cyber", {})).toBe("free")
  expect(requested("cyber", { OPENCYBER_MODE: "assessment" })).toBe("assessment")
  expect(requested("local", {})).toBeUndefined()
  expect(requested("local", { OPENCYBER_MODE: "assessment" })).toBe("assessment")
  expect(requested("local", { OPENCYBER_MODE: "development" })).toBeUndefined()
  expect(() => requested("cyber", { OPENCYBER_MODE: "review" })).toThrow("assessment and free")
})

const entry = path.join(import.meta.dir, "../src/index.ts")
const cwd = path.join(import.meta.dir, "..")
const bunfig = path.join(cwd, "bunfig.toml")
const command = (args: string[]) => [process.execPath, `--config=${bunfig}`, "run", entry, ...args]
const password = "mode-fixture-password"
const auth = `Basic ${btoa(`opencode:${password}`)}`

async function serve(root: string, mode: "assessment" | "free") {
  const child = Bun.spawn(command(["serve", "--port", "0"]), {
    cwd,
    env: isolatedEnv(root, { OPENCYBER_MODE: mode, OPENCODE_PASSWORD: password }),
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
  })
  const errors: string[] = []
  const readStderr = (async () => {
    const decoder = new TextDecoder()
    for await (const chunk of child.stderr) errors.push(decoder.decode(chunk, { stream: true }))
  })()
  const reader = child.stdout.getReader()
  const decoder = new TextDecoder()
  let buffer = ""
  let url: string | undefined
  while (url === undefined) {
    const next = await reader.read()
    if (next.done) {
      await readStderr
      throw new Error(`Server exited before listening: ${errors.join("")}`)
    }
    buffer += decoder.decode(next.value, { stream: true })
    url = /server listening on (http:\/\/\S+)/.exec(buffer)?.[1]
  }
  return {
    url,
    async stop() {
      await reader.cancel().catch(() => {})
      child.kill()
      const exited = await Promise.race([
        child.exited.then(() => true),
        new Promise<false>((resolve) => setTimeout(() => resolve(false), 5_000)),
      ])
      if (!exited) {
        child.kill("SIGKILL")
        await child.exited
      }
      await readStderr
    },
  }
}

async function cli(root: string, mode: "assessment" | "free", args: string[]) {
  const child = Bun.spawn(command(args), {
    cwd,
    env: isolatedEnv(root, { OPENCYBER_MODE: mode, OPENCODE_PASSWORD: password }),
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
  })
  const [code, stdout, stderr] = await Promise.all([
    child.exited,
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
  ])
  return { code, stdout, stderr }
}

test(
  "a running service is checked in both directions before opening or resuming work",
  async () => {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), "opencyber-mode-check-"))
    try {
      for (const mode of ["assessment", "free"] as const) {
        const other = mode === "assessment" ? "free" : "assessment"
        const server = await serve(root, mode)
        try {
          const info = await fetch(new URL("/api/info", server.url), { headers: { authorization: auth } })
          expect(info.headers.get(MODE_HEADER)).toBe(mode)

          const matching = await cli(root, mode, ["session", "list", "--format", "json", "--server", server.url])
          expect(matching.code).toBe(0)
          expect(JSON.parse(matching.stdout)).toEqual([])
          expect(matching.stderr).toContain(`OpenCyber mode: ${mode} (server ${server.url})`)

          const mismatch = await cli(root, other, ["run", "--server", server.url, "hello"])
          expect(mismatch.code).toBe(1)
          expect(mismatch.stderr).toContain("OpenCyber mode mismatch")
          expect(mismatch.stderr).toContain(`running "${mode}"`)
          expect(mismatch.stderr).toContain(`requested "${other}"`)
          expect(mismatch.stderr).toContain(`opencyber --${other}`)
          expect(mismatch.stderr).toContain(`OPENCYBER_MODE=${other}`)
          expect(mismatch.stderr).toContain("Refusing to connect")

          const after = await cli(root, mode, ["session", "list", "--format", "json", "--server", server.url])
          expect(after.code).toBe(0)
          expect(JSON.parse(after.stdout)).toEqual([])
        } finally {
          await server.stop()
        }
      }
    } finally {
      await fs.rm(root, { recursive: true, force: true })
    }
  },
  60_000,
)
