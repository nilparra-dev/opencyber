import { expect, test } from "bun:test"
import path from "node:path"
import { prepare, select } from "../src/fork-cyber-mode"

test("the published cyber build starts hardened and other channels keep development", () => {
  expect(select({ channel: "cyber", env: {}, dev: false })).toBe("assessment")
  expect(select({ channel: "local", env: {}, dev: false })).toBe("development")
  expect(select({ channel: "latest", env: {}, dev: false })).toBe("development")
})

test("--dev keeps development and wins over an inherited mode", () => {
  expect(select({ channel: "cyber", env: {}, dev: true })).toBe("development")
  expect(select({ channel: "cyber", env: { OPENCYBER_MODE: "review" }, dev: true })).toBe("development")
})

test("prepare selects the mode before startup and runs --dev with a private server", () => {
  const input = { argv: ["--dev", "run"], env: {} as NodeJS.ProcessEnv, channel: "cyber" }
  expect(prepare(input)).toEqual(["run", "--standalone"])
  expect(input.env.OPENCYBER_MODE).toBe("development")
})

test("--free selects free mode and runs a private server", () => {
  const input = { argv: ["--free", "run"], env: {} as NodeJS.ProcessEnv, channel: "cyber" }
  expect(prepare(input)).toEqual(["run", "--standalone"])
  expect(input.env.OPENCYBER_MODE).toBe("free")
  expect(select({ channel: "cyber", env: {}, dev: true, free: true })).toBe("free")
  expect(select({ channel: "cyber", env: { OPENCYBER_MODE: "free" }, dev: false })).toBe("free")
})

test("an inherited free mode also runs a private server", () => {
  const input = { argv: ["run"], env: { OPENCYBER_MODE: "free" } as NodeJS.ProcessEnv, channel: "cyber" }
  expect(prepare(input)).toEqual(["run", "--standalone"])
  expect(input.env.OPENCYBER_MODE).toBe("free")
})

test("prepare keeps an explicit server and does not repeat standalone", () => {
  expect(prepare({ argv: ["--dev", "--server", "http://127.0.0.1:4096"], env: {}, channel: "cyber" })).toEqual([
    "--server",
    "http://127.0.0.1:4096",
  ])
  expect(prepare({ argv: ["--dev", "--server=http://127.0.0.1:4096"], env: {}, channel: "cyber" })).toEqual([
    "--server=http://127.0.0.1:4096",
  ])
  expect(prepare({ argv: ["--dev", "--standalone"], env: {}, channel: "cyber" })).toEqual(["--standalone"])
})

test("prepare does not add standalone to commands that do not accept it", () => {
  for (const command of ["upgrade", "update", "uninstall", "acp", "serve", "service", "debug"]) {
    expect(prepare({ argv: ["--dev", command], env: {}, channel: "cyber" })).toEqual([command])
  }
})

test("prepare leaves ordinary arguments alone and keeps an explicit mode", () => {
  const input = { argv: ["session", "list"], env: { OPENCYBER_MODE: "review" }, channel: "cyber" }
  expect(prepare(input)).toEqual(["session", "list"])
  expect(input.env.OPENCYBER_MODE).toBe("review")
  const cyber = { argv: [], env: {} as NodeJS.ProcessEnv, channel: "cyber" }
  expect(prepare(cyber)).toEqual([])
  expect(cyber.env.OPENCYBER_MODE).toBe("assessment")
})

test("the cli applies the mode and strips --dev before dispatch", async () => {
  const env = { ...process.env }
  delete env.OPENCYBER_MODE
  const child = Bun.spawn(
    [
      process.execPath,
      "-e",
      'process.argv=["bun","opencode","--dev","run"]; await import("./src/fork-shared-state"); console.log(JSON.stringify({argv:process.argv.slice(2),mode:process.env.OPENCYBER_MODE}))',
    ],
    { cwd: path.join(import.meta.dir, ".."), env, stdout: "pipe", stderr: "pipe" },
  )
  const [code, output, error] = await Promise.all([
    child.exited,
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
  ])
  expect(error).toBe("")
  expect(code).toBe(0)
  expect(JSON.parse(output)).toEqual({ argv: ["run", "--standalone"], mode: "development" })
})
