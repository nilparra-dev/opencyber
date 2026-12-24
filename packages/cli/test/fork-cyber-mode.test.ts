import { expect, test } from "bun:test"
import path from "node:path"
import { prepare, select } from "../src/fork-cyber-mode"

const guidance = /OpenCyber supports only assessment and free modes/
const retired = ["--dev", "--development", "--review"] as const

test("the published cyber build starts in free mode and other channels keep development", () => {
  expect(select({ channel: "cyber", env: {} })).toBe("free")
  expect(select({ channel: "local", env: {} })).toBe("development")
  expect(select({ channel: "latest", env: {} })).toBe("development")
})

test("explicit flags select assessment or free and override an inherited mode", () => {
  expect(select({ channel: "cyber", env: { OPENCYBER_MODE: "free" }, assessment: true })).toBe("assessment")
  expect(select({ channel: "cyber", env: { OPENCYBER_MODE: "assessment" }, free: true })).toBe("free")
  expect(select({ channel: "cyber", env: { OPENCYBER_MODE: "assessment" } })).toBe("assessment")
  expect(select({ channel: "cyber", env: { OPENCYBER_MODE: "free" } })).toBe("free")
  expect(() => select({ channel: "cyber", env: {}, assessment: true, free: true })).toThrow(
    "Choose only one OpenCyber mode",
  )
})

test("retired flags and values stop startup with guidance", () => {
  for (const flag of retired) {
    expect(() => prepare({ argv: [flag, "run"], env: {}, channel: "cyber" })).toThrow(guidance)
  }
  expect(() => select({ channel: "cyber", env: {}, dev: true })).toThrow(guidance)
  for (const value of ["review", "development", "unknown"]) {
    expect(() => select({ channel: "cyber", env: { OPENCYBER_MODE: value } })).toThrow(guidance)
    expect(() => prepare({ argv: ["run"], env: { OPENCYBER_MODE: value }, channel: "cyber" })).toThrow(guidance)
  }
})

test("prepare selects the mode before startup and runs explicit modes with a private server", () => {
  const free = { argv: ["--free", "run"], env: {} as NodeJS.ProcessEnv, channel: "cyber" }
  expect(prepare(free)).toEqual(["run", "--standalone"])
  expect(free.env.OPENCYBER_MODE).toBe("free")
  const assessment = { argv: ["--assessment", "run"], env: {} as NodeJS.ProcessEnv, channel: "cyber" }
  expect(prepare(assessment)).toEqual(["run", "--standalone"])
  expect(assessment.env.OPENCYBER_MODE).toBe("assessment")
  const inherited = { argv: ["run"], env: { OPENCYBER_MODE: "free" } as NodeJS.ProcessEnv, channel: "cyber" }
  expect(prepare(inherited)).toEqual(["run", "--standalone"])
  expect(inherited.env.OPENCYBER_MODE).toBe("free")
})

test("prepare keeps an explicit server and does not repeat standalone", () => {
  const input = {
    argv: ["--assessment", "--server", "http://127.0.0.1:4096"],
    env: {} as NodeJS.ProcessEnv,
    channel: "cyber",
  }
  expect(prepare(input)).toEqual(["--server", "http://127.0.0.1:4096"])
  expect(input.env.OPENCYBER_MODE).toBe("assessment")
  expect(prepare({ argv: ["--free", "--server=http://127.0.0.1:4096"], env: {}, channel: "cyber" })).toEqual([
    "--server=http://127.0.0.1:4096",
  ])
  expect(prepare({ argv: ["--free", "--standalone"], env: {}, channel: "cyber" })).toEqual(["--standalone"])
})

test("prepare does not add standalone to commands that do not accept it", () => {
  for (const command of ["upgrade", "update", "uninstall", "acp", "serve", "service", "debug"]) {
    expect(prepare({ argv: ["--assessment", command], env: {}, channel: "cyber" })).toEqual([command])
  }
})

test("prepare leaves ordinary arguments alone and defaults the cyber channel to free", () => {
  const input = { argv: ["session", "list"], env: { OPENCYBER_MODE: "assessment" }, channel: "cyber" }
  expect(prepare(input)).toEqual(["session", "list"])
  expect(input.env.OPENCYBER_MODE).toBe("assessment")
  const cyber = { argv: [], env: {} as NodeJS.ProcessEnv, channel: "cyber" }
  expect(prepare(cyber)).toEqual([])
  expect(cyber.env.OPENCYBER_MODE).toBe("free")
})

test("foreign channels keep ordinary OpenCode startup and discard retired fork values", () => {
  for (const value of ["review", "development", "unknown"]) {
    const input = { argv: ["--dev", "run"], env: { OPENCYBER_MODE: value } as NodeJS.ProcessEnv, channel: "local" }
    expect(prepare(input)).toEqual(["--dev", "run"])
    expect(input.env.OPENCYBER_MODE).toBeUndefined()
    expect(select(input)).toBe("development")
  }
  const assessment = { argv: ["run"], env: { OPENCYBER_MODE: "assessment" } as NodeJS.ProcessEnv, channel: "local" }
  expect(prepare(assessment)).toEqual(["run"])
  expect(assessment.env.OPENCYBER_MODE).toBe("assessment")
})


test("the cli starts foreign channels unchanged without retired fork values", async () => {
  const env = { ...process.env }
  delete env.OPENCYBER_MODE
  const script =
    'process.argv=["bun","opencode","--dev","run"]; await import("./src/fork-shared-state"); console.log(JSON.stringify({argv:process.argv.slice(2),mode:process.env.OPENCYBER_MODE}))'
  const child = Bun.spawn([process.execPath, "-e", script], {
    cwd: path.join(import.meta.dir, ".."),
    env: { ...env, OPENCYBER_MODE: "review" },
    stdout: "pipe",
    stderr: "pipe",
  })
  const [code, output, error] = await Promise.all([
    child.exited,
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
  ])
  expect(error).toBe("")
  expect(code).toBe(0)
  expect(JSON.parse(output)).toEqual({ argv: ["--dev", "run"] })
})
