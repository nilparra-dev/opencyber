import { expect, test } from "bun:test"
import { mkdtemp, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import path from "node:path"
import { configure } from "../src/fork-app-state"

test("the cyber build uses its own database, TUI state and configuration", () => {
  const env: NodeJS.ProcessEnv = {}
  const home = path.join(path.sep, "home", "analyst")
  configure(env, "cyber", home)
  expect(env.OPENCODE_DISABLE_CHANNEL_DB).toBe("0")
  expect(env.OPENCODE_TUI_CHANNEL).toBe("cyber")
  expect(env.OPENCODE_CONFIG_DIR).toBe(path.resolve(home, ".config", "opencyber"))
})

test("XDG_CONFIG_HOME roots the configuration and explicit values win", () => {
  const env: NodeJS.ProcessEnv = {
    XDG_CONFIG_HOME: path.join(path.sep, "xdg", "config"),
    OPENCODE_CONFIG_DIR: "/explicit/config",
    OPENCODE_TUI_CHANNEL: "explicit-state",
    OPENCODE_DISABLE_CHANNEL_DB: "1",
  }
  configure(env, "cyber", path.join(path.sep, "home", "analyst"))
  expect(env.OPENCODE_CONFIG_DIR).toBe("/explicit/config")
  expect(env.OPENCODE_TUI_CHANNEL).toBe("explicit-state")
  expect(env.OPENCODE_DISABLE_CHANNEL_DB).toBe("1")
})

test("other channels keep their existing state", () => {
  for (const channel of ["local", "latest", "dev", "beta"]) {
    const env: NodeJS.ProcessEnv = { XDG_CONFIG_HOME: "/xdg" }
    configure(env, channel, "/home/analyst")
    expect(env).toEqual({ XDG_CONFIG_HOME: "/xdg" })
  }
})

test("a cyber process resolves the independent configuration and database", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "opencyber-app-state-"))
  try {
    const preload = path.join(root, "preload.ts")
    await Bun.write(preload, 'Object.assign(globalThis, { OPENCODE_CHANNEL: "cyber" })')
    const env = { ...process.env }
    delete env.OPENCODE_DB
    delete env.OPENCODE_CONFIG
    delete env.OPENCODE_CONFIG_DIR
    delete env.OPENCODE_TUI_CHANNEL
    delete env.OPENCODE_DISABLE_CHANNEL_DB
    Object.assign(env, {
      XDG_DATA_HOME: path.join(root, "data"),
      XDG_CONFIG_HOME: path.join(root, "config"),
      XDG_STATE_HOME: path.join(root, "state"),
      XDG_CACHE_HOME: path.join(root, "cache"),
      OPENCODE_TEST_HOME: root,
      OPENCODE_DISABLE_AUTOUPDATE: "1",
    })
    const child = Bun.spawn(
      [
        process.execPath,
        `--preload=${preload}`,
        "-e",
        'await import("./src/fork-shared-state"); const { databasePath } = await import("./src/database-path"); const path = await import("node:path"); console.log(JSON.stringify({ config: process.env.OPENCODE_CONFIG_DIR, tui: process.env.OPENCODE_TUI_CHANNEL, db: databasePath(path.join(process.env.XDG_DATA_HOME, "opencode")) }))',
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
    expect(JSON.parse(output)).toEqual({
      config: path.join(root, "config", "opencyber"),
      tui: "cyber",
      db: path.join(root, "data", "opencode", "opencode-cyber.db"),
    })
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})
