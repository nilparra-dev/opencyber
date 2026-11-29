import { expect, test } from "bun:test"
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import path from "node:path"
import { configure, relocate } from "../src/fork-app-state"

const home = path.join(path.sep, "home", "analyst")

test("the cyber build uses its own app roots, database, TUI state and configuration", () => {
  const env: NodeJS.ProcessEnv = {}
  configure(env, "cyber", home)
  expect(env.OPENCODE_APP_NAME).toBe("opencyber")
  expect(env.OPENCODE_DISABLE_CHANNEL_DB).toBe("0")
  expect(env.OPENCODE_TUI_CHANNEL).toBe("cyber")
  expect(env.OPENCODE_CONFIG_DIR).toBe(path.resolve(home, ".config", "opencyber"))
})

test("XDG_CONFIG_HOME roots the configuration and explicit values win", () => {
  const env: NodeJS.ProcessEnv = {
    XDG_CONFIG_HOME: path.join(path.sep, "xdg", "config"),
    OPENCODE_APP_NAME: "custom",
    OPENCODE_CONFIG_DIR: "/explicit/config",
    OPENCODE_TUI_CHANNEL: "explicit-state",
    OPENCODE_DISABLE_CHANNEL_DB: "1",
  }
  configure(env, "cyber", home)
  expect(env.OPENCODE_APP_NAME).toBe("custom")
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

test("the first cyber start moves the fork-owned data, state, service and TUI files", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "opencyber-relocate-"))
  const env: NodeJS.ProcessEnv = {
    XDG_DATA_HOME: path.join(root, "data"),
    XDG_STATE_HOME: path.join(root, "state"),
  }
  try {
    const legacyData = path.join(root, "data", "opencode")
    const legacyState = path.join(root, "state", "opencode")
    await mkdir(path.join(legacyData, "opencyber"), { recursive: true })
    await mkdir(path.join(legacyState, "opencyber"), { recursive: true })
    await mkdir(path.join(legacyState, "cyber"), { recursive: true })
    await writeFile(path.join(legacyData, "opencode-cyber.db"), "db")
    await writeFile(path.join(legacyData, "opencode-cyber.db-wal"), "wal")
    await writeFile(path.join(legacyData, "opencyber", "evidence.sqlite"), "evidence")
    await writeFile(path.join(legacyState, "opencyber", "credential.key"), "key")
    await writeFile(path.join(legacyState, "service-cyber.json"), "service")
    await writeFile(path.join(legacyState, "cyber", "tui.json"), "tui")
    // Official files must stay where they are.
    await writeFile(path.join(legacyData, "opencode.db"), "official")
    await writeFile(path.join(legacyState, "latest", "tui.json"), "official").catch(() => undefined)

    configure(env, "cyber", root)
    relocate(env, "cyber", root)

    const newData = path.join(root, "data", "opencyber")
    const newState = path.join(root, "state", "opencyber")
    expect(await readFile(path.join(newData, "opencode-cyber.db"), "utf8")).toBe("db")
    expect(await readFile(path.join(newData, "opencode-cyber.db-wal"), "utf8")).toBe("wal")
    expect(await readFile(path.join(newData, "opencyber", "evidence.sqlite"), "utf8")).toBe("evidence")
    expect(await readFile(path.join(newState, "opencyber", "credential.key"), "utf8")).toBe("key")
    expect(await readFile(path.join(newState, "service-cyber.json"), "utf8")).toBe("service")
    expect(await readFile(path.join(newState, "cyber", "tui.json"), "utf8")).toBe("tui")
    expect(await readFile(path.join(legacyData, "opencode.db"), "utf8")).toBe("official")
    expect(await Bun.file(path.join(legacyData, "opencode-cyber.db")).exists()).toBe(false)
    expect(await Bun.file(path.join(legacyState, "service-cyber.json")).exists()).toBe(false)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})

test("relocation keeps newer destination files and leaves isolated profiles alone", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "opencyber-relocate-"))
  try {
    const legacy = path.join(root, "data", "opencode", "opencode-cyber.db")
    const destination = path.join(root, "data", "opencyber", "opencode-cyber.db")
    await mkdir(path.dirname(legacy), { recursive: true })
    await mkdir(path.dirname(destination), { recursive: true })
    await writeFile(legacy, "legacy")
    await writeFile(destination, "newer")
    const env: NodeJS.ProcessEnv = { XDG_DATA_HOME: path.join(root, "data"), OPENCODE_APP_NAME: "opencyber" }
    relocate(env, "cyber", root)
    expect(await readFile(destination, "utf8")).toBe("newer")
    expect(await readFile(legacy, "utf8")).toBe("legacy")

    const profile: NodeJS.ProcessEnv = {
      XDG_DATA_HOME: path.join(root, "data"),
      OPENCODE_APP_NAME: "opencode",
    }
    relocate(profile, "cyber", root)
    expect(await readFile(legacy, "utf8")).toBe("legacy")
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})

test("relocation waits while the old service is running", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "opencyber-relocate-"))
  try {
    const legacyData = path.join(root, "data", "opencode")
    const legacyState = path.join(root, "state", "opencode")
    await mkdir(legacyData, { recursive: true })
    await mkdir(legacyState, { recursive: true })
    await writeFile(path.join(legacyData, "opencode-cyber.db"), "legacy")
    await writeFile(path.join(legacyState, "service-cyber.json"), JSON.stringify({ pid: process.pid }))
    const env: NodeJS.ProcessEnv = { XDG_DATA_HOME: path.join(root, "data"), XDG_STATE_HOME: path.join(root, "state") }
    configure(env, "cyber", root)
    const write = process.stderr.write
    const warning: string[] = []
    process.stderr.write = ((chunk: string | Uint8Array) => {
      warning.push(String(chunk))
      return true
    }) as typeof process.stderr.write
    try {
      relocate(env, "cyber", root)
    } finally {
      process.stderr.write = write
    }
    expect(warning.join("")).toContain("still running")
    expect(await readFile(path.join(legacyData, "opencode-cyber.db"), "utf8")).toBe("legacy")
    expect(await Bun.file(path.join(root, "data", "opencyber", "opencode-cyber.db")).exists()).toBe(false)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})

test("a cyber process resolves the independent roots and database", async () => {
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
    delete env.OPENCODE_APP_NAME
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
        'await import("./src/fork-shared-state"); const { databasePath } = await import("./src/database-path"); const { Global } = await import("@opencode/util/global"); const path = await import("node:path"); console.log(JSON.stringify({ config: process.env.OPENCODE_CONFIG_DIR, tui: process.env.OPENCODE_TUI_CHANNEL, db: databasePath(Global.Path.data), data: Global.Path.data, cache: Global.Path.cache, state: Global.Path.state }))',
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
      db: path.join(root, "data", "opencyber", "opencode-cyber.db"),
      data: path.join(root, "data", "opencyber"),
      cache: path.join(root, "cache", "opencyber"),
      state: path.join(root, "state", "opencyber"),
    })
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})
