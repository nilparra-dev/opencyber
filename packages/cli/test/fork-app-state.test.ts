import { expect, test } from "bun:test"
import path from "node:path"
import { configure } from "../src/fork-app-state"

test("the cyber build uses its own database, TUI state and configuration", () => {
  const env: NodeJS.ProcessEnv = {}
  const home = path.join(path.sep, "home", "analyst")
  configure(env, "cyber", home)
  expect(env.OPENCODE_DISABLE_CHANNEL_DB).toBe("0")
  expect(env.OPENCODE_TUI_CHANNEL).toBe("cyber")
  expect(env.OPENCODE_CONFIG_DIR).toBe(path.join(home, ".config", "opencyber"))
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
