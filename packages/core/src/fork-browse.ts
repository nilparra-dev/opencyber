export * as ForkBrowse from "./fork-browse.js"

import { Global } from "@opencode/util/global"
import { Npm } from "@opencode/util/npm"
import { Effect } from "effect"
import path from "node:path"

const version = "0.3.0"

export const executable = Effect.fn("ForkBrowse.executable")(function* () {
  const override = process.env.OPENCYBER_BROWSE_BIN?.trim()
  if (override && override !== "off") return override
  // These are the platforms OpenCyber publishes. Use the native package directly so no Node launcher is needed.
  if (process.arch !== "x64" || (process.platform !== "linux" && process.platform !== "win32"))
    return yield* Effect.fail(new Error("OpenCyber Browse is available on Windows x64 and Linux x64."))
  const npm = yield* Npm.Service
  const windows = process.platform === "win32"
  const installed = yield* npm.add(`@opencode/browse-${windows ? "windows" : "linux"}-x64@${version}`)
  return path.join(installed.directory, "bin", windows ? "browse.exe" : "browse")
})

export const environment = Effect.gen(function* () {
  const global = yield* Global.Service
  return {
    OPENCODE_BROWSER_HOME: path.join(global.data, "browse"),
    OPENCODE_BROWSER_AUTO_UPDATE: "off",
  }
})
