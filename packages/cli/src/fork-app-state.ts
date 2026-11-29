import { existsSync, mkdirSync, readFileSync, renameSync } from "node:fs"
import path from "node:path"

// opencyber is independent from the official opencode install (FORK.md F-004): it keeps its own data,
// cache, configuration, state and temporary roots (`~/.local/share/opencyber`, `~/.cache/opencyber`,
// `~/.config/opencyber`, `~/.local/state/opencyber`, `$TMP/opencyber`). The built-in OpenCode provider
// stays available, so signing in with an OpenCode account inside opencyber keeps the Go subscription
// models. Explicit environment values win; isolated profiles keep the historical `opencode` name under
// their own root so existing profiles do not move.
export function configure(env: NodeJS.ProcessEnv, channel: string, home: string) {
  if (channel !== "cyber") return
  const config = path.resolve(env.XDG_CONFIG_HOME ?? path.join(home, ".config"))
  env.OPENCODE_APP_NAME ??= "opencyber"
  env.OPENCODE_CONFIG_DIR ??= path.join(config, "opencyber")
  env.OPENCODE_TUI_CHANNEL ??= "cyber"
  env.OPENCODE_DISABLE_CHANNEL_DB ??= "0"
}

// The first cyber start after the install became independent moves the fork-owned files from the old
// shared roots. Official files (`opencode.db`, `latest` TUI state, logs, repos, configuration) are not
// touched. Destinations win: a second run never overwrites newer data.
export function relocate(env: NodeJS.ProcessEnv, channel: string, home: string) {
  if (channel !== "cyber" || env.OPENCODE_APP_NAME !== "opencyber") return
  const data = path.resolve(env.XDG_DATA_HOME ?? path.join(home, ".local", "share"))
  const state = path.resolve(env.XDG_STATE_HOME ?? path.join(home, ".local", "state"))
  const legacyData = path.join(data, "opencode")
  const legacyState = path.join(state, "opencode")
  const newData = path.join(data, "opencyber")
  const newState = path.join(state, "opencyber")
  // A live old service keeps its database and registration open. Moving them would let the new client
  // adopt the old service or corrupt its journals, so wait until the operator stops it.
  if (running(path.join(legacyState, "service-cyber.json"))) {
    process.stderr.write(
      "opencyber: the previous background service is still running; stop it (`opencyber service stop`) and start opencyber again to finish the move\n",
    )
    return
  }
  for (const file of ["opencode-cyber.db-wal", "opencode-cyber.db-shm", "opencode-cyber.db"])
    move(path.join(legacyData, file), path.join(newData, file))
  move(path.join(legacyData, "opencyber"), path.join(newData, "opencyber"))
  move(path.join(legacyState, "opencyber"), path.join(newState, "opencyber"))
  for (const file of ["service-cyber.json", "service-cyber.json.pty-handoff"])
    move(path.join(legacyState, file), path.join(newState, file))
  move(path.join(legacyState, "cyber"), path.join(newState, "cyber"))
}

function running(file: string) {
  if (!existsSync(file)) return false
  try {
    const info = JSON.parse(readFileSync(file, "utf8")) as { pid?: unknown }
    if (typeof info.pid !== "number") return false
    process.kill(info.pid, 0)
    return true
  } catch {
    return false
  }
}

// A running service keeps its database and registration open, so the move is best effort. The warning
// tells the operator to stop it and start opencyber again.
function move(from: string, to: string) {
  if (!existsSync(from) || existsSync(to)) return
  mkdirSync(path.dirname(to), { recursive: true })
  try {
    renameSync(from, to)
  } catch (error) {
    process.stderr.write(
      `opencyber: could not move ${from} to ${to}: ${error instanceof Error ? error.message : String(error)}\n` +
        "opencyber: stop the old background service and start opencyber again to finish the move\n",
    )
  }
}
