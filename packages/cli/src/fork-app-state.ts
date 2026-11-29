import path from "node:path"

// opencyber is independent from the official opencode install (FORK.md F-004): it keeps its own channel
// database (`opencode-cyber.db`), TUI state (`cyber`) and configuration (`~/.config/opencyber`). The
// background server was already separate (`service-cyber.json`). The built-in OpenCode provider stays
// available, so signing in with an OpenCode account inside opencyber keeps the Go subscription models.
// Explicit environment values win.
export function configure(env: NodeJS.ProcessEnv, channel: string, home: string) {
  if (channel !== "cyber") return
  const config = path.resolve(env.XDG_CONFIG_HOME ?? path.join(home, ".config"))
  env.OPENCODE_CONFIG_DIR ??= path.join(config, "opencyber")
  env.OPENCODE_TUI_CHANNEL ??= "cyber"
  env.OPENCODE_DISABLE_CHANNEL_DB ??= "0"
}
