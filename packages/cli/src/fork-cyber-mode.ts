export type Mode = "development" | "review" | "assessment" | "free"

// fork: the published cyber build starts in free mode. `--dev`, `--free` and an explicit OPENCYBER_MODE keep
// their selection, and other build channels keep ordinary OpenCode behavior.
export function select(input: { channel: string; env: NodeJS.ProcessEnv; dev: boolean; free?: boolean }): Mode {
  if (input.free) return "free"
  if (input.dev) return "development"
  if (input.env.OPENCYBER_MODE !== undefined) return input.env.OPENCYBER_MODE as Mode
  return input.channel === "cyber" ? "free" : "development"
}

// Runs before application modules resolve the policy. `--dev` and `--free` also force a private server:
// a shared background service keeps the mode it was started with.
export function prepare(input: { argv: readonly string[]; env: NodeJS.ProcessEnv; channel: string }) {
  const dev = input.argv.includes("--dev")
  // The service environment can select free mode too; an inherited free value must not connect to a hardened server.
  const free = input.argv.includes("--free") || input.env.OPENCYBER_MODE === "free"
  const argv = input.argv.filter((argument) => argument !== "--dev" && argument !== "--free")
  input.env.OPENCYBER_MODE = select({ channel: input.channel, env: input.env, dev, free })
  if ((dev || free) && !argv.includes("--standalone") && !argv.some(isServer) && !local.has(command(argv) ?? ""))
    argv.push("--standalone")
  return argv
}

// Commands that do not accept the server flags, or that manage a service themselves.
const local = new Set(["acp", "browse", "debug", "serve", "service", "uninstall", "update", "upgrade"])

function command(argv: readonly string[]) {
  return argv.find((argument) => !argument.startsWith("-"))
}

function isServer(argument: string) {
  return argument === "--server" || argument.startsWith("--server=")
}
