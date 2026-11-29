export type Mode = "development" | "review" | "assessment"

// fork: the published cyber build starts hardened (ADR-01). `--dev` and an explicit
// OPENCYBER_MODE keep ordinary OpenCode behavior, and so do other build channels.
export function select(input: { channel: string; env: NodeJS.ProcessEnv; dev: boolean }): Mode {
  if (input.dev) return "development"
  if (input.env.OPENCYBER_MODE !== undefined) return input.env.OPENCYBER_MODE as Mode
  return input.channel === "cyber" ? "assessment" : "development"
}

// Runs before application modules resolve the policy. `--dev` also forces a private server:
// a shared background service keeps the mode it was started with.
export function prepare(input: { argv: readonly string[]; env: NodeJS.ProcessEnv; channel: string }) {
  const dev = input.argv.includes("--dev")
  const argv = dev ? input.argv.filter((argument) => argument !== "--dev") : [...input.argv]
  input.env.OPENCYBER_MODE = select({ channel: input.channel, env: input.env, dev })
  if (dev && !argv.includes("--standalone") && !argv.some(isServer) && !local.has(command(argv) ?? ""))
    argv.push("--standalone")
  return argv
}

// Commands that do not accept the server flags, or that manage a service themselves.
const local = new Set(["acp", "debug", "serve", "service", "uninstall", "update", "upgrade"])

function command(argv: readonly string[]) {
  return argv.find((argument) => !argument.startsWith("-"))
}

function isServer(argument: string) {
  return argument === "--server" || argument.startsWith("--server=")
}
