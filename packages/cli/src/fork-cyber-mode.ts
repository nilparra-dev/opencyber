export type Mode = "development" | "assessment" | "free"
export type PublicMode = "assessment" | "free"

const retired = new Set(["--dev", "--development", "--review"])

function guidance(value: string) {
  return `OpenCyber supports only assessment and free modes; "${value}" is retired. Choose --assessment for a scoped audit or --free for unrestricted work (or set OPENCYBER_MODE=assessment|free). For ordinary coding, use the official opencode build.`
}

// Requested mode of a connecting CLI process. OpenCyber's channel always has one; foreign channels verify only
// when the operator explicitly selected an OpenCyber mode through the environment.
export function requested(channel: string, env: NodeJS.ProcessEnv): PublicMode | undefined {
  if (channel === "cyber") {
    const mode = env.OPENCYBER_MODE ?? "free"
    if (mode === "assessment" || mode === "free") return mode
    throw new Error(guidance(mode))
  }
  return env.OPENCYBER_MODE === "assessment" || env.OPENCYBER_MODE === "free" ? env.OPENCYBER_MODE : undefined
}

// fork: OpenCyber exposes only assessment and free. Upstream channels keep ordinary OpenCode behavior.
export function select(input: {
  channel: string
  env: NodeJS.ProcessEnv
  dev?: boolean
  free?: boolean
  assessment?: boolean
}): Mode {
  if (input.channel !== "cyber") {
    const inherited = input.env.OPENCYBER_MODE
    return inherited === "assessment" || inherited === "free" ? inherited : "development"
  }
  if (input.dev) throw new Error(guidance("--dev"))
  if (input.assessment && input.free) throw new Error("Choose only one OpenCyber mode: --assessment or --free.")
  if (
    input.env.OPENCYBER_MODE !== undefined &&
    input.env.OPENCYBER_MODE !== "assessment" &&
    input.env.OPENCYBER_MODE !== "free"
  )
    throw new Error(guidance(input.env.OPENCYBER_MODE))
  if (input.assessment) return "assessment"
  if (input.free) return "free"
  if (input.env.OPENCYBER_MODE === "assessment" || input.env.OPENCYBER_MODE === "free")
    return input.env.OPENCYBER_MODE
  return "free"
}

// Runs before application modules resolve the policy. Explicit mode flags also force a private server:
// a shared background service keeps the mode it was started with.
export function prepare(input: { argv: readonly string[]; env: NodeJS.ProcessEnv; channel: string }) {
  if (input.channel !== "cyber") {
    // Foreign OpenCode channels keep their own startup and ordinary OpenCode behavior.
    if (input.env.OPENCYBER_MODE !== "assessment" && input.env.OPENCYBER_MODE !== "free")
      delete input.env.OPENCYBER_MODE
    return input.argv.slice()
  }
  const unsupported = input.argv.find((argument) => retired.has(argument))
  if (unsupported) throw new Error(guidance(unsupported))
  const assessment = input.argv.includes("--assessment")
  const free = input.argv.includes("--free")
  const inherited = input.env.OPENCYBER_MODE
  const mode = select({ channel: input.channel, env: input.env, assessment, free })
  input.env.OPENCYBER_MODE = mode
  const argv = input.argv.filter((argument) => argument !== "--assessment" && argument !== "--free")
  if (
    (assessment || free || inherited === "free") &&
    !argv.includes("--standalone") &&
    !argv.some(isServer) &&
    !local.has(command(argv) ?? "")
  )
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
