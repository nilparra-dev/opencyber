import { createProfile, cyberProfile } from "../packages/cli/src/fork-cyber-profile"

// Usage: bun script/fork-cyber-profile.ts [--assessment|--free] <absolute profile directory> -- <command> [args...]
const args = process.argv.slice(2)
const modes: Record<string, "assessment" | "free"> = {
  "--assessment": "assessment",
  "--free": "free",
}
const retired = new Set(["--dev", "--development", "--review"])
const separator = args.indexOf("--")
const retiredFlag = (separator === -1 ? args : args.slice(0, separator)).find((argument) =>
  retired.has(argument),
)
if (retiredFlag) {
  process.stderr.write(
    `Unsupported OpenCyber profile flag "${retiredFlag}". Use --assessment or --free; retired profiles are not upgraded automatically.\n`,
  )
  process.exit(1)
}
const first = args[0]
const option = first !== undefined && first.startsWith("-") ? first : undefined
if (option !== undefined && !(option in modes)) {
  process.stderr.write(
    `Unsupported OpenCyber profile flag "${option}". Use --assessment or --free; retired profiles are not upgraded automatically.\n`,
  )
  process.exit(1)
}
const mode = option === undefined ? undefined : modes[option]!
const offset = option === undefined ? 0 : 1
const root = args[offset]
if (!root || args[offset + 1] !== "--" || args.length <= offset + 2)
  throw new Error(
    "Usage: bun script/fork-cyber-profile.ts [--assessment|--free] <absolute profile directory> -- <command> [args...]",
  )
// Everything the child creates inherits this mask: the database, evidence and artifacts stay user-only.
if (process.platform !== "win32") process.umask(0o077)
await createProfile(root)
const env = cyberProfile(root, process.env, mode)
const child = Bun.spawn(args.slice(offset + 2), { env, stdin: "inherit", stdout: "inherit", stderr: "inherit" })
process.exit(await child.exited)
