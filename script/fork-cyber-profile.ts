import { createProfile, cyberProfile } from "../packages/cli/src/fork-cyber-profile"

// Usage: bun script/fork-cyber-profile.ts [--review|--assessment|--development|--free] <absolute profile directory> -- <command> [args...]
const args = process.argv.slice(2)
const modes: Record<string, "review" | "assessment" | "development" | "free"> = {
  "--review": "review",
  "--assessment": "assessment",
  "--development": "development",
  "--free": "free",
}
const mode = modes[args[0]] ?? "assessment"
const offset = args[0] in modes ? 1 : 0
const root = args[offset]
const command = args.slice(offset + 2)
if (!root || args[offset + 1] !== "--" || command.length === 0)
  throw new Error(
    "Usage: bun script/fork-cyber-profile.ts [--review|--assessment|--development|--free] <absolute profile directory> -- <command> [args...]",
  )
// Everything the child creates inherits this mask: the database, evidence and artifacts stay user-only.
if (process.platform !== "win32") process.umask(0o077)
await createProfile(root)
const env = cyberProfile(root, process.env, mode)
const child = Bun.spawn(command, { env, stdin: "inherit", stdout: "inherit", stderr: "inherit" })
process.exit(await child.exited)
