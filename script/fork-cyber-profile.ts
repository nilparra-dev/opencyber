import { mkdir } from "node:fs/promises"
import path from "node:path"
import { cyberProfile } from "../packages/cli/src/fork-cyber-profile"

// Usage: bun script/fork-cyber-profile.ts [--review|--assessment|--development] <absolute profile directory> -- <command> [args...]
const args = process.argv.slice(2)
const modes: Record<string, "review" | "assessment" | "development"> = {
  "--review": "review",
  "--assessment": "assessment",
  "--development": "development",
}
const mode = modes[args[0]] ?? "assessment"
const offset = args[0] in modes ? 1 : 0
const root = args[offset]
const command = args.slice(offset + 2)
if (!root || args[offset + 1] !== "--" || command.length === 0)
  throw new Error(
    "Usage: bun script/fork-cyber-profile.ts [--review|--assessment|--development] <absolute profile directory> -- <command> [args...]",
  )
const env = cyberProfile(root, process.env, mode)
await mkdir(path.join(root, "tmp"), { recursive: true, mode: 0o700 })
const child = Bun.spawn(command, { env, stdin: "inherit", stdout: "inherit", stderr: "inherit" })
process.exit(await child.exited)
