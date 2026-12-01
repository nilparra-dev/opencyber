import { chmod, mkdir } from "node:fs/promises"
import path from "node:path"

// Called by the launcher before importing application modules that resolve XDG paths.
export function cyberProfile(
  root: string,
  inherited: NodeJS.ProcessEnv,
  mode?: "development" | "review" | "assessment" | "free",
) {
  if (!path.isAbsolute(root)) throw new Error("The cyber profile directory must be absolute")
  const selectedMode = mode ?? inherited.OPENCYBER_MODE ?? "assessment"
  if (!["development", "review", "assessment", "free"].includes(selectedMode))
    throw new Error("Invalid cyber process mode")
  const env = { ...inherited }
  delete env.OPENCODE_CONFIG
  delete env.OPENCODE_CONFIG_CONTENT
  return {
    ...env,
    XDG_DATA_HOME: path.join(root, "data"),
    XDG_CONFIG_HOME: path.join(root, "config"),
    XDG_CACHE_HOME: path.join(root, "cache"),
    XDG_STATE_HOME: path.join(root, "state"),
    TMPDIR: path.join(root, "tmp"),
    TMP: path.join(root, "tmp"),
    TEMP: path.join(root, "tmp"),
    OPENCODE_CONFIG_DIR: path.join(root, "config", "opencode"),
    OPENCODE_DB: path.join(root, "data", "opencode", "opencode.db"),
    OPENCODE_TUI_CHANNEL: "cyber",
    // Profiles are already isolated under their own root; keep the historical layout inside it.
    OPENCODE_APP_NAME: "opencode",
    OPENCYBER_MODE: selectedMode,
  }
}

// The profile holds sealed credentials and engagement evidence, so POSIX keeps it user-only even when the
// directory already existed. Windows relies on the profile directory's ACL, as the key file does.
export async function createProfile(root: string) {
  await mkdir(root, { recursive: true, mode: 0o700 })
  await mkdir(path.join(root, "tmp"), { recursive: true, mode: 0o700 })
  if (process.platform !== "win32") await chmod(root, 0o700)
}
