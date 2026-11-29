// fork: export profile selection shared by JSON, Markdown and clipboard (F-023).
export type ExportProfile = "redacted" | "analysis" | "private" | "sanitized"

const profiles: readonly ExportProfile[] = ["redacted", "analysis", "private", "sanitized"]

/** The TUI always starts from the redacted profile, the same default as the CLI. */
export const defaultExportProfile: ExportProfile = profiles[0]

export function nextExportProfile(profile: ExportProfile) {
  return profiles[(profiles.indexOf(profile) + 1) % profiles.length]
}
