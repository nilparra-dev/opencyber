import { spawnSync } from "node:child_process"
import { existsSync, readFileSync, readdirSync } from "node:fs"
import path from "node:path"

// Verifies that FORK.md section 7 still describes the fork, so the ledger cannot silently rot.
// Three consumers read that table: the release notes (fork-release.yml extracts it with awk), the
// conflict resolver (fork-resolve.yml tells an agent to follow section 6, which keys on "is this
// file recorded?") and a human mid-merge. Completeness used to be a documented manual check.
//
// Usage: bun script/fork-ledger-check.ts [ref] [--worktree]

const CODE_EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"])
const BUDGET_EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx"])
const DEFAULT_UPSTREAM_LINE_BUDGET = 80
// Existing inline upstream patches Track 1 is shrinking. Each entry caps the file's current changed-line count
// so no new large patch can grow here while the existing ones move to fork-owned modules.
const LEGACY_LARGE_UPSTREAM_FILES: Readonly<Record<string, number>> = {
  "packages/core/src/session/transfer.ts": 27,
  "packages/tui/src/ui/dialog-export-options.tsx": 440,
  "packages/tui/src/routes/session/index.tsx": 97,
}
const root = path.join(import.meta.dir, "..")
const ref = process.argv.slice(2).find((arg) => arg !== "--worktree") ?? "HEAD"

const git = (...args: string[]) => spawnSync("git", args, { cwd: root, encoding: "utf8" })

function releaseNumber(tag: string) {
  const [major, minor, patch] = tag.slice(1).split(".").map(Number)
  return major * 1_000_000 + minor * 1_000 + patch
}

// Newest release the ref already contains: a release published after the last sync would
// otherwise list every version bump as a fork change and block the PRs that deliver the sync.
const tag = git("tag", "-l", "v2.*", "--merged", ref)
  .stdout.split("\n")
  .map((value) => value.trim())
  .filter((value) => /^v2\.\d+\.\d+$/.test(value))
  .sort((a, b) => releaseNumber(a) - releaseNumber(b))
  .pop()

if (!tag) {
  console.error(`no upstream v2.X.Y tag in this clone; fetch them first:`)
  console.error(`  git fetch --no-tags https://github.com/anomalyco/opencode.git '+refs/tags/v2.*:refs/tags/v2.*'`)
  process.exit(1)
}

const diff = git("diff", "--name-only", process.argv.includes("--worktree") ? tag : `${tag}...${ref}`)
if (diff.status !== 0) {
  console.error(diff.stderr.trim())
  process.exit(1)
}

const changed = diff.stdout.split("\n").filter(Boolean)
const existsInTag = (file: string) =>
  spawnSync("git", ["cat-file", "-e", `${tag}:${file}`], { cwd: root, stdio: "ignore" }).status === 0
const upstreamFiles = changed.filter(existsInTag)
const changedLines = numstat(process.argv.includes("--worktree") ? tag : `${tag}...${ref}`)
const ledger = readLedger()

const checks = [
  {
    label: "every changed upstream file has an active section 7 entry",
    offenders: upstreamFiles.filter((file) => !ledger.covers(file)),
  },
  {
    label: "every changed upstream non-generated code file carries a // fork: marker",
    offenders: upstreamFiles.filter(
      (file) =>
        CODE_EXTENSIONS.has(path.extname(file)) &&
        existsSync(path.join(root, file)) &&
        !generatedClient(file) &&
        !hasMarker(file),
    ),
  },
  {
    label: `every changed upstream code file stays within its ${DEFAULT_UPSTREAM_LINE_BUDGET}-line diff budget`,
    offenders: upstreamFiles
      .filter((file) => BUDGET_EXTENSIONS.has(path.extname(file)) && !generatedCode(file) && !testFile(file))
      .flatMap((file) => {
        const total = changedLines.get(file) ?? 0
        const cap = LEGACY_LARGE_UPSTREAM_FILES[file] ?? DEFAULT_UPSTREAM_LINE_BUDGET
        return total > cap ? [`${file} (${total} changed lines, cap ${cap})`] : []
      }),
  },
  {
    label: "every (F-00N) a marker references is defined in section 7",
    offenders: [...new Set(changed.flatMap(markerIds))].filter((id) => !ledger.defined.has(id)),
  },
  {
    // F-032 keeps one English README; an upstream sync can add a translation without a conflict.
    label: "no upstream README translations are present",
    offenders: readdirSync(root).filter((file) => /^README\..+\.md$/.test(file)),
  },
]

console.log(`upstream tag: ${tag}`)
console.log(
  `changed paths: ${changed.length} (${upstreamFiles.length} upstream, ${changed.length - upstreamFiles.length} fork-only)`,
)
console.log(`defined ledger ids: ${[...ledger.defined].join(", ")}`)

const failed = checks.map(printCheck).some(Boolean)
if (failed) {
  console.error(`\nUpdate FORK.md section 7 (and section 4 for fork-only files), then re-run:`)
  console.error(`  bun script/fork-ledger-check.ts`)
  process.exit(1)
}

function printCheck(check: { label: string; offenders: string[] }) {
  if (check.offenders.length === 0) {
    console.log(`ok: ${check.label}`)
    return false
  }
  console.error(`FAIL: ${check.label}`)
  for (const offender of check.offenders) console.error(`  - ${offender}`)
  return true
}

type Ledger = { defined: Set<string>; covers: (file: string) => boolean }

function readLedger(): Ledger {
  const lines = readFileSync(path.join(root, "FORK.md"), "utf8").split("\n")
  const start = lines.findIndex((line) => line.startsWith("## 7."))
  if (start < 0) throw new Error("FORK.md has no section 7")

  const body = lines.slice(start)
  const next = body.findIndex((line, index) => index > 0 && line.startsWith("## "))
  const retired = body.findIndex((line, index) => index > 0 && line.startsWith("### Retired"))
  const rowsOf = (section: string[]) => section.filter((line) => /^\| F-\d{3} \|/.test(line)).map(cellsOf)
  const all = rowsOf(body.slice(0, next < 0 ? body.length : next))
  const active = rowsOf(body.slice(0, retired < 0 ? body.length : retired))
  if (all.length === 0) throw new Error("section 7 has no ledger rows")

  const paths = active.flatMap((cells) => backticked(cells[1] ?? "").map((value) => value.trim()))
  return {
    defined: new Set(all.map((cells) => cells[0])),
    covers: (file) => paths.some((candidate) => file === candidate || file.startsWith(`${trimSlash(candidate)}/`)),
  }
}

function cellsOf(line: string) {
  return line
    .split(/(?<!\\)\|/)
    .slice(1, -1)
    .map((cell) => cell.trim())
}

function trimSlash(candidate: string) {
  return candidate.replace(/\/+$/, "")
}

function backticked(text: string) {
  return [...text.matchAll(/`([^`]+)`/g)].map((match) => match[1])
}

function hasMarker(file: string) {
  return /\/\/ fork:|\/\* fork:/.test(readFileSync(path.join(root, file), "utf8"))
}

function generatedClient(file: string) {
  // Public API changes regenerate these outputs; inserting markers by hand violates AGENTS.md.
  // Their owning Protocol/Schema patch and the generated paths still require a ledger entry.
  return [
    "packages/client/src/promise/generated/",
    "packages/client/src/effect/generated/",
    "packages/client/src/effect/api/",
    "packages/cli-rs/crates/api/src/generated/",
    "packages/cli-rs/crates/api-types/src/types.rs",
    "packages/cli-rs/crates/api-types/src/client.rs",
    "packages/cli-rs/crates/local/src/generated/flags.rs",
    "packages/cli-rs/crates/plugin/src/operations.json",
    "packages/cli-rs/crates/plugin/src/client-samples.json",
    "packages/cli-rs/crates/plugin/src/script/opencode-plugin.d.ts",
    "packages/cli-rs/crates/plugin/src/pipe/compat.js",
    "packages/cli-rs/crates/plugin/src/pipe/compat/",
  ].some((prefix) => file.startsWith(prefix))
}

function generatedCode(file: string) {
  return generatedClient(file) || file.endsWith(".gen.ts")
}

function testFile(file: string) {
  return /\.(test|spec)\.(ts|tsx|js|jsx)$/.test(file) || /(^|\/)(test|tests)\//.test(file)
}

function numstat(spec: string) {
  const result = git("diff", "--numstat", spec)
  if (result.status !== 0) {
    console.error(result.stderr.trim())
    process.exit(1)
  }
  return new Map(
    result.stdout
      .split("\n")
      .filter(Boolean)
      .map((line) => {
        const [added, deleted, file] = line.split("\t")
        return [file, (Number(added) || 0) + (Number(deleted) || 0)] as const
      }),
  )
}

function markerIds(file: string) {
  if (!existsSync(path.join(root, file))) return []
  const text = readFileSync(path.join(root, file), "utf8")
  return [...text.matchAll(/\/\/ fork:[^\n]*\((F-\d{3})\)/g)].map((match) => match[1])
}
