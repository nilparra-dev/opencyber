export * as ForkCyberWorkspace from "./workspace.js"

import { Effect } from "effect"
import { lstat, mkdir, readlink, realpath } from "node:fs/promises"
import path from "node:path"
import { Session } from "@opencode/schema/session"

export const Subdirectories = ["notes", "research", "reports", "tmp"] as const
export type Subdirectory = (typeof Subdirectories)[number]

export type Paths = {
  readonly root: string
  readonly notes: string
  readonly research: string
  readonly reports: string
  readonly tmp: string
}

export function root(data: string) {
  return path.join(data, "opencyber", "workspaces")
}

function segment(owner: string) {
  // Session IDs normally contain only safe characters; escape anything else so a custom ID cannot traverse paths.
  return owner.replace(/[^A-Za-z0-9_-]/g, (character) => `_${character.codePointAt(0)!.toString(16)}`)
}

export function directory(data: string, owner: string) {
  return path.join(root(data), segment(owner))
}

export function paths(data: string, owner: string): Paths {
  const base = directory(data, owner)
  return {
    root: base,
    notes: path.join(base, "notes"),
    research: path.join(base, "research"),
    reports: path.join(base, "reports"),
    tmp: path.join(base, "tmp"),
  }
}

export function contains(parent: string, candidate: string) {
  return inside(path, parent, candidate)
}

/**
 * Resolve every existing symlink along `file`, including ancestors of a path that does not exist yet. A missing
 * leaf keeps its remaining segments so a workspace write cannot escape through a symlinked parent directory.
 */
export async function canonical(file: string) {
  let current = path.resolve(file)
  const rest: string[] = []
  for (let hops = 0; hops < 64; hops++) {
    try {
      return path.resolve(await realpath(current), ...rest.toReversed())
    } catch (error) {
      const link = await lstat(current).catch(() => undefined)
      if (link?.isSymbolicLink()) {
        const target = await readlink(current).catch(() => undefined)
        if (target === undefined) return path.resolve(current, ...rest.toReversed())
        current = path.resolve(path.dirname(current), target)
        continue
      }
      const code = error instanceof Error && "code" in error ? error.code : undefined
      if (code !== "ENOENT" && code !== "ENOTDIR") return path.resolve(current, ...rest.toReversed())
      const parent = path.dirname(current)
      if (parent === current) return path.resolve(current, ...rest.toReversed())
      rest.push(path.basename(current))
      current = parent
    }
  }
  throw new Error("Too many symbolic links while resolving a workspace path")
}

function inside(rules: path.PlatformPath, parent: string, candidate: string) {
  const relative = rules.relative(parent, candidate)
  return relative === "" || (!relative.startsWith("..") && !rules.isAbsolute(relative))
}

export const ensure = Effect.fn("ForkCyberWorkspace.ensure")(function* (data: string, owner: string) {
  const value = paths(data, owner)
  yield* Effect.promise(() =>
    Promise.all(
      [value.root, ...Subdirectories.map((name) => value[name])].map((item) => mkdir(item, { recursive: true })),
    ),
  ).pipe(Effect.orDie)
  return value
})

export const owns = Effect.fn("ForkCyberWorkspace.owns")(function* (
  data: string,
  sessionID: Session.ID,
  target: string,
  rules: path.PlatformPath,
  sessions: { readonly get: (sessionID: Session.ID) => Effect.Effect<{ readonly parentID?: Session.ID } | undefined> },
) {
  if (!inside(rules, root(data), target)) return false
  let owner = sessionID
  while (true) {
    const session = yield* sessions.get(owner)
    if (!session?.parentID) break
    owner = session.parentID
  }
  const own = yield* ensure(data, owner)
  // Resolve both the workspace and the whole candidate path so a symlink to another audit never grants its files.
  const ownRoot = yield* Effect.promise(() => canonical(own.root))
  const candidate = yield* Effect.promise(() => canonical(target))
  return inside(rules, ownRoot, candidate)
})

export function guidance(value: Paths) {
  return `Audit workspace (stable, editable): ${value.root}. Prepared folders: notes/ (${value.notes}), research/ (${value.research}), reports/ (${value.reports}), tmp/ (${value.tmp}). Save drafts, notes and report exports inside this workspace using these paths. Raw evidence remains in evidence.sqlite outside the workspace and is read through evidence; do not treat workspace copies as original evidence.`
}
