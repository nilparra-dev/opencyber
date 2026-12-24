export * as ForkCyberWorkspace from "./workspace.js"

import { Effect } from "effect"
import { mkdir } from "node:fs/promises"
import path from "node:path"
import { Session } from "@opencode/schema/session"
import { Environment } from "../environment/index.js"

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
  resolve: (file: string) => Effect.Effect<string, Environment.Failed>,
) {
  if (!inside(rules, root(data), target)) return false
  let owner = sessionID
  while (true) {
    const session = yield* sessions.get(owner)
    if (!session?.parentID) break
    owner = session.parentID
  }
  const own = yield* ensure(data, owner)
  const ownRoot = yield* resolve(own.root)
  const parent = yield* resolve(rules.dirname(target))
  const candidate = yield* resolve(target)
  return (
    inside(rules, ownRoot, parent) &&
    (inside(rules, ownRoot, candidate) || inside(rules, parent, rules.join(parent, rules.basename(target))))
  )
})

export function guidance(value: Paths) {
  return `Audit workspace (stable, editable): ${value.root}. Prepared folders: notes/ (${value.notes}), research/ (${value.research}), reports/ (${value.reports}), tmp/ (${value.tmp}). Save drafts, notes and report exports inside this workspace using these paths. Raw evidence remains in evidence.sqlite outside the workspace and is read through evidence; do not treat workspace copies as original evidence.`
}
