export * as ForkCyberExport from "./export.js"

import type { Tool } from "@opencode/schema/tool"
import { Cause, Effect, Exit } from "effect"
import { stat } from "node:fs/promises"
import path from "node:path"
import { Permission } from "../permission.js"
import { ForkCyberPolicy } from "./policy.js"
import { ForkCyberWorkspace } from "./workspace.js"

// Exporting outside an audit workspace always asks for approval of that concrete destination in assessment mode.
export const Action = "cyber_export"
export type Invocation = Pick<Tool.Context, "sessionID" | "agent" | "messageID" | "id">

export interface ResolveInput {
  readonly directory: string
  readonly workspace?: string
  readonly data?: string
  readonly cyberMode: ForkCyberPolicy.Mode
  readonly requested?: string
  readonly permission?: Permission.Interface
  readonly context?: Invocation
}

export type Allowed = {
  readonly status: "allowed"
  readonly output_dir: string
  readonly resolved: string
  readonly scope: "workspace" | "approved_external" | "free"
  readonly allowed: readonly string[]
  readonly approval_required: boolean
}

export type Rejected = {
  readonly status: "rejected"
  readonly requested: string
  readonly resolved?: string
  readonly alternative: string
  readonly reason: string
  readonly message: string
  readonly allowed: readonly string[]
  readonly retry_same_request: false
}

export type Destination = Allowed | Rejected

export class RejectedError extends Error {
  readonly _tag = "ForkCyberExport.Rejected"
  constructor(readonly rejection: Rejected) {
    super(rejection.message)
  }
}

type Probe = { readonly kind: "missing" | "directory" | "other" | "unavailable"; readonly message?: string }

async function probe(file: string): Promise<Probe> {
  try {
    return (await stat(file)).isDirectory() ? { kind: "directory" } : { kind: "other" }
  } catch (error) {
    const code = error instanceof Error && "code" in error ? error.code : undefined
    if (code === "ENOENT" || code === "ENOTDIR") return { kind: "missing" }
    return {
      kind: "unavailable",
      message: error instanceof Error ? error.message : String(error),
    }
  }
}

function rejected(input: Omit<Rejected, "status" | "retry_same_request">): Rejected {
  return { status: "rejected", ...input, retry_same_request: false }
}

function inside(root: string, candidate: string) {
  return ForkCyberWorkspace.contains(root, candidate)
}

async function workspaceRoots(input: {
  readonly directory: string
  readonly workspace?: string
  readonly data?: string
}) {
  const directory = path.resolve(input.directory)
  const workspace = input.workspace ? path.resolve(input.workspace) : undefined
  const workspaceBase = input.data
    ? path.join(input.data, "opencyber", "workspaces")
    : workspace
      ? path.dirname(workspace)
      : undefined
  const [workspaceReal, workspacesReal] = await Promise.all([
    workspace ? ForkCyberWorkspace.canonical(workspace) : Promise.resolve(undefined),
    workspaceBase ? ForkCyberWorkspace.canonical(workspaceBase) : Promise.resolve(undefined),
  ])
  return { directory, workspace, workspaceReal, workspacesReal }
}

function otherAudit(target: string, workspaceReal: string | undefined, workspacesReal: string | undefined) {
  return (
    workspaceReal !== undefined &&
    workspacesReal !== undefined &&
    inside(workspacesReal, target) &&
    !inside(workspaceReal, target)
  )
}

export const resolve = Effect.fnUntraced(function* (input: ResolveInput) {
  const { directory, workspace, workspaceReal, workspacesReal } = yield* Effect.promise(() => workspaceRoots(input))
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19)
  const scope = workspace ?? directory
  const defaultDir = path.join(scope, "reports", `writeup-${stamp}`)
  const requested = input.requested?.trim()
  const requestedAbsolute = requested
    ? path.isAbsolute(requested)
      ? path.resolve(requested)
      : path.resolve(scope, requested)
    : defaultDir

  if (ForkCyberPolicy.unrestricted(input.cyberMode))
    return {
      status: "allowed",
      output_dir: requestedAbsolute,
      resolved: requestedAbsolute,
      scope: "free",
      allowed: [scope],
      approval_required: false,
    } satisfies Allowed

  const allowedRoot = workspace ?? path.join(directory, "reports")
  const [destination, allowedRootReal, reportsCandidateReal] = yield* Effect.promise(() =>
    Promise.all([
      ForkCyberWorkspace.canonical(requestedAbsolute),
      ForkCyberWorkspace.canonical(allowedRoot),
      ForkCyberWorkspace.canonical(
        workspace
          ? path.join(workspace, "reports", `writeup-${stamp}`)
          : path.join(directory, "reports", `writeup-${stamp}`),
      ),
    ]),
  )
  const reportsCandidate = path.join(scope, "reports", `writeup-${stamp}`)
  const alternative =
    inside(allowedRootReal, reportsCandidateReal) &&
    !otherAudit(reportsCandidateReal, workspaceReal, workspacesReal)
      ? reportsCandidate
      : workspace
        ? path.join(workspace, `writeup-${stamp}`)
        : reportsCandidate

  if (otherAudit(destination, workspaceReal, workspacesReal))
    return rejected({
      requested: requestedAbsolute,
      resolved: destination,
      alternative,
      reason: "other_audit_workspace",
      message:
        "That destination resolves inside another audit's workspace. OpenCyber does not allow exports into another audit; choose a destination inside this audit's workspace.",
      allowed: [allowedRoot],
    })

  const destinationType = yield* Effect.promise(() => probe(destination))
  if (destinationType.kind === "other" || destinationType.kind === "unavailable")
    return rejected({
      requested: requestedAbsolute,
      resolved: destination,
      alternative,
      reason: destinationType.kind === "other" ? "destination_not_directory" : "destination_unavailable",
      message:
        destinationType.kind === "other"
          ? "The export destination exists and is not a directory."
          : `The export destination is unavailable: ${destinationType.message}`,
      allowed: [allowedRoot],
    })

  if (inside(allowedRootReal, destination)) {
    const outputDir = inside(allowedRoot, requestedAbsolute) ? requestedAbsolute : destination
    return {
      status: "allowed",
      output_dir: outputDir,
      resolved: destination,
      scope: "workspace",
      allowed: [allowedRoot],
      approval_required: false,
    } satisfies Allowed
  }

  if (!input.permission || !input.context)
    return rejected({
      requested: requestedAbsolute,
      resolved: destination,
      alternative,
      reason: "approval_unavailable",
      message:
        "An external export needs an active tool session to request approval for that concrete destination. Use a destination inside the audit workspace or the returned alternative.",
      allowed: [allowedRoot],
    })

  const asked = yield* input.permission
    .assert({
      action: Action,
      resources: [destination],
      metadata: {
        required: true,
        requested: requestedAbsolute,
        resolved: destination,
        alternative,
      },
      sessionID: input.context.sessionID,
      agent: input.context.agent,
      source: { type: "tool", messageID: input.context.messageID, id: input.context.id },
    })
    .pipe(Effect.exit)
  if (Exit.isSuccess(asked))
    return {
      status: "allowed",
      output_dir: destination,
      resolved: destination,
      scope: "approved_external",
      allowed: [allowedRoot],
      approval_required: true,
    } satisfies Allowed
  if (Cause.hasInterruptsOnly(asked.cause)) return yield* Effect.failCause(asked.cause)

  const failure = Cause.squash(asked.cause)
  if (failure instanceof Permission.DeclinedError)
    return rejected({
      requested: requestedAbsolute,
      resolved: destination,
      alternative,
      reason: "approval_declined",
      message:
        "The operator declined this export destination. Nothing was written; use the permitted alternative or ask the operator before choosing another external destination.",
      allowed: [allowedRoot],
    })
  if (failure instanceof Permission.CorrectedError)
    return rejected({
      requested: requestedAbsolute,
      resolved: destination,
      alternative,
      reason: "approval_corrected",
      message: failure.feedback,
      allowed: [allowedRoot],
    })
  if (failure instanceof Permission.BlockedError)
    return rejected({
      requested: requestedAbsolute,
      resolved: destination,
      alternative,
      reason: "permission_denied",
      message: failure.message,
      allowed: [allowedRoot],
    })
  return rejected({
    requested: requestedAbsolute,
    resolved: destination,
    alternative,
    reason: "permission_denied",
    message: failure instanceof Error ? failure.message : String(failure),
    allowed: [allowedRoot],
  })
})

/** Resolve a local image path for an export; another audit's workspace and paths outside the allowed roots are unreadable. */
export const local = Effect.fnUntraced(function* (input: {
  readonly directory: string
  readonly workspace?: string
  readonly data?: string
  readonly cyberMode: ForkCyberPolicy.Mode
  readonly path: string
}) {
  const { directory, workspace, workspaceReal, workspacesReal } = yield* Effect.promise(() => workspaceRoots(input))
  const resolved = path.isAbsolute(input.path)
    ? path.resolve(input.path)
    : path.resolve(workspace ?? directory, input.path)
  if (ForkCyberPolicy.unrestricted(input.cyberMode)) return resolved
  const destination = yield* Effect.promise(() => ForkCyberWorkspace.canonical(resolved).catch(() => undefined))
  if (!destination) return undefined
  if (otherAudit(destination, workspaceReal, workspacesReal)) return undefined
  const allowed = yield* Effect.promise(() =>
    Promise.all([directory, ...(workspace ? [workspace] : [])].map((root) => ForkCyberWorkspace.canonical(root))),
  )
  return allowed.some((root) => inside(root, destination)) ? destination : undefined
})
