export * as ForkCyberExport from "./export.js"

import type { Tool } from "@opencode/schema/tool"
import { Cause, Effect, Exit } from "effect"
import { stat } from "node:fs/promises"
import path from "node:path"
import { Permission } from "../permission.js"
import { ForkCyberPolicy } from "./policy.js"
import { ForkCyberRoles } from "./roles.js"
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
  readonly requested: string
  readonly alternative: string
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
  readonly denied_by: "opencyber" | "operating_system"
  readonly retry_same_request: false
}

export type Destination = Allowed | Rejected

export class RejectedError extends Error {
  readonly _tag = "ForkCyberExport.Rejected"
  constructor(readonly rejection: Rejected) {
    super(rejection.message)
  }
}

type Probe = {
  readonly kind: "missing" | "directory" | "other" | "unavailable"
  readonly code?: string
  readonly message?: string
}

const osPermissionCodes = new Set(["EACCES", "EPERM", "EROFS"])

export function errorCode(error: unknown): string | undefined {
  let current: unknown = error
  for (let depth = 0; depth < 4 && current !== undefined; depth++) {
    if (typeof current === "object" && current !== null) {
      if ("code" in current && typeof current.code === "string") return current.code
      if ("errno" in current && typeof current.errno === "number") {
        if (current.errno === -13 || current.errno === -1) return "EACCES"
      }
      current = "cause" in current ? current.cause : undefined
    } else return undefined
  }
  return undefined
}

function osPermissionFailure(error: unknown) {
  const code = errorCode(error)
  if (code !== undefined && osPermissionCodes.has(code)) return { code }
  const message = error instanceof Error ? error.message : String(error)
  if (/\b(EACCES|EPERM|EROFS)\b/.test(message)) return { code: message.match(/\b(EACCES|EPERM|EROFS)\b/)![1]! }
  return undefined
}

async function probe(file: string): Promise<Probe> {
  try {
    return (await stat(file)).isDirectory() ? { kind: "directory" } : { kind: "other" }
  } catch (error) {
    const code = errorCode(error)
    if (code === "ENOENT" || code === "ENOTDIR") return { kind: "missing" }
    return {
      kind: "unavailable",
      code,
      message: error instanceof Error ? error.message : String(error),
    }
  }
}

function rejected(
  input: Omit<Rejected, "status" | "retry_same_request" | "denied_by"> & { readonly denied_by?: Rejected["denied_by"] },
): Rejected {
  return {
    status: "rejected",
    ...input,
    denied_by: input.denied_by ?? "opencyber",
    retry_same_request: false,
  }
}

export function osRejection(
  destination: Allowed,
  file: string,
  error: unknown,
): Rejected {
  const permission = osPermissionFailure(error)
  const detail = error instanceof Error ? error.message : String(error)
  return rejected({
    requested: destination.requested,
    resolved: destination.resolved,
    alternative: destination.alternative,
    reason: permission === undefined ? "os_write_failed" : "os_permission_denied",
    message:
      permission === undefined
        ? `The operating system could not write ${file}: ${detail}. This is an operating-system failure, not an OpenCyber policy denial.`
        : `The operating system denied access to ${file} (${permission.code}). This is an operating-system permission failure, not an OpenCyber policy denial; fix the filesystem permissions/ACL or choose another destination.`,
    allowed: destination.allowed,
    denied_by: "operating_system",
  })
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
      requested: requestedAbsolute,
      alternative: defaultDir,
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
  if (destinationType.kind === "other")
    return rejected({
      requested: requestedAbsolute,
      resolved: destination,
      alternative,
      reason: "destination_not_directory",
      message: "The export destination exists and is not a directory.",
      allowed: [allowedRoot],
    })
  if (destinationType.kind === "unavailable") {
    const permission = osPermissionFailure({ code: destinationType.code, message: destinationType.message })
    return rejected({
      requested: requestedAbsolute,
      resolved: destination,
      alternative,
      reason: permission === undefined ? "destination_unavailable" : "os_permission_denied",
      message:
        permission === undefined
          ? `The export destination is unavailable: ${destinationType.message}. This is an operating-system/filesystem failure, not an OpenCyber policy denial.`
          : `The operating system denied access to ${destination} (${permission.code}). This is an operating-system permission failure, not an OpenCyber policy denial; fix the filesystem permissions/ACL or choose another destination.`,
      allowed: [allowedRoot],
      denied_by: "operating_system",
    })
  }

  if (inside(allowedRootReal, destination)) {
    const outputDir = inside(allowedRoot, requestedAbsolute) ? requestedAbsolute : destination
    return {
      status: "allowed",
      output_dir: outputDir,
      resolved: destination,
      requested: requestedAbsolute,
      alternative,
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
      requested: requestedAbsolute,
      alternative,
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

export type WorkspacePermissions = {
  readonly mode: ForkCyberPolicy.Mode
  readonly active_folder: string
  readonly allowed_destinations: readonly string[]
  readonly folders: {
    readonly notes: string
    readonly research: string
    readonly reports: string
    readonly tmp: string
  }
  readonly report_export_default: string
  readonly requires_approval: readonly { readonly action: string; readonly when: string }[]
  readonly denial_sources: {
    readonly opencyber: string
    readonly operating_system: string
  }
}

/** The permission summary shown in context and capabilities, derived from the same policy, workspace and export rules. */
export function summary(input: {
  readonly mode: ForkCyberPolicy.Mode
  readonly workspace: ForkCyberWorkspace.Paths
}): WorkspacePermissions {
  const unrestricted = ForkCyberPolicy.unrestricted(input.mode)
  const requiresApproval =
    input.mode === "assessment"
      ? [
          {
            action: Action,
            when: "Exporting a cyber_report writeup outside the active audit folder; approval applies to the concrete resolved destination.",
          },
          {
            action: ForkCyberRoles.validationPermission,
            when: "Running any R2 validation action declared by the engagement; approval applies to one action and target and expires.",
          },
        ]
      : []
  return {
    mode: input.mode,
    active_folder: input.workspace.root,
    allowed_destinations: unrestricted ? ["*"] : [input.workspace.root],
    folders: {
      notes: input.workspace.notes,
      research: input.workspace.research,
      reports: input.workspace.reports,
      tmp: input.workspace.tmp,
    },
    report_export_default: path.join(input.workspace.reports, "writeup-<timestamp>"),
    requires_approval: requiresApproval,
    denial_sources: {
      opencyber:
        "Policy, scope, role, approval and another-audit denials are OpenCyber denials (outside_scope/refused_by_policy diagnostics, or rejected results with denied_by opencyber).",
      operating_system:
        "Filesystem ACL/permission failures (EACCES, EPERM, EROFS) are operating-system failures (rejected results with denied_by operating_system and reason os_permission_denied or os_write_failed), not OpenCyber policy denials.",
    },
  }
}

export function describe(value: WorkspacePermissions) {
  const lines = [
    "Workspace permissions (effective server rules):",
    `- Mode: ${value.mode}`,
    `- Active folder: ${value.active_folder}`,
    `- Allowed destinations without approval: ${value.allowed_destinations.join(", ")}`,
    `- Prepared folders: notes/ (${value.folders.notes}), research/ (${value.folders.research}), reports/ (${value.folders.reports}), tmp/ (${value.folders.tmp})`,
    `- Report export default: ${value.report_export_default}`,
  ]
  if (value.requires_approval.length === 0) lines.push("- Actions requiring operator approval: none in this mode")
  else {
    lines.push("- Actions requiring operator approval:")
    for (const item of value.requires_approval) lines.push(`  - ${item.action}: ${item.when}`)
  }
  lines.push(`- OpenCyber denial: ${value.denial_sources.opencyber}`)
  lines.push(`- Operating-system failure: ${value.denial_sources.operating_system}`)
  return lines.join("\n")
}
