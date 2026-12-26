export * as ForkCyberGovernanceTools from "./governance.js"

import { Effect, Option, Schema } from "effect"
import { Tool } from "@opencode/schema/tool"
import { normalizedName } from "../../tool/runtime.js"
import { Wildcard } from "../../util/wildcard.js"
import { ForkCyberAdvice } from "../advice.js"
import { ForkCyberCoverageGate } from "../coverage-gate.js"
import { ForkCyberDecision } from "../decision.js"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberEngagement } from "../engagement.js"
import { ForkCyberEnvironment } from "../environment.js"
import { ForkCyberExport } from "../export.js"
import { ForkCyberFindings } from "../findings.js"
import { ForkCyberLanguage } from "../language.js"
import { ForkCyberNativeTools } from "../native-tools.js"
import { ForkCyberNotes } from "../notes.js"
import { ForkCyberPolicy } from "../policy.js"
import { ForkCyberRedaction } from "../redaction.js"
import { ForkCyberReportExport } from "../report-export.js"
import { ForkCyberRoles } from "../roles.js"
import { ForkCyberScope } from "../scope.js"
import { ForkCyberStore } from "../store.js"
import { ForkCyberStoreWebSession } from "../store-web-session.js"
import { ForkCyberWriteup } from "../writeup.js"
import { ForkCyberToolNames } from "../tool-names.js"
import { ForkCyberToolRuntime } from "./runtime.js"

export const register = Effect.fnUntraced(function* (runtime: ForkCyberToolRuntime.Runtime) {
  const ctx = runtime.context
  const cyberMode = runtime.cyberMode
  const engagement = runtime.engagement
  const global = runtime.global
  const loadNotes = runtime.loadNotes
  const permission = runtime.permission
  const store = runtime.store
  const topLevel = runtime.topLevel
  const workspace = runtime.workspace
  const writes = runtime.writes

  yield* runtime.context.tool.transform((editor) => {
    editor.add({
      name: "capabilities",
      options: { codemode: false },
      input: Schema.Struct({
        // Defaults to the calling agent. Use it only to inspect another role before delegating.
        role: Schema.optional(Schema.String),
      }),
      description:
        "Diagnose effective role capabilities without contacting targets, reading service credentials or installing components. Returns one compact tool catalog for the current role, a role matrix, the optional browser configuration used for PDF rendering, web_session availability (only status and a block reason, never identities or credential values) and workspace_permissions: the active folder, permitted destinations, actions requiring approval and the distinction between OpenCyber denials and operating-system permission failures. Set role to inspect another role before delegating. MCP namespaces unrelated to cyber (nightmail, rea) are summarized by count instead of repeated. External MCP servers, when configured, are counted apart; no MCP is installed automatically.",
      execute: (input, context) =>
        Effect.gen(function* () {
          const environment = yield* ForkCyberEnvironment.doctor(global.config)
          const webSession = yield* ForkCyberStoreWebSession.status(global.state)
          const auditWorkspace = yield* workspace(context.sessionID)
          const workspacePermissions = ForkCyberExport.summary({ mode: cyberMode, workspace: auditWorkspace })
          const inventory = yield* ctx.tool.list()
          const agents = yield* ctx.agent.list()
          const session = yield* ctx.session.get({ sessionID: context.sessionID })
          const unrelated = new Set(["nightmail", "rea"])
          const catalog = inventory.map((tool) => ({
            name: tool.id,
            namespace: tool.options?.namespace,
            invocation: tool.options?.codemode === false ? "direct" : "execute",
            path:
              tool.options?.codemode === false
                ? tool.id
                : `tools.${tool.options?.namespace ? `${tool.options.namespace}.` : ""}${normalizedName(tool)}`,
            availability: tool.options?.namespace === "browse" ? "external" : "available",
          }))
          const relevant = catalog.filter((tool) => tool.namespace === undefined || !unrelated.has(tool.namespace))
          const otherNamespaces = [...new Set(catalog.flatMap((tool) => (tool.namespace ? [tool.namespace] : [])))]
            .filter((namespace) => unrelated.has(namespace))
            .map((namespace) => ({
              namespace,
              count: catalog.filter((tool) => tool.namespace === namespace).length,
            }))
          const roles = [...new Set([...ForkCyberRoles.Phase.literals, "cyber-report", context.agent])]
          const rulesFor = (role: string) => {
            const rules = [
              ...(agents.data.find((agent) => agent.id === role)?.permissions ?? []),
              ...(session?.permissions ?? []),
            ]
            return ForkCyberToolNames.permissionRules(rules)
          }
          const toolsFor = (role: string) => {
            const rules = rulesFor(role).rules
            // Match the request catalog's wholly-disabled rule; resource checks still happen at execution.
            const permitted = (action: string) => {
              if (cyberMode === "free") return true
              const rule = rules.findLast((rule) => Wildcard.match(action, rule.action))
              return rule?.resource !== "*" || rule.effect !== "deny"
            }
            const codeMode = ForkCyberDecision.available(cyberMode, role, "execute") && permitted("execute")
            return relevant.filter(
              (tool) =>
                ForkCyberDecision.available(cyberMode, role, tool.name) &&
                permitted(tool.name) &&
                (tool.invocation === "direct" || codeMode),
            )
          }
          const currentRole = input.role ?? context.agent
          const currentTools = toolsFor(currentRole)
          const permissionWarnings = rulesFor(currentRole).warnings
          const currentExecute = currentTools.filter((tool) => tool.invocation === "execute").map((tool) => tool.name)
          const { browser: cyberBrowser, target_contacted, local_effects } = environment
          const engagementDocument = yield* engagement(context.sessionID)
          const declaredActions =
            engagementDocument.status === "ready"
              ? engagementDocument.value.rules_of_engagement.validation?.actions
              : undefined
          const currentRules = rulesFor(currentRole).rules
          const permissionDenied = (action: string) => {
            if (cyberMode === "free") return false
            const rule = currentRules.findLast((rule) => Wildcard.match(action, rule.action))
            return rule?.resource === "*" && rule.effect === "deny"
          }
          const actionDecisions = (name: string) => {
            const declaration = ForkCyberDecision.declaration(name)
            if (declaration === undefined) return []
            if (typeof declaration === "string")
              return [
                {
                  action: null,
                  risk: declaration,
                  ...ForkCyberDecision.decide({ mode: cyberMode, agent: currentRole, tool: name, input: {}, declared: declaredActions }),
                },
              ]
            return Object.entries(declaration).map(([key, risk]) => {
              const dot = key.indexOf(".")
              const input = dot === -1 ? { action: key } : { module: key.slice(0, dot), action: key.slice(dot + 1) }
              return {
                action: key,
                risk,
                ...ForkCyberDecision.decide({ mode: cyberMode, agent: currentRole, tool: name, input, declared: declaredActions }),
              }
            })
          }
          const currentNames = new Set(currentTools.map((tool) => tool.name))
          const registeredNative = [...ForkCyberNativeTools.names].filter((name) =>
            inventory.some((tool) => tool.id === name),
          )
          const missingNative = [...ForkCyberNativeTools.names].filter(
            (name) => !inventory.some((tool) => tool.id === name),
          )
          const decisionCatalog = relevant.map((tool) => {
            const decisions = actionDecisions(tool.name)
            const permissionAllowed = !permissionDenied(tool.name)
            const available = currentNames.has(tool.name)
            const actionDenials = decisions.filter((entry) => entry.decision === "deny")
            const restriction = available
              ? decisions.some((entry) => entry.decision === "ask")
                ? "requires_operator_approval_for_some_actions"
                : null
              : !inventory.some((registered) => registered.id === tool.name)
                ? "not_registered"
                : ForkCyberDecision.declaration(tool.name) !== undefined &&
                    actionDenials.length === decisions.length &&
                    decisions.length > 0
                  ? (actionDenials[0]!.reason ?? "role_or_mode")
                  : !ForkCyberDecision.available(cyberMode, currentRole, tool.name)
                    ? "role_or_mode"
                    : !permissionAllowed
                      ? "permission_rule_denies_tool"
                      : tool.invocation === "execute" && !currentExecute.length
                        ? "execute_inventory_unavailable"
                        : "narrowed_by_permission_or_role"
            return {
              name: tool.name,
              native: ForkCyberNativeTools.names.has(tool.name),
              registered: inventory.some((registered) => registered.id === tool.name),
              invocation: tool.invocation,
              path: tool.path,
              available,
              permission: permissionAllowed ? "allowed" : "denied",
              restriction,
              decisions: decisions.map((entry) => ({
                action: entry.action,
                risk: entry.risk,
                decision: entry.decision,
                reason: entry.reason,
              })),
            }
          })
          return {
            content: JSON.stringify({
              mode: cyberMode,
              effective_mode: cyberMode,
              profile: global.config,
              workspace: auditWorkspace,
              workspace_permissions: workspacePermissions,
              native_catalog: {
                expected: [...ForkCyberNativeTools.names].sort(),
                registered: registeredNative.sort(),
                missing: missingNative.sort(),
              },
              current: {
                role: currentRole,
                tools: currentTools.map((tool) => ({
                  name: tool.name,
                  invocation: tool.invocation,
                  path: tool.path,
                  availability: tool.availability,
                })),
                execute: {
                  permitted: currentExecute.length > 0,
                  invocation: "direct",
                  inventory: currentExecute,
                },
              },
              decision_catalog: decisionCatalog,
              environment: {
                target_contacted,
                local_effects,
                no_network_contacted: target_contacted === false,
                browser: cyberBrowser,
                web_session: webSession,
                browse: "external MCP when configured: call browse.status inside execute for its live state",
              },
              roles: roles.map((role) => {
                const tools = toolsFor(role)
                return {
                  role,
                  effective_phase: role,
                  permitted_count: tools.length,
                  prohibited: relevant.filter((tool) => !tools.includes(tool)).map((tool) => tool.name),
                }
              }),
              other_namespaces: otherNamespaces,
              permission_warnings: permissionWarnings,
              restrictions:
                cyberMode === "free"
                  ? "Free mode has no scope, role, risk, approval or rate gates beyond the operator's own limits. The operator's target authorization and explicit instructions still apply."
                  : "Role and process policy are enforced at execution. Request and resource permissions may narrow this inventory.",
              restriction_explanations: [
                `Effective mode: ${cyberMode}.`,
                `Current role: ${currentRole}. Phase tools: ${ForkCyberRoles.tools(currentRole)?.join(", ") ?? "all"} (${ForkCyberRoles.tools(currentRole) === undefined ? "no role restriction" : `ceiling ${ForkCyberRoles.ceiling(currentRole) ?? "unrestricted"}`}).`,
                ...(declaredActions === undefined
                  ? ["No engagement validation action declaration was evaluated for this response."]
                  : [`Declared R2 validation actions: ${declaredActions.length === 0 ? "none" : declaredActions.join(", ")}.`]),
                "decision_catalog evaluates ForkCyberDecision for every registered tool and action with the current mode, role, permission rules and engagement declarations; it contacts no target.",
              ],
            }),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "capabilities"))),
    })

    editor.add({
      name: "report",
      options: { codemode: false },
      input: Schema.Struct({
        offset: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(0))),
        format: Schema.optional(Schema.Literals(["json", "markdown", "writeup"])),
        // Accepted at the top level as an alias so a caller cannot silently miss the writeup field and generate a PDF
        // it did not ask for. The top-level value wins when both are present.
        render_pdf: Schema.optional(Schema.Boolean),
        writeup: Schema.optional(ForkCyberWriteup.Input),
      }),
      description: `Read a report projection with exact task, execution-class and finding counts. format markdown returns a human-readable summary; format writeup exports a complete vulnerability report bundle (report.md, report.html, report.pdf when a headless browser is available, and assets/ with real screenshots plus rendered evidence cards); json is the default. blocked predecessors and successors, pending coverage and evidence references. obligation_coverage is the compiled unknown register by asset and class: tested, refuted, supported, observed, inconclusive, blocked and not_started, with paginated unknowns and their blocker and next action. Opt-in coverage is historical: when task coverage exists it is read as recorded; when absent the report states coverage_status: not_evaluated and deliberate "Coverage not evaluated" text, never treating missing tasks as complete coverage. validation_coverage and obligation_coverage each carry their own status, evaluated flag and reason; missing validation or obligation tables or an uncompiled obligation register is also reported as not_evaluated. coverage_gate applies deterministic report-integrity gates (cell and total sums, an explicit compiled empty state, dispositions and independent confirmed reviews) and never measures recall. The existing coverage field remains the task page. unattached_executions reports completed work that no task claimed, so free investigation stays visible outside planned coverage. Writeup export works offline from archived evidence without a browser, new captures or target traffic; PDF rendering is optional and a headless browser is used only when already available, never downloaded or installed by the tool. A failed PDF render preserves report.html and report.md and reports pdf_status: failed with pdf_error. Private notes and captures not linked to a finding are excluded from the shared bundle by default; opt in explicitly with writeup.include_notes or writeup.include_unlinked_captures. Set writeup.preview: true to review the exact inclusion manifest, excluded defaults, destination approval state and planned files without writing anything or contacting a target. ${cyberMode === "free" ? "Write the report in the operator's language unless they ask for another language." : "Write the resulting assessment report in English."} The writeup object accepts title, target, author, executive_summary, output_dir, finding_screenshots, extra_findings, render_pdf, include_notes, include_unlinked_captures and preview. ${cyberMode === "free" ? "" : "In assessment mode, output_dir outside the audit workspace asks the operator for approval for that concrete destination. If declined, the result is {\"status\":\"rejected\",\"requested\":...,\"alternative\":...,\"reason\":...}, nothing is written, and the same destination must not be retried unchanged. "}Do not claim that directory listing is disabled because a path returned 403; state which paths returned 403. An empty CAA record is an observation, not a finding. Lists have explicit continuation. Read every asset/class cell; no aggregate percentage replaces a zero. Counts do not prove complete security coverage; preserve observed ports, families, hashes, controls and limitations in conclusions.`,
      execute: (input, context) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(context.sessionID)
          const report = yield* store.report(owner, input.offset)
          const obligationCoverage = yield* store.obligations.report(owner, input.offset)
          const coverageStatus = report.coverage.status === "evaluated" ? "evaluated" : "not_evaluated"
          const output = {
            ...report,
            coverage_status: coverageStatus,
            coverage_evaluated: coverageStatus === "evaluated",
            engagement: yield* engagement(context.sessionID),
            obligation_coverage: obligationCoverage,
            coverage_gate: ForkCyberCoverageGate.evaluate({
              ...obligationCoverage,
              reviews: report.reviews,
            }),
          }
          if (input.format === "writeup") {
            const auditWorkspace = yield* workspace(context.sessionID)
            const bundle = yield* ForkCyberWriteup.generate({
              store,
              owner,
              directory: ctx.location.directory,
              workspace: auditWorkspace.root,
              data: global.data,
              configDir: global.config,
              cyberMode,
              permission,
              context,
              report: output as Record<string, unknown>,
              input:
                input.writeup === undefined
                  ? input.render_pdf === undefined
                    ? {}
                    : { render_pdf: input.render_pdf }
                  : {
                      ...input.writeup,
                      ...(input.render_pdf === undefined ? {} : { render_pdf: input.render_pdf }),
                    },
            }).pipe(
              Effect.catch((error) =>
                error instanceof ForkCyberExport.RejectedError
                  ? Effect.succeed(error.rejection)
                  : Effect.fail(error),
              ),
            )
            return { content: JSON.stringify(bundle) }
          }
          return {
            content:
              input.format === "markdown"
                ? ForkCyberReportExport.markdown(output as Record<string, unknown>)
                : JSON.stringify(output),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "report"))),
    })

    editor.add({
      name: "engagement",
      options: { codemode: false },
      description:
        "Read the effective engagement, effective mode, approved revision, exclusions and any pending proposal with its exact changes. Set manifest to record explicit operator scope and rules, or patch an existing record. Only the top-level session can propose or change scope; child sessions inherit it. In assessment a mutation is stored as a pending proposal only: approved scope stays unchanged until the operator applies it with fork-cyber-authorize.ts. Concurrent edits use an optimistic revision and never silently overwrite. An empty call only reads.",
      input: ForkCyberEngagement.Patch,
      execute: (input, context) =>
        writes
          .withPermit(
            Effect.gen(function* () {
              const ownerID = yield* topLevel(context.sessionID)
              const revision = (yield* store.manifest(ownerID))[0]?.revision ?? 0
              const source = yield* engagement(context.sessionID)
              const modeLine = `Effective mode: ${cyberMode}${cyberMode === "free" ? " (unrestricted synthesized engagement; recorded scope is advisory)" : ""}`
              const approval = (yield* store.approval(ownerID))[0]
              const approvalLine = approval
                ? `Approval: revision ${approval.revision} by ${approval.source} at ${new Date(approval.approved_at).toISOString()} (sha256 ${approval.sha256}).`
                : cyberMode === "assessment"
                  ? "Approval: no approved revision is recorded."
                  : "Approval: not required in this mode."
              const pending = (yield* store.proposal(ownerID))[0]
              const pendingManifest = pending
                ? Option.getOrUndefined(
                    Schema.decodeUnknownOption(Schema.fromJsonString(ForkCyberScope.Manifest))(pending.manifest),
                  )
                : undefined
              const pendingLines = pending
                ? [
                    "",
                    `Pending proposal (not applied; base revision ${pending.base_revision}; current revision ${revision}; stale: ${pending.base_revision !== revision ? "yes" : "no"}; sha256 ${pending.sha256}; proposed by ${pending.session} (${pending.agent}) at ${new Date(pending.created_at).toISOString()}).`,
                    "Authorized scope is unchanged until the operator approves this proposal.",
                    `Proposed changes: ${JSON.stringify(
                      pendingManifest
                        ? ForkCyberEngagement.diff(
                            source.status === "ready" && !source.value.unrestricted ? source.value : undefined,
                            pendingManifest,
                          )
                        : { invalid_proposal: true },
                    )}`,
                  ]
                : []
              if (Object.values(input).every((value) => value === undefined)) {
                if (source.status === "invalid")
                  return yield* new Tool.Error({
                    message: "Invalid engagement record or scope.jsonc. Correct it before continuing.",
                  })
                if (source.status !== "ready")
                  return {
                    content: [
                      modeLine,
                      approvalLine,
                      `Recorded revision: ${revision}.`,
                      "No engagement recorded. Supply manifest with the operator's explicit scope and rules.",
                      ...pendingLines,
                    ].join("\n"),
                  }
                return {
                  content: `${modeLine}\n${approvalLine}\n${ForkCyberScope.render(source.value)}${pendingLines.length > 0 ? `\n${pendingLines.join("\n")}` : ""}`,
                }
              }
              if (
                cyberMode !== "free" &&
                (ownerID !== context.sessionID || ForkCyberRoles.tools(context.agent))
              )
                return yield* new Tool.Error({
                  message: "Only the top-level operator session can change engagement scope.",
                })
              const base = input.manifest ?? (source.status === "ready" ? source.value : undefined)
              if (!base)
                return yield* new Tool.Error({
                  message: "Supply a complete manifest to create or replace a missing or invalid engagement.",
                })
              const updated = ForkCyberEngagement.apply(base, input)
              yield* permission.assert({
                action: "engagement",
                resources: ["*"],
                save: ["*"],
                sessionID: context.sessionID,
                agent: context.agent,
                source: { type: "tool", messageID: context.messageID, id: context.id },
              })
              if (!ForkCyberPolicy.unrestricted(cyberMode)) {
                const manifest = JSON.stringify(updated)
                const proposal = {
                  manifest,
                  sha256: ForkCyberStore.digest(Buffer.from(manifest)),
                  base_revision: revision,
                  session: context.sessionID,
                  agent: context.agent,
                }
                yield* store.saveProposal({ owner: ownerID, ...proposal })
                return {
                  content: JSON.stringify({
                    owner: ownerID,
                    revision,
                    base_revision: revision,
                    proposal: updated,
                    proposal_sha256: proposal.sha256,
                    changes: ForkCyberEngagement.diff(base, updated),
                    exclusions: updated.scope.excluded,
                    applied: false,
                    authorized_scope_unchanged: true,
                    message:
                      "Only the operator can apply scope with fork-cyber-authorize.ts. Existing jobs retain their admitted scope snapshot.",
                  }),
                }
              }
              yield* store.saveManifest(ownerID, updated, revision)
              return { content: `${modeLine}\n${ForkCyberScope.render(updated)}` }
            }),
          )
          .pipe(
            Effect.mapError((error) =>
              error instanceof Tool.Error ? error : ForkCyberDiagnostics.toolError(error, "cyber_tool"),
            ),
          ),
    }),

    editor.add({
      name: "notes",
      options: { codemode: false },
      description:
        "Read or append durable engagement notes. Returns 25 newest entries with sequence cursors and metadata (kind, validated references); pass before to retrieve older entries without duplicates or gaps. Context receives a short bounded summary that pins pending items and blockers. Use kind pending, blocker or reference and references to recorded artifact, execution or finding IDs so open work and valid provenance survive compaction and restart. Retrying a write with the same idempotency_key (or the same call id) keeps one copy. Reporting agents may only read.",
      input: ForkCyberNotes.Patch,
      execute: (input, context) =>
        writes
          .withPermit(
            Effect.gen(function* () {
              if (cyberMode !== "free" && context.agent === "cyber-report" && input.append !== undefined)
                return yield* new Tool.Error({ message: "The reporting agent can only read notes." })
              const ownerID = yield* topLevel(context.sessionID)
              yield* loadNotes(ownerID)
              const entry = input.append?.trim()
              const references = [...new Set(input.references ?? [])]
              if (!entry && (input.kind !== undefined || references.length > 0))
                return yield* new Tool.Error({
                  message: "Note kind and references require an append value.",
                })
              if (entry && references.length > 0) {
                const invalid = yield* store.noteReferences(ownerID, references)
                if (invalid.length > 0)
                  return yield* new Tool.Error({
                    message: `Unknown note references in this engagement: ${invalid.join(", ")}. Recorded artifact, execution or finding IDs are required.`,
                  })
              }
              let appended: { duplicate: boolean } | null = null
              if (entry) {
                const key = input.idempotency_key ?? context.id
                const inserted = yield* store.append(
                  ownerID,
                  entry,
                  `session:${context.sessionID};agent:${context.agent};key:${key}`,
                  { kind: input.kind, references },
                )
                appended = { duplicate: inserted.length === 0 }
              }
              const page = yield* store.notesPage(ownerID, input.before)
              return {
                content: ForkCyberRedaction.text(
                  ForkCyberNotes.encode(appended === null ? page : { ...page, appended }),
                ),
              }
            }),
          )
          .pipe(
            Effect.mapError((error) =>
              error instanceof Tool.Error ? error : ForkCyberDiagnostics.toolError(error, "cyber_tool"),
            ),
          ),
    }),

    editor.add({
      name: "evidence",
      options: { codemode: false },
      description:
        "Read this engagement's captured executions (25 per page), artifact metadata, or a redacted artifact preview. Artifact reads verify the stored bytes against the recorded length and SHA-256 before returning a preview; a mismatch is refused as an integrity failure. The response identifies the view as a redacted preview of the original private bytes and flags incomplete captures (truncated response, interrupted or timed-out execution, error record). Raw bytes remain in the private evidence database. A running record without a result is not proof of success. Tool versions and environment details are unknown unless the tool output records them.",
      input: Schema.Struct({
        execution: Schema.optional(Schema.String),
        artifact: Schema.optional(Schema.String),
        position: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(0))),
        offset: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(0))),
        task: Schema.optional(Schema.String),
        tool: Schema.optional(Schema.String),
        status: Schema.optional(Schema.Literals(["running", "completed", "error"])),
        operation_class: Schema.optional(
          Schema.Literals(["preparation", "source_read", "acquisition", "analysis", "validation", "unknown"]),
        ),
        detail: Schema.optional(Schema.Boolean),
      }),
      execute: (input, context) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(context.sessionID)
          if (input.artifact) {
            const result = yield* store.readArtifact(owner, input.artifact)
            const text = result.bytes.toString("utf8")
            const preview = ForkCyberStore.preview(text, input.position, result.kind)
            const redacted = ForkCyberStore.preview(text, 0, result.kind, Number.MAX_SAFE_INTEGER)
            const provenance = Option.getOrUndefined(
              Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Record(Schema.String, Schema.Json)))(
                result.provenance,
              ),
            )
            const termination = typeof provenance?.termination === "string" ? provenance.termination : null
            const incomplete = incompleteCapture(result, text, termination)
            return {
              content: JSON.stringify({
                sha256: result.sha256,
                integrity: "verified",
                sha256_basis: "private_original_bytes",
                view: "redacted_preview",
                representation: "redacted_preview",
                redacted: true,
                original: {
                  artifact: input.artifact,
                  execution: result.execution,
                  kind: result.kind,
                  media_type: result.media_type,
                  bytes: result.bytes.byteLength,
                  sha256: result.sha256,
                  status: result.status,
                },
                execution_status: result.status,
                termination,
                incomplete_capture: incomplete.reasons.length > 0,
                incomplete_reasons: incomplete.reasons,
                ...(incomplete.capture === undefined ? {} : { capture: incomplete.capture }),
                preview_sha256: ForkCyberStore.digest(Buffer.from(preview)),
                bytes: result.bytes.byteLength,
                media_type: result.media_type,
                preview,
                next_position:
                  (input.position ?? 0) + preview.length < redacted.length
                    ? (input.position ?? 0) + preview.length
                    : null,
                preview_only: true,
              }),
            }
          }
          return {
            content: JSON.stringify(
              input.execution
                ? (yield* store.artifacts(owner, input.execution)).map((artifact) => ({
                    ...artifact,
                    original_bytes: true,
                    view: "metadata_only",
                    preview_requires_artifact: true,
                  }))
                : yield* store.executionsPage(owner, input),
            ),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_tool"))),
    })

    editor.add({
      name: "findings",
      options: { codemode: false },
      description:
        'List findings, write a candidate, confirmed or discarded finding, record validation for a candidate, or record an independent review for a candidate revision. Create a candidate first. Validation binds to the candidate revision and its completed output evidence: include validation in a candidate or confirmed write, or call validate ({finding, revision, validation}). A validation without task references existing completed execution ids (validation.executions) or derives them from the candidate evidence; its author session/agent, candidate revision, result and execution references are stored internally. Confirmation requires a supported validation result with demonstrated security impact, accepted output evidence from the recorded authorized validation author and an independent support review for the exact finding revision, validation and evidence. An authorized reviewer records a verdict with review ({finding, revision, verdict, reasons, control?, control_evidence?}) from the stored current validation and evidence; review requires the separate findings_review permission and is refused for the validation author, stale revisions, missing recorded validation, a support verdict without a healthy control or incomplete control evidence. Editing the candidate revision, evidence or validation invalidates prior reviews. Evidence from another engagement, incomplete executions or invalid authors are refused. Legacy task-backed validation stays readable and accepted. metadata may record severity, CWE, a CVSS vector and score, confidence, a dedupe key, remediation and references. A CVSS score must match its severity band (low 0.1-3.9, medium 4.0-6.9, high 7.0-8.9, critical 9.0-10); info findings carry no score. Direct primary validation retains the primary\'s real agent. These contracts establish provenance; reviewers still assess technical correctness and severity. Reporting agents may only read. Example: {"write":{"revision":0,"title":"IDOR on item 42","status":"candidate","rationale":"reader retrieves another user\'s item","evidence":["output-artifact-id"]}} then {"validate":{"finding":"finding-id","revision":1,"validation":{"asset":"app.example.test","method":"dynamic","identity":"peer account","expected":"denied","observed":"owner item returned","impact":"peer reads another account item","controls":"owner route allowed and anonymous denied","reproduction":"repeat the recorded request as the peer","remediation":"check object ownership"}}} then {"review":{"finding":"finding-id","revision":1,"verdict":"support","reasons":"Reproduced from the recorded output","control":"The owner route succeeded and anonymous was denied"}}.',
      input: Schema.Struct({
        offset: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(0))),
        write: Schema.optional(
          Schema.Struct({
            id: Schema.optional(Schema.String),
            revision: Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(0)),
            title: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(500)).annotate({
              description: `Finding title. ${ForkCyberLanguage.prose}`,
            }),
            status: Schema.Literals(["candidate", "confirmed", "discarded"]),
            rationale: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(16000)).annotate({
              description: `Finding rationale. ${ForkCyberLanguage.prose}`,
            }),
            evidence: Schema.Array(Schema.String),
            validation: Schema.optional(ForkCyberFindings.Validation),
            metadata: Schema.optional(ForkCyberFindings.Metadata),
          }),
        ),
        validate: Schema.optional(
          Schema.Struct({
            finding: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(256)),
            revision: Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(1)),
            validation: ForkCyberFindings.Validation,
          }),
        ),
        review: Schema.optional(
          Schema.Struct({
            finding: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(256)),
            revision: Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(1)),
            verdict: ForkCyberAdvice.Verdict,
            reasons: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(4000), Schema.isPattern(/\S/)).annotate({
              description: `Review reasons. ${ForkCyberLanguage.prose}`,
            }),
            control: Schema.optional(
              Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(4000), Schema.isPattern(/\S/)).annotate({
                description: `Healthy control observation checked during review. ${ForkCyberLanguage.prose}`,
              }),
            ),
            control_evidence: Schema.optional(
              Schema.Array(Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(256))).check(
                Schema.isMaxLength(32),
              ),
            ),
          }),
        ),
      }),
      execute: (input, context) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(context.sessionID)
          if (input.review) {
            if (input.write || input.validate)
              return yield* new Tool.Error({ message: "Use only one of write, validate or review." })
            if (cyberMode !== "free" && context.agent === "cyber-report")
              return yield* new Tool.Error({ message: "The reporting agent can only read findings." })
            yield* permission.assert({
              action: ForkCyberRoles.reviewPermission,
              resources: [owner],
              save: [owner],
              sessionID: context.sessionID,
              agent: context.agent,
              source: { type: "tool", messageID: context.messageID, id: context.id },
            })
            return {
              content: JSON.stringify(
                yield* store.reviewFinding(
                  owner,
                  { session: context.sessionID, agent: context.agent },
                  input.review,
                ),
              ),
            }
          }
          if (input.validate) {
            if (input.write) return yield* new Tool.Error({ message: "Use only one of write, validate or review." })
            if (cyberMode !== "free" && context.agent === "cyber-report")
              return yield* new Tool.Error({ message: "The reporting agent can only read findings." })
            if (cyberMode !== "free" && context.agent === "cyber-critic")
              return yield* new Tool.Error({
                message: "The critic agent can only read findings; record a verdict with findings review.",
              })
            return {
              content: JSON.stringify(yield* store.validateFinding(owner, input.validate)),
            }
          }
          if (input.write) {
            if (cyberMode !== "free" && context.agent === "cyber-report")
              return yield* new Tool.Error({ message: "The reporting agent can only read findings." })
            if (cyberMode !== "free" && context.agent === "cyber-critic")
              return yield* new Tool.Error({
                message: "The critic agent can only read findings; record a verdict with findings review.",
              })
            // Observation lanes bind delegated workers; the primary confirms under the
            // store's validation-evidence gates regardless of its claimed phase.
            if (
              cyberMode !== "free" &&
              ForkCyberRoles.observeOnly(context.agent) &&
              input.write.status === "confirmed"
            )
              return yield* new Tool.Error({
                message: "Observation roles may record candidates or discard findings, but cannot confirm them.",
              })
            const issue =
              input.write.metadata === undefined ? undefined : ForkCyberFindings.cvssIssue(input.write.metadata)
            if (issue !== undefined) return yield* new Tool.Error({ message: issue })
            const id = input.write.id ?? crypto.randomUUID()
            yield* store.finding(owner, { ...input.write, id })
            const dedupe = input.write.metadata?.dedupe_key?.trim().toLowerCase()
            const duplicates =
              dedupe === undefined
                ? []
                : (yield* store.findingIdentities(owner))
                    .filter(
                      (candidate) =>
                        candidate.id !== id && candidate.dedupe_key?.trim().toLowerCase() === dedupe,
                    )
                    .map((candidate) => ({ id: candidate.id, status: candidate.status, dedupe_key: candidate.dedupe_key }))
            return {
              content: JSON.stringify({
                id,
                revision: input.write.revision + 1,
                ...(duplicates.length === 0 ? {} : { duplicates }),
              }),
            }
          }
          const page = yield* store.findingsPage(owner, input.offset)
          const identities = yield* store.findingIdentities(owner)
          const allReviews = yield* store.findingReviews(owner)
          const groups = duplicateGroups(identities)
          const duplicateOf = new Map<string, string[]>()
          for (const group of groups)
            for (const id of group.ids)
              duplicateOf.set(id, group.ids.filter((other) => other !== id))
          const items = yield* Effect.forEach(page.items, (item) =>
            enrichFinding(store, owner, item, allReviews, duplicateOf.get(String(record(item).id)) ?? []),
          )
          return {
            content: JSON.stringify({
              ...page,
              items,
              duplicates: groups,
            }),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_tool"))),
    })

  })
})

type SqlRow = Record<string, unknown>

function record(value: unknown): SqlRow {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as SqlRow) : {}
}

const decodeStringArray = Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Array(Schema.String)))
const decodeStoredValidation = Schema.decodeUnknownOption(
  Schema.fromJsonString(ForkCyberFindings.StoredValidation),
)
function stringList(value: unknown) {
  if (typeof value !== "string") return [] as string[]
  return Option.getOrElse(decodeStringArray(value), () => [] as string[])
}

function duplicateGroups(identities: ReadonlyArray<{ id: string; title: string; status: string; dedupe_key: string | null }>) {
  const groups = new Map<string, { basis: "dedupe_key" | "title"; key: string; ids: string[] }>()
  for (const item of identities) {
    const dedupe = item.dedupe_key?.trim().toLowerCase()
    const basis = dedupe === undefined || dedupe === "" ? "title" : "dedupe_key"
    const key = basis === "dedupe_key" ? dedupe! : item.title.trim().toLowerCase()
    const id = `${basis}:${key}`
    const group = groups.get(id) ?? { basis, key, ids: [] }
    group.ids.push(item.id)
    groups.set(id, group)
  }
  return [...groups.values()].filter((group) => group.ids.length > 1)
}

function enrichFinding(
  store: Effect.Success<ReturnType<typeof ForkCyberStore.open>>,
  owner: string,
  item: unknown,
  allReviews: ReadonlyArray<{
    finding: string
    subject: string
    verdict: string
    reasons: string
    control: string
    control_evidence: string
    reviewer_session: string
    reviewer_agent: string
    created_at: number
  }>,
  duplicateOf: readonly string[],
) {
  return Effect.gen(function* () {
    const row = record(item)
    const id = String(row.id)
    const status = row.status === "confirmed" || row.status === "discarded" ? row.status : "candidate"
    const evidence = stringList(row.evidence)
    const stored =
      typeof row.validation === "string" ? Option.getOrUndefined(decodeStoredValidation(row.validation)) : undefined
    const author = stored ? (yield* store.validationAuthor(owner, id))[0]?.session ?? null : null
    const reviews = allReviews
      .filter((review) => review.finding === id)
      .map((review) => ({
        finding: id,
        subject: review.subject,
        verdict: review.verdict,
        reasons: review.reasons,
        control: review.control,
        control_evidence: stringList(review.control_evidence),
        reviewer_session: review.reviewer_session,
        reviewer_agent: review.reviewer_agent,
        created_at: review.created_at,
      }))
    const confirmation = ForkCyberFindings.confirmationState({
      id,
      status,
      revision: Number(row.revision),
      evidence,
      validation: stored ?? null,
      validation_author_session: author,
      reviews,
    })
    const latestReview = confirmation.reviews.at(-1) ?? null
    return {
      id,
      revision: Number(row.revision),
      title: typeof row.title === "string" ? row.title : "",
      status,
      rationale: typeof row.rationale === "string" ? row.rationale : "",
      updated_at: typeof row.updated_at === "number" ? row.updated_at : null,
      metadata: {
        severity: row.severity ?? null,
        cwe: row.cwe ?? null,
        cvss: row.cvss ?? null,
        cvss_score: row.cvss_score ?? null,
        confidence: row.confidence ?? null,
        dedupe_key: row.dedupe_key ?? null,
        remediation: row.remediation ?? null,
        references: stringList(row.references_json),
      },
      evidence,
      validation: stored ?? null,
      review: latestReview,
      reviews: confirmation.reviews,
      confirmation: {
        ready: confirmation.ready,
        state: confirmation.state,
        missing: confirmation.missing,
        review_subject: confirmation.review_subject,
      },
      preconditions: stringList(row.preconditions),
      postconditions: stringList(row.postconditions),
      ...(duplicateOf.length === 0 ? {} : { duplicate_of: duplicateOf }),
    }
  })
}

function incompleteCapture(
  result: {
    kind: string
    status: string
    media_type: string
    bytes: Uint8Array
  },
  text: string,
  termination: string | null,
) {
  const reasons: string[] = []
  if (result.status !== "completed") reasons.push(`execution_status:${result.status}`)
  if (termination !== null) reasons.push(`termination:${termination}`)
  if (result.kind === "error") reasons.push("error_record")
  const parsed = Option.getOrUndefined(
    Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Record(Schema.String, Schema.Json)))(text),
  )
  const nested =
    parsed && typeof parsed.capture === "object" && parsed.capture !== null && !Array.isArray(parsed.capture)
      ? (parsed.capture as Record<string, typeof Schema.Json.Type>)
      : undefined
  const payload = nested ?? parsed
  if (payload?.capture_truncated === true) reasons.push("capture_truncated")
  if (payload?.response_complete === false) reasons.push("response_complete:false")
  if (payload?.terminated === true) reasons.push("terminated")
  const capture =
    payload === undefined
      ? undefined
      : {
          format: typeof payload.format === "string" ? payload.format : null,
          http_status: typeof payload.status === "number" ? payload.status : null,
          bytes: typeof payload.bytes === "number" ? payload.bytes : result.bytes.byteLength,
          sha256: typeof payload.sha256 === "string" ? payload.sha256 : null,
          capture_truncated: payload.capture_truncated === true,
          response_complete:
            typeof payload.response_complete === "boolean"
              ? payload.response_complete
              : payload.capture_truncated === true
                ? false
                : null,
        }
  return { reasons: [...new Set(reasons)], capture }
}
