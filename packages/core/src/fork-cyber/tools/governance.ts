export * as ForkCyberGovernanceTools from "./governance.js"

import { Effect, Schema } from "effect"
import { Tool } from "@opencode/schema/tool"
import { normalizedName } from "../../tool/runtime.js"
import { Wildcard } from "../../util/wildcard.js"
import { ForkCyberAdvice } from "../advice.js"
import { ForkCyberCoordination } from "../coordination.js"
import { ForkCyberCoverageGate } from "../coverage-gate.js"
import { ForkCyberCredentialLease } from "../credential-lease.js"
import { ForkCyberDecision } from "../decision.js"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberEngagement } from "../engagement.js"
import { ForkCyberEnvironment } from "../environment.js"
import { ForkCyberExport } from "../export.js"
import { ForkCyberFindingRetest } from "../finding-retest.js"
import { ForkCyberFindings } from "../findings.js"
import { ForkCyberLanguage } from "../language.js"
import { ForkCyberNotes } from "../notes.js"
import { ForkCyberPolicy } from "../policy.js"
import { ForkCyberRedaction } from "../redaction.js"
import { ForkCyberReportExport } from "../report-export.js"
import { ForkCyberRoles } from "../roles.js"
import { ForkCyberScope } from "../scope.js"
import { ForkCyberStore } from "../store.js"
import { ForkCyberStoreWebSession } from "../store-web-session.js"
import { ForkCyberWriteup } from "../writeup.js"
import { ForkCyberToolRuntime } from "./runtime.js"

export const register = Effect.fnUntraced(function* (runtime: ForkCyberToolRuntime.Runtime) {
  const ctx = runtime.context
  const cyberMode = runtime.cyberMode
  const engagement = runtime.engagement
  const global = runtime.global
  const httpAssessment = runtime.httpAssessment
  const loadNotes = runtime.loadNotes
  const permission = runtime.permission
  const store = runtime.store
  const topLevel = runtime.topLevel
  const workspace = runtime.workspace
  const writes = runtime.writes

  yield* runtime.context.tool.transform((editor) => {
    editor.add({
      name: "cyber_capabilities",
      options: { codemode: false },
      input: Schema.Struct({
        runtime: Schema.optional(Schema.Boolean),
        // Defaults to the calling agent. Use it only to inspect another role before delegating.
        role: Schema.optional(Schema.String),
      }),
      description:
        "Diagnose operator configuration and effective role capabilities without contacting targets or reading service credentials. runtime optionally inspects the configured container engine (Docker or rootless Podman), the pinned image and the network using read-only commands; doctor may start one disposable capability container and reports that local effect. A valid configuration is not a successful runtime check. Returns one compact tool catalog for the current role, a role matrix, the runtime network mode, the browser state, web_session availability (only status and a block reason, never identities or credential values) and workspace_permissions: the active folder, permitted destinations, actions requiring approval and the distinction between OpenCyber denials and operating-system permission failures. Set role to inspect another role before delegating. MCP namespaces unrelated to cyber (nightmail, rea) are summarized by count instead of repeated. The browse MCP is external: call browse.status inside execute for its live state.",
      execute: (input, context) =>
        Effect.gen(function* () {
          const environment = yield* ForkCyberEnvironment.doctor(global.config, input.runtime)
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
            availability:
              tool.options?.namespace === "browse"
                ? "external"
                : ["kali_run", "kali_environment", "cyber_services", "cyber_local_validation"].includes(tool.id)
                  ? environment.kali.status
                  : tool.id === "cyber_browser"
                    ? environment.browser.status
                    : "available",
          }))
          const relevant = catalog.filter((tool) => tool.namespace === undefined || !unrelated.has(tool.namespace))
          const otherNamespaces = [...new Set(catalog.flatMap((tool) => (tool.namespace ? [tool.namespace] : [])))]
            .filter((namespace) => unrelated.has(namespace))
            .map((namespace) => ({
              namespace,
              count: catalog.filter((tool) => tool.namespace === namespace).length,
            }))
          const roles = [...new Set([...ForkCyberRoles.Phase.literals, "cyber-report", context.agent])]
          const toolsFor = (role: string) => {
            const rules = [
              ...(agents.data.find((agent) => agent.id === role)?.permissions ?? []),
              ...(session?.permissions ?? []),
            ]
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
          const currentExecute = currentTools.filter((tool) => tool.invocation === "execute").map((tool) => tool.name)
          const { browser: cyberBrowser, ...environmentRest } = environment
          const networkKind = environment.kali.network.kind
          const networkStatus = environment.kali.network.status
          const network = networkKind ?? networkStatus
          const liveKali =
            (networkKind === "host" && cyberMode === "free") ||
            ((networkKind === "scoped" || networkKind === "engagement") &&
              (networkStatus === "available" || networkStatus === "on_demand"))
          // Keep the environment summary compact; the full check list only matters when the runtime is not ready.
          const kaliEnvironment = {
            status: environment.kali.status,
            backend: environment.kali.backend,
            engine: environment.kali.engine,
            ready: environment.kali.ready,
            image: environment.kali.image,
            network: environment.kali.network,
            limits: environment.kali.limits,
            ...(environment.kali.ready
              ? {}
              : { checks: environment.kali.checks, repair: environment.kali.repair }),
          }
          return {
            content: JSON.stringify({
              mode: cyberMode,
              profile: global.config,
              workspace: auditWorkspace,
              workspace_permissions: workspacePermissions,
              runtime: {
                backend: environment.kali.backend,
                network,
                network_status: networkStatus,
                live_kali: liveKali,
                note:
                  networkKind === "host"
                    ? cyberMode === "free"
                      ? "host networking: live Kali tools can reach the target in free mode; no scope guard, byte budget or callback"
                      : "host networking is configured but is only available in free mode; hardened modes refuse Kali jobs"
                    : networkKind === "none"
                      ? "network none: Kali jobs are offline; use http_request, http_discover, http_sequence and browse for target traffic"
                      : liveKali
                        ? "scoped networking: Kali live tools use the configured network budget and destination policy"
                        : networkKind === "scoped" || networkKind === "engagement"
                          ? "the configured scoped or engagement network is not available on this backend"
                          : "runtime network was not checked",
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
              environment: {
                ...environmentRest,
                kali: kaliEnvironment,
                cyber_browser: cyberBrowser,
                web_session: webSession,
                browse: "external MCP: call browse.status inside execute for its live state",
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
              restrictions:
                cyberMode === "free"
                  ? "Free mode has no scope, role, risk, approval or rate gates beyond the operator's own limits. The operator's target authorization and explicit instructions still apply."
                  : "Role and process policy are enforced at execution. Request and resource permissions may narrow this inventory. Setup is performed by the operator; readiness does not grant authorization.",
            }),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_capabilities"))),
    })

    editor.add({
      name: "cyber_report",
      options: { codemode: false },
      input: Schema.Struct({
        offset: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(0))),
        format: Schema.optional(Schema.Literals(["json", "markdown", "writeup"])),
        // Accepted at the top level as an alias so a caller cannot silently miss the writeup field and generate a PDF
        // it did not ask for. The top-level value wins when both are present.
        render_pdf: Schema.optional(Schema.Boolean),
        writeup: Schema.optional(ForkCyberWriteup.Input),
      }),
      description: `Read a report projection with exact task, execution-class and finding counts. format markdown returns a human-readable summary; format writeup exports a complete vulnerability report bundle (report.md, report.html, report.pdf when a headless browser is available, and assets/ with real screenshots plus rendered evidence cards); json is the default. blocked predecessors and successors, pending coverage and evidence references. obligation_coverage is the compiled unknown register by asset and class: tested, refuted, supported, observed, inconclusive, blocked and not_started, with paginated unknowns and their blocker and next action. Opt-in coverage is historical: when task coverage exists it is read as recorded; when absent the report states coverage_status: not_evaluated and deliberate "Coverage not evaluated" text, never treating missing tasks as complete coverage. validation_coverage and obligation_coverage each carry their own status, evaluated flag and reason; missing validation or obligation tables or an uncompiled obligation register is also reported as not_evaluated. coverage_gate applies deterministic report-integrity gates (cell and total sums, an explicit compiled empty state, dispositions and independent confirmed reviews) and never measures recall. The existing coverage field remains the task page. unattached_executions reports completed work that no task claimed, so free investigation stays visible outside planned coverage. Writeup export works offline from archived evidence without a browser, new captures or target traffic; PDF rendering is optional and a headless browser is used only when available. ${cyberMode === "free" ? "Write the report in the operator's language unless they ask for another language." : "Write the resulting assessment report in English."} The writeup object accepts title, target, author, executive_summary, output_dir, finding_screenshots, extra_findings and render_pdf. ${cyberMode === "free" ? "" : "In assessment mode, output_dir outside the audit workspace asks the operator for approval for that concrete destination. If declined, the result is {\"status\":\"rejected\",\"requested\":...,\"alternative\":...,\"reason\":...}, nothing is written, and the same destination must not be retried unchanged. "}Do not claim that directory listing is disabled because a path returned 403; state which paths returned 403. An empty CAA record is an observation, not a finding. Lists have explicit continuation. Read every asset/class cell; no aggregate percentage replaces a zero. Counts do not prove complete security coverage; preserve observed ports, families, hashes, controls and limitations in conclusions.`,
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
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_report"))),
    })

    editor.add({
      name: "engagement",
      options: { codemode: false },
      description:
        "Read the effective engagement. Set manifest to record explicit operator scope and rules, or patch an existing record. Only the top-level session can change scope; child sessions inherit it. An empty call only reads.",
      input: ForkCyberEngagement.Patch,
      execute: (input, context) =>
        writes
          .withPermit(
            Effect.gen(function* () {
              const revision = (yield* store.manifest(context.sessionID))[0]?.revision ?? 0
              const source = yield* engagement(context.sessionID)
              if (Object.values(input).every((value) => value === undefined)) {
                if (source.status === "invalid")
                  return yield* new Tool.Error({
                    message: "Invalid engagement record or scope.jsonc. Correct it before continuing.",
                  })
                return {
                  content:
                    source.status === "ready"
                      ? ForkCyberScope.render(source.value)
                      : "No engagement recorded. Supply manifest with the operator's explicit scope and rules.",
                }
              }
              const ownerID = yield* topLevel(context.sessionID)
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
              if (!ForkCyberPolicy.unrestricted(cyberMode))
                return {
                  content: JSON.stringify({
                    owner: context.sessionID,
                    revision,
                    proposal: updated,
                    applied: false,
                    message:
                      "Only the operator can apply scope with fork-cyber-authorize.ts. Existing jobs retain their admitted scope snapshot.",
                  }),
                }
              yield* store.saveManifest(context.sessionID, updated, revision)
              return { content: ForkCyberScope.render(updated) }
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
        "Read or append durable engagement notes. Returns 25 newest entries with sequence cursors; pass before to retrieve older entries. Context receives only a short recent summary. Reporting agents may only read.",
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
              if (entry)
                yield* store.append(
                  ownerID,
                  entry,
                  `session:${context.sessionID};agent:${context.agent};entry:${crypto.randomUUID()}`,
                )
              return {
                content: ForkCyberRedaction.text(
                  ForkCyberNotes.encode(yield* store.notesPage(ownerID, input.before)),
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
      name: "cyber_credentials",
      options: { codemode: false },
      input: ForkCyberCredentialLease.Action,
      description: `List the credentials this engagement declares: label, kind, read-only status, targets, actions, expiry and registration status. Values are never returned. A label is usable only for the action and target its declaration names, and each use is recorded. Example call: {"action":"list"}`,
      execute: (_input, context) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(context.sessionID)
          const credentials = yield* ForkCyberCredentialLease.catalog({ store, owner, now: Date.now() })
          return {
            // The key is not `credentials`: the redaction layer replaces that key's value wholesale.
            content: JSON.stringify({
              declared: credentials,
              restrictions:
                "The operator registers values with script/fork-cyber-credential.ts. A lease is granted only for the declared action and target, when the declaration is approved and the value is registered and current.",
            }),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_credentials"))),
    }),

    editor.add({
      name: "cyber_tasks",
      options: { codemode: false },
      input: ForkCyberCoordination.Action,
      description:
        "Durable shared work and hypotheses. List/get before creating a stable key with asset, procedure, phase and optional hypothesis. Claim with the latest revision in the executing session; one active claim per session/agent. Complete with output artifact IDs from this task, an outcome and rationale. Release only before any execution. Block started or interrupted work with a reason; it is never automatically replayed. Report is read-only. Example: {\"action\":\"create\",\"key\":\"assets\",\"asset\":\"app.example.test\",\"procedure\":\"map endpoints\",\"phase\":\"cyber-recon\"} then {\"action\":\"claim\",\"key\":\"assets\",\"revision\":1}; omit action only to list.",
      execute: (input, context) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(context.sessionID)
          yield* permission.assert({
            action: "cyber_tasks",
            resources: [owner],
            save: [owner],
            sessionID: context.sessionID,
            agent: context.agent,
            source: { type: "tool", messageID: context.messageID, id: context.id },
          })
          return {
            content: JSON.stringify(
              yield* store.coordination.run({ owner, session: context.sessionID, agent: context.agent }, input),
            ),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_tool"))),
    })

    editor.add({
      name: "cyber_coverage",
      options: { codemode: false },
      input: Schema.Struct({
        offset: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(0))),
      }),
      description:
        "Read 25 planned coverage items with phase, hypothesis, task state/outcome and actual completed/failed/unresolved execution and evidence counts. Only enumerates recorded tasks, not the whole attack surface. Completed means documented executed work, not that the asset is secure or the hypothesis is proven.",
      execute: (input, context) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(context.sessionID)
          yield* permission.assert({
            action: "cyber_coverage",
            resources: [owner],
            save: [owner],
            sessionID: context.sessionID,
            agent: context.agent,
            source: { type: "tool", messageID: context.messageID, id: context.id },
          })
          return { content: JSON.stringify(yield* store.coordination.coveragePage(owner, input.offset)) }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_tool"))),
    })

    editor.add({
      name: "evidence",
      options: { codemode: false },
      description:
        "Read this engagement's captured executions (25 per page), artifact metadata, or a redacted artifact preview. Raw bytes remain in the private evidence database. A running record without a result is not proof of success. Tool versions and environment details are unknown unless the tool output records them.",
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
            const preview = ForkCyberStore.preview(result.bytes.toString("utf8"), input.position, result.kind)
            const redacted = ForkCyberStore.preview(
              result.bytes.toString("utf8"),
              0,
              result.kind,
              Number.MAX_SAFE_INTEGER,
            )
            return {
              content: JSON.stringify({
                sha256: result.sha256,
                sha256_basis: "private_original_bytes",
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
                ? yield* store.artifacts(owner, input.execution)
                : yield* store.executionsPage(owner, input),
            ),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_tool"))),
    })

    editor.add({
      name: "findings",
      options: { codemode: false },
      description:
        'List findings, write a candidate, confirmed or discarded finding, record validation for a candidate, or record an independent review for a candidate revision. Create a candidate first. Validation binds to the candidate revision and its completed output evidence: include validation in a candidate or confirmed write, or call validate ({finding, revision, validation}) without creating any cyber_tasks task. A validation without task references existing completed execution ids (validation.executions) or derives them from the candidate evidence; its author session/agent, candidate revision, result and execution references are stored internally. Confirmation requires a supported validation result with demonstrated security impact, accepted output evidence from the recorded authorized validation author and an independent support review for the exact finding revision, validation and evidence. An authorized reviewer records a verdict with review ({finding, revision, verdict, reasons, control?, control_evidence?}) from the stored current validation and evidence; review requires the separate findings_review permission and is refused for the validation author, stale revisions, missing recorded validation, a support verdict without a healthy control or incomplete control evidence. Editing the candidate revision, evidence or validation invalidates prior reviews. Evidence from another engagement, incomplete executions or invalid authors are refused. Legacy task-backed validation stays accepted. metadata may record severity, CWE, a CVSS vector and score, confidence, a dedupe key, remediation and references. A CVSS score must match its severity band (low 0.1-3.9, medium 4.0-6.9, high 7.0-8.9, critical 9.0-10); info findings carry no score. Direct primary validation retains the primary\'s real agent. These contracts establish provenance; reviewers still assess technical correctness and severity. Reporting agents may only read. Example: {"write":{"revision":0,"title":"IDOR on item 42","status":"candidate","rationale":"reader retrieves another user\'s item","evidence":["output-artifact-id"]}} then {"validate":{"finding":"finding-id","revision":1,"validation":{"asset":"app.example.test","method":"dynamic","identity":"peer account","expected":"denied","observed":"owner item returned","impact":"peer reads another account item","controls":"owner route allowed and anonymous denied","reproduction":"repeat the recorded request as the peer","remediation":"check object ownership"}}} then {"review":{"finding":"finding-id","revision":1,"verdict":"support","reasons":"Reproduced from the recorded output","control":"The owner route succeeded and anonymous was denied"}}.',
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
            return { content: JSON.stringify({ id, revision: input.write.revision + 1 }) }
          }
          return { content: JSON.stringify(yield* store.findingsPage(owner, input.offset)) }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_tool"))),
    })

    editor.add({
      name: "finding_retest",
      options: { codemode: false },
      input: ForkCyberFindingRetest.Action,
      description:
        'Replay the HTTP requests that support a finding, within the recorded scope and the shared rate limit, to check whether a fix holds. Each replay is a new execution linked to the finding. At most three requests per call. The finding status is not changed; the operator decides. Refused when the finding has no HTTP evidence. Example: {"id":"finding-id"}.',
      execute: (input, context) =>
        ForkCyberFindingRetest.run(store, () => httpAssessment(context, "finding_retest"), input).pipe(
          Effect.map((result) => ({ content: JSON.stringify(result) })),
          Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "finding_retest")),
        ),
    })
  })
})
