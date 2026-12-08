export * as ForkCyberToolHooks from "./hooks.js"

import { Tool } from "@opencode/schema/tool"
import { Effect, Schema } from "effect"
import { createHash } from "node:crypto"
import { ForkCyberDecision } from "../decision.js"
import { ForkCyberDelegation } from "../delegation.js"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberRedaction } from "../redaction.js"
import { ForkCyberRoles } from "../roles.js"
import { ForkCyberToolRuntime } from "./runtime.js"

const administrative = new Set([
  "engagement",
  "notes",
  "cyber_leads",
  "evidence",
  "findings",
  "http_request",
  "http_replay",
  "http_compare",
  "kali_run",
  "kali_environment",
  "cyber_browser",
  "cyber_proxy",
  "cyber_tasks",
  "cyber_coverage",
  "cyber_code_review",
  "cyber_services",
  "cyber_surface",
  "cyber_capabilities",
  "cyber_artifacts",
  "cyber_binary",
  "cyber_discover",
  "cyber_report",
  "cyber_credentials",
  "cyber_local_validation",
  "cyber_obligations",
  "cyber_critic",
  "cyber_variants",
  "cyber_chain",
  "cyber_authz",
])

// Process-local loop guard. Two identical results for the same call are enough; the third call is refused before it
// runs. The count resets after the refusal so a changed target can be retried once without a permanent block.
const loops = new Map<string, { count: number; result: string }>()
const loopTools = new Set([
  "shell",
  "http_request",
  "http_replay",
  "http_sequence",
  "kali_run",
  "cyber_exec",
  "cyber_services",
  "cyber_browser",
  "cyber_proxy",
  "cyber_fuzz",
  "cyber_authz",
])
const loopKey = (owner: string, event: { tool: string; input: unknown }) =>
  createHash("sha256")
    .update(JSON.stringify([owner, event.tool, event.input]))
    .digest("hex")
const loopResult = (event: { status: string; result?: unknown; error?: unknown }) => {
  const result = event.status === "completed" ? event.result : event.error
  const content = (() => {
    if (typeof result !== "object" || result === null || !("content" in result)) return undefined
    const parts = (result as { content?: unknown }).content
    if (!Array.isArray(parts)) return undefined
    return parts
      .flatMap((part) => {
        if (typeof part !== "object" || part === null) return []
        const record = part as Record<string, unknown>
        return record.type === "text" && typeof record.text === "string" ? [record.text] : []
      })
      .join("\n")
  })()
  // HTTP summaries carry fresh evidence and execution IDs. Compare the stable response fields instead of the wrapper.
  if (content !== undefined) {
    try {
      const parsed: unknown = JSON.parse(content)
      if (Array.isArray(parsed)) {
        const stable = parsed.map((hop) => {
          if (typeof hop !== "object" || hop === null) return hop
          const record = hop as Record<string, unknown>
          return {
            status: record.status,
            sha256: record.sha256,
            bytes: record.bytes,
            url: record.url,
          }
        })
        return createHash("sha256").update(JSON.stringify(stable)).digest("hex")
      }
    } catch {}
  }
  return createHash("sha256").update(JSON.stringify(result)).digest("hex")
}

export const register = Effect.fnUntraced(function* (runtime: ForkCyberToolRuntime.Runtime) {
  const approveValidation = runtime.approveValidation
  const ctx = runtime.context
  const cyberMode = runtime.cyberMode
  const engagement = runtime.engagement
  const executionID = runtime.executionID
  const store = runtime.store
  const topLevel = runtime.topLevel

  yield* ctx.tool.hook("execute.before", (event) =>
    Effect.gen(function* () {
      const owner = yield* topLevel(event.sessionID)
      // Capability follows the registered agent (see the catalog filter); the claim below is
      // only required for delegated workers so their executions attach to a durable task.
      const current = yield* engagement(event.sessionID)
      // Free mode still records an explicit engagement for a real target. The operator host shell bypasses scope,
      // pacing and evidence, so it stays off unless the manifest opts in for local setup. A synthesized free
      // engagement (no operator record) keeps the ordinary shell behavior.
      if (
        cyberMode === "free" &&
        event.tool === "shell" &&
        current.status === "ready" &&
        (yield* store.manifest(owner)).length > 0 &&
        current.value.rules_of_engagement.host_shell !== true
      ) {
        yield* store.decision({
          owner,
          session: event.sessionID,
          agent: event.agent,
          tool: event.tool,
          mode: cyberMode,
          decision: "deny",
          reason: "host_shell_disabled",
          target: ForkCyberDecision.target(event.input),
        })
        return yield* Effect.fail(ForkCyberToolRuntime.refusal(event, "host_shell_disabled"))
      }
      if (cyberMode !== "free") {
        const declared = current.status === "ready" ? current.value.rules_of_engagement.validation?.actions : undefined
        const verdict = ForkCyberDecision.decide({
          mode: cyberMode,
          agent: event.agent,
          tool: event.tool,
          input: event.input,
          declared,
        })
        // fork: bounded automatic delegation (ADR-03). Manual calls stay per-invocation and a follow-up
        // targets an existing child, so neither is counted against the cap.
        if (verdict.decision !== "deny" && event.tool === "subagent" && !followUp(event.input)) {
          const parent = yield* ctx.session.get({ sessionID: event.sessionID })
          if (ForkCyberDelegation.mode(parent.metadata) === "automatic") {
            const caps = ForkCyberDelegation.caps(
              current.status === "ready" ? current.value.rules_of_engagement.delegation : undefined,
            )
            const children = yield* ctx.session.list({ parentID: event.sessionID, limit: caps.session + 1 })
            const limit = ForkCyberDelegation.exceeded({
              caps,
              children: children.data.length,
              active: children.data.filter((child) => ForkCyberDelegation.draining(child.time)).length,
            })
            if (limit !== undefined) {
              yield* store.decision({
                owner,
                session: event.sessionID,
                agent: event.agent,
                tool: event.tool,
                mode: cyberMode,
                risk: verdict.risk,
                decision: "deny",
                reason: "delegation_limit",
              })
              return yield* Effect.fail(
                ForkCyberToolRuntime.refusal(event, "delegation_limit", {
                  cap: limit.cap,
                  limit: limit.limit,
                  used: limit.used,
                }),
              )
            }
          }
        }
        const outcome =
          verdict.decision === "ask"
            ? yield* approveValidation({ ...event, owner })
            : { decision: verdict.decision, reason: verdict.reason }
        yield* store.decision({
          owner,
          session: event.sessionID,
          agent: event.agent,
          tool: event.tool,
          mode: cyberMode,
          risk: verdict.risk,
          decision: outcome.decision,
          reason: outcome.reason,
          target: ForkCyberDecision.target(event.input),
        })
        if (outcome.decision === "deny") return yield* Effect.fail(ForkCyberToolRuntime.refusal(event, outcome.reason))
        if (
          ForkCyberRoles.worker(event.agent) &&
          [
            "http_request",
            "http_discover",
            "http_replay",
            "cyber_authz",
            "cyber_fuzz",
            "cyber_browser",
            "cyber_proxy",
            "kali_run",
            "kali_environment",
            "cyber_exec",
          ].includes(event.tool)
        )
          yield* store.coordination.requireClaim({
            owner,
            session: event.sessionID,
            agent: event.agent,
          })
      } else {
        yield* store.decision({
          owner,
          session: event.sessionID,
          agent: event.agent,
          tool: event.tool,
          mode: cyberMode,
          decision: "allow",
          reason: "allowed",
          target: ForkCyberDecision.target(event.input),
        })
      }
      if (loopTools.has(event.tool)) {
        const key = loopKey(owner, event)
        const previous = loops.get(key)
        if (previous && previous.count >= 2) {
          // Leave one fresh attempt available after the refusal. The operator or the model may have changed the target.
          loops.set(key, { count: 0, result: previous.result })
          yield* store.decision({
            owner,
            session: event.sessionID,
            agent: event.agent,
            tool: event.tool,
            mode: cyberMode,
            decision: "deny",
            reason: "loop_detected",
            target: ForkCyberDecision.target(event.input),
          })
          return yield* Effect.fail(ForkCyberToolRuntime.refusal(event, "loop_detected", { attempts: previous.count }))
        }
      }
      if (administrative.has(event.tool)) return
      yield* store
        .start({
          id: executionID(event),
          owner,
          session: event.sessionID,
          tool: event.tool,
          agent: event.agent,
          // The execution keeps the original input; the stored evidence copy must not retain leased values.
          input: event.tool === "cyber_exec" ? storedInput(event.input) : event.input,
          provenance: {
            capture: "tool-hook",
            operation_class: ["read", "glob", "grep"].includes(event.tool)
              ? "source_read"
              : event.tool === "execute"
                ? "preparation"
                : "unknown",
            call: {
              message: event.messageID,
              id: event.id,
              parent: /:codemode:\d+$/.test(event.id) ? event.id.replace(/:codemode:\d+$/, "") : null,
            },
            location: ctx.location.directory,
            tool_version: null,
            environment_version: null,
            engagement: yield* engagement(event.sessionID),
          },
        })
        .pipe(
          Effect.mapError((error) =>
            error instanceof ForkCyberDiagnostics.Failure
              ? error
              : new ForkCyberDiagnostics.Failure({
                  category: "capture",
                  operation: event.tool,
                  message: "Evidence capture failed before execution",
                  target_started: false,
                  effects: "not_started",
                  recovery: "Repair the harness capture failure before retrying. The target operation has not run.",
                  details: { diagnostic: executionID(event) },
                }),
          ),
        )
    }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, event.tool))),
  )

  yield* ctx.tool.hook("execute.after", (event) =>
    Effect.gen(function* () {
      const interrupted = event.status === "error" && event.error.metadata?.interrupted === true
      if (event.status === "error" && interrupted)
        event.error = ForkCyberDiagnostics.toolError(
          new ForkCyberDiagnostics.Failure({
            category: "interruption",
            operation: event.tool,
            message: "Execution was interrupted; this does not establish provider failure",
            target_started: null,
            effects: "unknown",
            recovery:
              "Inspect completed child evidence and pending work. Reconcile possible effects before retrying; retain the selected model unless the user requested another one.",
          }),
          event.tool,
        )
      const owner = yield* topLevel(event.sessionID)
      if (loopTools.has(event.tool)) {
        const key = loopKey(owner, event)
        const result = loopResult(event)
        const previous = loops.get(key)
        loops.set(key, { count: previous?.result === result ? previous.count + 1 : 1, result })
        if (loops.size > 2048) loops.delete(loops.keys().next().value!)
      }
      let screenshotArtifacts: string[] = []
      if (!administrative.has(event.tool)) {
        const id = executionID(event)
        yield* store.finish(
          owner,
          id,
          event.status,
          event.status === "completed"
            ? event.result
            : { message: event.error.message, metadata: event.error.metadata },
          interrupted ? "interrupted" : undefined,
        )
        if (event.status === "completed" && Array.isArray(event.result.content)) {
          const saved: string[] = []
          for (const part of event.result.content) {
            if (part.type !== "file") continue
            const match = /^data:(image\/(?:png|jpeg|webp));base64,(.+)$/s.exec(part.uri)
            if (!match) continue
            const bytes = Buffer.from(match[2]!, "base64")
            if (bytes.byteLength === 0 || bytes.byteLength > 8 * 1024 * 1024) continue
            const [row] = yield* store.artifact(owner, id, "browser.screenshot", bytes, match[1]!)
            if (row) saved.push(row.id)
          }
          screenshotArtifacts = saved
        }
      }
      const metadata = (value: Tool.Metadata | undefined) =>
        value
          ? Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Record(Schema.String, Schema.Json)))(
              ForkCyberRedaction.text(JSON.stringify(value)),
            )
          : undefined
      // Store original evidence first; only the model-visible return is redacted.
      if (event.status === "error") {
        event.error = new Tool.Error({
          message: ForkCyberRedaction.text(event.error.message),
          metadata: metadata(event.error.metadata),
        })
        return
      }
      const resultMetadata =
        screenshotArtifacts.length > 0
          ? { ...event.result.metadata, screenshot_artifacts: screenshotArtifacts }
          : event.result.metadata
      event.result = {
        ...event.result,
        metadata: metadata(resultMetadata),
        content:
          typeof event.result.content === "string"
            ? ForkCyberRedaction.text(event.result.content)
            : event.result.content?.map((content) =>
                content.type === "text" ? { ...content, text: ForkCyberRedaction.text(content.text) } : content,
              ),
      }
    }).pipe(Effect.orDie),
  )
})

function storedInput(input: unknown) {
  try {
    return JSON.parse(ForkCyberRedaction.text(JSON.stringify(input)))
  } catch {
    return input
  }
}

function followUp(input: unknown) {
  return (
    typeof input === "object" &&
    input !== null &&
    "sessionID" in input &&
    typeof input.sessionID === "string" &&
    input.sessionID.length > 0
  )
}
