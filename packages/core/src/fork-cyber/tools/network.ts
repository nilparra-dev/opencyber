export * as ForkCyberNetworkTools from "./network.js"

import { Effect, Schema } from "effect"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberKali } from "../kali.js"
import { ForkCyberKaliAllowlist } from "../kali-allowlist.js"
import { ForkCyberToolRuntime } from "./runtime.js"

export const register = Effect.fnUntraced(function* (runtime: ForkCyberToolRuntime.Runtime) {
  const cyberMode = runtime.cyberMode
  const kali = runtime.kali
  const store = runtime.store

  yield* runtime.context.tool.transform((editor) => {
    editor.add({
      name: "kali_run",
      options: { codemode: false },
      input: ForkCyberKali.Run,
      description:
        `Run argv in an optional Kali container job. ${
          cyberMode === "free"
            ? "Free mode accepts any executable present in the operator-installed image."
            : `argv[0] must be a bare name from the allowlist: ${ForkCyberKaliAllowlist.binaries.join(", ")}. Other binaries, paths, shells and interpreters are refused with refused_by_policy before anything starts; typed tools wrap the rest.`
        } Example: argv [\"grep\",\"-c\",\"token\",\"source.txt\"] with inputs [{\"name\":\"source.txt\",\"artifact\":\"<artifact ID>\"}]. Fresh /work, non-root, bounded CPU/memory/files/output/time. Inputs reference this engagement's artifacts; outputs name regular files directly inside /work. The text content is the command's raw stdout, followed by raw stderr when present. Exit code, artifact IDs, network and output files are in metadata. The job uses the operator's runtime network. host means live access in free mode; pass network: \"none\" to force offline analysis. none means no target traffic. Scoped networking requires engagement rules_of_engagement.network budgets, pins destinations/exclusions, and reserves the job's full byte allowance against the persistent engagement total. It does not apply HTTP max_rps to arbitrary processes. On the Docker per-engagement network, callback: true starts a fixed runtime SSRF listener and injects the harness-generated URL as OPENCODE_CALLBACK_URL; ${
          cyberMode === "free"
            ? "any network client in the image can fetch it."
            : "the current allowlist has no network client, so a typed tool must make the target request."
        } Cancellation destroys the containers. No host mounts or inherited provider credentials.`,
      execute: (input, context) =>
        Effect.gen(function* () {
          const runtime = yield* kali(context, "kali_run")
          const result = yield* runtime.manager.run(runtime.assessment, input)
          const stdout = (yield* store.readArtifact(runtime.assessment.owner, result.stdout)).bytes.toString("utf8")
          const stderr = (yield* store.readArtifact(runtime.assessment.owner, result.stderr)).bytes.toString("utf8")
          return {
            content: [
              { type: "text" as const, text: stdout },
              ...(stderr.length === 0 ? [] : [{ type: "text" as const, text: stderr }]),
            ],
            metadata: {
              execution: result.execution,
              stdout_artifact: result.stdout,
              stderr_artifact: result.stderr,
              exit_code: result.exit_code,
              network: result.network,
              files: result.files,
              environment: result.environment,
              evidence: result.evidence,
              completion_evidence: result.completion_evidence,
            },
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_tool"))),
    })

    editor.add({
      name: "kali_environment",
      options: { codemode: false },
      input: Schema.Struct({ action: Schema.Literals(["status", "stop"]) }),
      description:
        "Inspect this engagement's Kali containers, or stop them and clear stale admission locks after interruption/restart. Stop cancels active work and deletes its temporary files. Previously archived evidence remains available. Only affects containers labelled for this engagement and data profile. An empty call reports status.",
      execute: (input, context) =>
        Effect.gen(function* () {
          const runtime = yield* kali(context, "kali_environment")
          return {
            content: JSON.stringify(
              yield* input.action === "status"
                ? runtime.manager.status(runtime.assessment.owner)
                : runtime.manager.cleanup(runtime.assessment.owner),
            ),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_tool"))),
    })
  })
})
