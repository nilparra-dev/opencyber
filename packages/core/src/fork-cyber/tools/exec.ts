export * as ForkCyberExecTools from "./exec.js"

import { Effect, Schema } from "effect"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberRuntimeContract } from "../runtime/contract.js"
import { ForkCyberToolRuntime } from "./runtime.js"

const Language = Schema.Literals(["python", "bash"])
const Argument = Schema.String.check(Schema.isMaxLength(4096))

export const Action = Schema.Struct({
  language: Language,
  code: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(256 * 1024)),
  // The script runs with /work as its working directory. Inputs are copied there before startup.
  inputs: Schema.optional(
    Schema.Array(
      Schema.Struct({
        name: ForkCyberRuntimeContract.FileName,
        artifact: Schema.String,
      }),
    ).check(Schema.isMaxLength(15)),
  ),
  outputs: Schema.optional(Schema.Array(ForkCyberRuntimeContract.FileName).check(Schema.isMaxLength(16))),
  // Arguments after the script path, never a shell string.
  args: Schema.optional(Schema.Array(Argument).check(Schema.isMaxLength(32))),
  // Credentials become files directly inside /work and are scrubbed from stdout and stderr. Keep them out of code.
  secrets: Schema.optional(
    Schema.Array(
      Schema.Struct({
        name: ForkCyberRuntimeContract.FileName,
        value: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(4096)),
      }),
    ).check(Schema.isMaxLength(8)),
  ),
  timeout_ms: Schema.optional(Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum: 100, maximum: 900000 }))),
  // Force offline execution for untrusted scripts. Omit it to use the runtime's configured network.
  network: Schema.optional(Schema.Literal("none")),
})
export type Action = typeof Action.Type

export const register = Effect.fnUntraced(function* (runtime: ForkCyberToolRuntime.Runtime) {
  const ctx = runtime.context
  const executionID = runtime.executionID
  const kali = runtime.kali
  const store = runtime.store

  yield* ctx.tool.transform((editor) => {
    editor.add({
      name: "cyber_exec",
      options: { codemode: false },
      input: Action,
      description:
        'Run a bounded Python or Bash script inside the managed Kali runtime. The script is stored as an engagement artifact and copied to /work, so it never touches the operator host. Inputs are artifact files copied into /work; secrets become files in /work and are scrubbed from stdout and stderr; outputs are regular files named directly inside /work. The text content is the script\'s raw stdout, followed by raw stderr when present. Exit code, artifact IDs, network and output files are in metadata. Use this instead of writing a script to the host and running it through a shell. Set network: "none" for untrusted code. The runtime enforces a fresh /work, non-root user, bounded CPU, memory, files, output and time. Example: {"language":"python","code":"print(open(\'target.txt\').read())","inputs":[{"name":"target.txt","artifact":"<artifact ID>"}]}. Example with a credential: {"language":"bash","code":"curl -u admin:$(cat /work/password) https://app.example.test/","secrets":[{"name":"password","value":"..."}]}.',
      execute: (input, context) =>
        Effect.gen(function* () {
          const started = Date.now()
          const active = yield* kali(context, "cyber_exec", input.network)
          const preflight = Date.now() - started
          const owner = active.assessment.owner
          const id = executionID(context)
          const name = input.language === "python" ? "script.py" : "script.sh"
          const occupied = new Set([name])
          for (const item of input.inputs ?? []) {
            if (occupied.has(item.name))
              return yield* Effect.fail(new Error(`Input file ${item.name} collides with another /work file`))
            occupied.add(item.name)
          }
          for (const secret of input.secrets ?? []) {
            if (occupied.has(secret.name))
              return yield* Effect.fail(new Error(`Secret file ${secret.name} collides with another /work file`))
            occupied.add(secret.name)
          }
          const media = input.language === "python" ? "text/x-python" : "text/x-shellscript"
          const [script] = yield* store.artifact(owner, id, "cyber.script", Buffer.from(input.code), media)
          if (!script) return yield* Effect.fail(new Error("The script artifact could not be stored"))
          const interpreter = input.language === "python" ? "python3" : "bash"
          const flags = input.language === "python" ? ["-I"] : ["--noprofile", "--norc"]
          const runStarted = Date.now()
          const result = yield* active.manager.run(
            active.assessment,
            {
              argv: [interpreter, ...flags, `/work/${name}`, ...(input.args ?? [])],
              inputs: [{ name, artifact: script.id }, ...(input.inputs ?? [])],
              outputs: input.outputs,
              timeout_ms: input.timeout_ms,
              network: input.network,
              fast: true,
            },
            undefined,
            (input.secrets ?? []).map((secret) => ({ name: secret.name, value: Buffer.from(secret.value) })),
          )
          const stdout = (yield* store.readArtifact(owner, result.stdout)).bytes.toString("utf8")
          const stderr = (yield* store.readArtifact(owner, result.stderr)).bytes.toString("utf8")
          return {
            content: [
              { type: "text" as const, text: stdout },
              ...(stderr.length === 0 ? [] : [{ type: "text" as const, text: stderr }]),
            ],
            metadata: {
              execution: result.execution,
              script_artifact: script.id,
              stdout_artifact: result.stdout,
              stderr_artifact: result.stderr,
              exit_code: result.exit_code,
              network: result.network,
              files: result.files,
              environment: result.environment,
              evidence: result.evidence,
              completion_evidence: result.completion_evidence,
              timings: {
                preflight_ms: preflight,
                runtime_ms: Date.now() - runStarted,
                total_ms: Date.now() - started,
              },
            },
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_exec"))),
    })
  })
})
