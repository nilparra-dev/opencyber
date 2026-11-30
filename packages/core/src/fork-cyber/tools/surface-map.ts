export * as ForkCyberSurfaceMapTools from "./surface-map.js"

import { realpath } from "node:fs/promises"
import path from "node:path"
import { Effect } from "effect"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberRedaction } from "../redaction.js"
import { ForkCyberSurfaceMap } from "../surface-map.js"
import type { ForkCyberToolRuntime } from "./runtime.js"

const reject = (message: string, recovery: string) =>
  new ForkCyberDiagnostics.Failure({
    category: "input",
    operation: "cyber_surface_map",
    message,
    target_started: false,
    effects: "not_started",
    recovery,
  })

// The tool reads only a project-relative file. The same realpath and relative check as the surface import keeps an
// absolute path, a traversal or a symlink from leaving the project directory.
export const resolve = Effect.fn(function* (
  directory: string,
  input: { file?: string; content?: string },
  ask: (file: string) => Effect.Effect<void, Error> = () => Effect.void,
) {
  if (input.file === undefined && input.content === undefined)
    return yield* Effect.fail(
      reject("Supply exactly one of file or content", "Pass a project-relative file, or inline small content."),
    )
  if (input.file !== undefined && input.content !== undefined)
    return yield* Effect.fail(
      reject("Supply exactly one of file or content", "Pass a project-relative file, or inline small content."),
    )
  if (input.content !== undefined) return { bytes: Buffer.from(input.content, "utf8"), label: "inline", path: null }
  const requested = input.file
  if (requested === undefined)
    return yield* Effect.fail(reject("A source file is required", "Pass a project-relative file."))
  if (path.isAbsolute(requested))
    return yield* Effect.fail(
      reject("Use an explicit project-relative file", "Move the artifact under the project directory."),
    )
  const root = yield* Effect.tryPromise(() => realpath(directory)).pipe(
    Effect.mapError(() =>
      reject("The project directory could not be resolved", "Check the session directory and retry."),
    ),
  )
  const file = yield* Effect.tryPromise(() => realpath(path.resolve(root, requested))).pipe(
    Effect.mapError(() =>
      reject("The source file does not exist inside the project", "Check the path and import an existing file."),
    ),
  )
  const relative = path.relative(root, file)
  if (!relative || relative === ".." || relative.startsWith(".." + path.sep) || path.isAbsolute(relative))
    return yield* Effect.fail(
      reject("The source file must stay inside the project", "Move the artifact under the project directory."),
    )
  yield* ask(file)
  const stat = yield* Effect.tryPromise(() => Bun.file(file).stat()).pipe(
    Effect.mapError(() => reject("The source file could not be read", "Check the file permissions and retry.")),
  )
  if (!stat.isFile() || stat.size > ForkCyberSurfaceMap.MAX_SOURCE_BYTES)
    return yield* Effect.fail(
      reject(
        "Surface map input requires a regular file of at most " + ForkCyberSurfaceMap.MAX_SOURCE_BYTES + " bytes",
        "Select a smaller text artifact.",
      ),
    )
  const bytes = Buffer.from(
    yield* Effect.tryPromise(() => Bun.file(file).arrayBuffer()).pipe(
      Effect.mapError(() => reject("The source file could not be read", "Check the file permissions and retry.")),
    ),
  )
  return { bytes, label: relative.split(path.sep).join("/"), path: file }
})

export const register = Effect.fnUntraced(function* (runtime: ForkCyberToolRuntime.Runtime) {
  const ctx = runtime.context
  const permission = runtime.permission
  const store = runtime.store
  const topLevel = runtime.topLevel

  yield* runtime.context.tool.transform((editor) => {
    editor.add({
      name: "cyber_surface_map",
      options: { codemode: false },
      input: ForkCyberSurfaceMap.Action,
      description:
        'Read and extend the Attack Surface Graph without target traffic. ingest parses one artifact as OpenAPI 3.x JSON, HAR, HTML, JavaScript endpoint strings or generic graph JSON, writes deterministic nodes and inputs, and reports counts, unresolved references and a bounded preview. list, get and gaps read the stored graph with continuation. Specs are confirmed, HAR and crawl are likely, and inferred strings are candidates. Nothing is fetched, executed or sent to a model. Example: {"action":"ingest","file":"artifacts/openapi.json","format":"openapi"}.',
      execute: (input, context) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(context.sessionID)
          yield* permission.assert({
            action: "cyber_surface_map",
            resources: [owner],
            save: [owner],
            sessionID: context.sessionID,
            agent: context.agent,
            source: { type: "tool", messageID: context.messageID, id: context.id },
          })
          const actor = { owner, session: context.sessionID, agent: context.agent }
          if (input.action === "ingest") {
            const source = yield* resolve(ctx.location.directory, input, (file) =>
              permission
                .assert({
                  action: "read",
                  resources: [file],
                  save: [file],
                  sessionID: context.sessionID,
                  agent: context.agent,
                  source: { type: "tool", messageID: context.messageID, id: context.id },
                })
                .pipe(
                  Effect.asVoid,
                  Effect.mapError((error) => new Error(String(error))),
                ),
            )
            return {
              content: ForkCyberRedaction.text(
                JSON.stringify(
                  yield* ForkCyberSurfaceMap.ingest(store, actor, {
                    bytes: source.bytes,
                    label: source.label,
                    format: input.format,
                    base: input.base,
                  }),
                ),
              ),
            }
          }
          if (input.action === "list")
            return {
              content: ForkCyberRedaction.text(JSON.stringify(yield* ForkCyberSurfaceMap.list(store, actor, input))),
            }
          if (input.action === "get")
            return {
              content: ForkCyberRedaction.text(JSON.stringify(yield* ForkCyberSurfaceMap.get(store, actor, input))),
            }
          return {
            content: ForkCyberRedaction.text(JSON.stringify(yield* ForkCyberSurfaceMap.gaps(store, actor, input))),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_surface_map"))),
    })
  })
})
