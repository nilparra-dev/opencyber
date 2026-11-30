export * as ForkCyberJsonc from "./jsonc.js"

import { Effect, Schema, SchemaIssue } from "effect"
import { parse, type ParseError } from "jsonc-parser"

const formatter = SchemaIssue.makeFormatterStandardSchemaV1({
  leafHook: (issue) => issue._tag,
  checkHook: () => "Invalid field",
})

export type Issue = { field: string; reason: string }
export type OffsetIssue = { code: string; offset: number }
export type State<T> =
  | { status: "ready"; path: string; value: T }
  | { status: "missing" | "unreadable" | "disabled"; path: string }
  | { status: "invalid_jsonc"; path: string; errors: readonly OffsetIssue[] }
  | { status: "invalid_schema"; path: string; errors: readonly Issue[] }

// One JSONC reader for operator configuration. Values are validated once here, so callers receive typed data or a
// path-qualified state and never re-check unknown input.
export function read<T>(
  file: string,
  schema: Schema.Codec<T, unknown>,
  options?: { readonly onExcessProperty?: "ignore" | "error" },
): Effect.Effect<State<T>> {
  return Effect.gen(function* () {
    const text = yield* Effect.tryPromise(() => Bun.file(file).text()).pipe(Effect.result)
    if (text._tag === "Failure") {
      const cause = text.failure.cause
      return {
        status:
          cause instanceof Error && "code" in cause && cause.code === "ENOENT"
            ? ("missing" as const)
            : ("unreadable" as const),
        path: file,
      }
    }
    const errors: ParseError[] = []
    const input: unknown = parse(text.success, errors, { allowTrailingComma: true })
    if (errors.length)
      return {
        status: "invalid_jsonc" as const,
        path: file,
        errors: errors.map((error) => ({ code: String(error.error), offset: error.offset })),
      }
    if (input !== null && typeof input === "object" && "enabled" in input && input.enabled === false)
      return { status: "disabled" as const, path: file }
    const decoded = yield* Schema.decodeUnknownEffect(schema, options)(input).pipe(Effect.result)
    if (decoded._tag === "Failure")
      return {
        status: "invalid_schema" as const,
        path: file,
        errors: formatter(decoded.failure.issue).issues.map((issue) => ({
          field: (issue.path ?? []).map(String).join("."),
          reason: issue.message,
        })),
      }
    return { status: "ready" as const, path: file, value: decoded.success }
  })
}
