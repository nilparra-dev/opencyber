export * as ForkCyberFuzzTools from "./fuzz.js"

import { Effect, Schema } from "effect"
import path from "path"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberFuzz } from "../fuzz.js"
import { ForkCyberFuzzProfiles } from "../fuzz-profiles.js"
import { ForkCyberToolRuntime } from "./runtime.js"

const identifier = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(256))
const url = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(8192))
const marker = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(200))
const Headers = Schema.Record(Schema.String, Schema.String).check(
  Schema.makeFilter((value) => Object.keys(value).length <= 32 || "At most 32 confirmation headers are supported"),
)

export const ProfileAction = Schema.Struct({
  action: Schema.Literal("profile"),
  profile: identifier,
  target: url,
  artifact: Schema.optional(identifier),
  obligation: Schema.optional(identifier),
})
export const ImportAction = Schema.Struct({
  action: Schema.Literal("import"),
  source: Schema.Literals(["zap", "burp", "restler"]),
  artifact: identifier,
  obligation: Schema.optional(identifier),
})
export const SequenceAction = Schema.Struct({
  action: Schema.Literal("sequence"),
  profile: Schema.optional(identifier),
  observation: Schema.optional(identifier),
  confirmation: Schema.Struct({
    url,
    method: Schema.optional(Schema.Literal("GET")),
    marker,
    headers: Schema.optional(Headers),
  }),
  obligation: Schema.optional(identifier),
}).check(
  Schema.makeFilter((value) => {
    if (value.profile === undefined && value.observation === undefined)
      return "A sequence requires a recorded observation artifact or a profile id"
    if (value.profile !== undefined && value.observation !== undefined)
      return "A sequence accepts either a recorded observation artifact or a profile id, not both"
    return true
  }),
)
export const Action = Schema.Union([ProfileAction, ImportAction, SequenceAction])
export type Action = typeof Action.Type

export const register = Effect.fnUntraced(function* (runtime: ForkCyberToolRuntime.Runtime) {
  const context = runtime.context
  const global = runtime.global
  const permission = runtime.permission
  const store = runtime.store
  const executionID = runtime.executionID
  const topLevel = runtime.topLevel

  yield* context.tool.transform((editor) => {
    editor.add({
      name: "cyber_fuzz",
      options: { codemode: false },
      input: Action,
      description:
        'Run one operator-owned fuzz profile, import a recorded scanner report offline, or attempt the A3 two-step confirmation. profile ({profile,target,artifact?}) requires a profile id from opencyber-fuzz.jsonc; the model cannot supply argv, templates, versions, flags or an image. Schemathesis profiles need the OpenAPI artifact, run only the profile\'s read methods and return reproduced/not_reproduced/inconclusive from JUnit. Nuclei profiles need a target URL, run the curated offline read-only template set and return observed/not_observed/inconclusive; a template match is an observation, not a confirmed vulnerability. import ({source:"zap"|"burp"|"restler",artifact}) parses a recorded report offline with no target traffic and oracle not_available. sequence ({observation|profile, confirmation:{url,method:"GET",marker,headers?}}) combines one recorded profile observation with one in-scope bodyless GET and returns supported/refuted/inconclusive plus both evidence ids; it is not a general chain engine (A4). Every call returns an opencyber-fuzz-v1 summary with profile sha256, fixed argv, observations, hashes, parse errors and limitations; request and response bodies stay in private artifacts. When an obligation id is supplied, claim it first through cyber_obligations; the execution links to that task and cyber_obligations.complete may use its completed output evidence. The tool never writes coverage cells or confirms a finding. Example: {"action":"profile","profile":"api-readonly","target":"http://127.0.0.1:8080","artifact":"<openapi artifact id>"}.',
      execute: (input, tool) =>
        Effect.gen(function* () {
          const owner = yield* topLevel(tool.sessionID)
          yield* permission.assert({
            action: "cyber_fuzz",
            resources: [owner],
            save: [owner],
            sessionID: tool.sessionID,
            agent: tool.agent,
            source: { type: "tool", messageID: tool.messageID, id: tool.id },
          })
          const execution = executionID(tool)
          if (input.action === "import")
            return {
              content: JSON.stringify(
                yield* ForkCyberFuzz.importReport(
                  store,
                  { owner, session: tool.sessionID, agent: tool.agent },
                  input,
                  { execution },
                ),
              ),
            }
          if (input.action === "sequence")
            return {
              content: JSON.stringify(
                yield* ForkCyberFuzz.sequence(
                  store,
                  () => runtime.httpAssessment(tool, "cyber_fuzz"),
                  input,
                  { execution },
                ),
              ),
            }
          const profiles = yield* ForkCyberFuzzProfiles.load(
            path.join(global.config, "cyber", ForkCyberFuzzProfiles.PROFILE_FILE),
          )
          const kali = yield* runtime.kali(tool, "cyber_fuzz")
          return {
            content: JSON.stringify(
              yield* ForkCyberFuzz.profile(store, kali.assessment, input, {
                profiles: profiles.profiles,
                config: kali.configuration,
                manager: kali.manager,
                execution,
              }),
            ),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_fuzz"))),
    })
  })
})
