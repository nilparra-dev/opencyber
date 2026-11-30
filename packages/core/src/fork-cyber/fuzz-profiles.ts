export * as ForkCyberFuzzProfiles from "./fuzz-profiles.js"

import { createHash } from "node:crypto"
import { Effect, Schema } from "effect"
import { ForkCyberDiagnostics } from "./diagnostics.js"
import { ForkCyberJsonc } from "./jsonc.js"

// Operator-owned fuzz profiles (coverage-runtime.md A3). A profile is reviewed data, not a command line: the model
// selects an id, and the executor builds the engine argv itself. The built-ins are frozen and hashed; an operator
// file can add profiles or replace a built-in with a new version, but every profile must carry the SHA-256 of its
// canonical content. No field accepts argv, flags, a template path, an image or a state-changing mode.

export const SCHEMATHESIS_VERSION = "3.39.16"
export const NUCLEI_VERSION = "3.11.1"
export const TEMPLATE_SET = "opencyber-readonly-v1"
export const TEMPLATE_DIRECTORY = "/opt/opencyber/nuclei-templates/templates"
export const TEMPLATE_MANIFEST = "/opt/opencyber/nuclei-templates/manifest.json"
export const VERSIONS_FILE = "/opt/opencyber/fuzz-versions.txt"
export const PROFILE_FILE = "opencyber-fuzz.jsonc"

export const Engine = Schema.Literals(["schemathesis", "nuclei"])
export type Engine = typeof Engine.Type
export const Mode = Schema.Literal("read_only")
export const Method = Schema.Literals(["GET", "HEAD", "OPTIONS"])
export type Method = typeof Method.Type
export const Oracle = Schema.Literals([
  "reproduced",
  "not_reproduced",
  "observed",
  "not_observed",
  "inconclusive",
  "not_available",
  "supported",
  "refuted",
])
export type Oracle = typeof Oracle.Type

const identifier = Schema.String.check(
  Schema.isMinLength(1),
  Schema.isMaxLength(64),
  Schema.isPattern(/^[a-z][a-z0-9-]{1,63}$/),
)
const sha256 = Schema.String.check(Schema.isPattern(/^[a-f0-9]{64}$/))
const semver = Schema.String.check(Schema.isPattern(/^\d+\.\d+\.\d+$/))
const integer = (minimum: number, maximum: number) =>
  Schema.Number.check(Schema.isInt(), Schema.isBetween({ minimum, maximum }))

export const Limits = Schema.Struct({
  // Schemathesis only: the per-operation example cap. Nuclei profiles omit it.
  max_examples: Schema.optional(integer(1, 100)),
  // A declared request budget. The executor derives a wall-clock deadline from rate and budget (see commandFor)
  // because neither engine exposes an exact total-request stop flag in the pinned versions.
  max_requests: integer(1, 1000),
  max_rps: integer(1, 20),
  timeout_ms: integer(1000, 300000),
})
export type Limits = typeof Limits.Type

export const Profile = Schema.Struct({
  id: identifier,
  version: integer(1, 1_000_000),
  engine: Engine,
  engine_version: semver,
  mode: Mode,
  methods: Schema.Array(Method).check(Schema.isMinLength(1), Schema.isMaxLength(3)),
  limits: Limits,
  template_set: Schema.optional(Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(64))),
  reviewed_by: Schema.optional(Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(200))),
  reviewed_at: Schema.optional(Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(40))),
  sha256,
}).check(
  Schema.makeFilter((value) => {
    if (value.engine === "schemathesis") {
      if (value.limits.max_examples === undefined)
        return "A schemathesis profile requires limits.max_examples"
      if (value.template_set !== undefined) return "A schemathesis profile cannot select a template set"
      return true
    }
    if (value.limits.max_examples !== undefined)
      return "A nuclei profile cannot set limits.max_examples"
    if (value.template_set === undefined) return "A nuclei profile requires a template set"
    if (value.methods.length !== 1 || value.methods[0] !== "GET")
      return "A nuclei profile must declare exactly the GET method; curated templates issue GET only"
    return true
  }),
)
export type Profile = typeof Profile.Type

export const File = Schema.Struct({
  format: Schema.Literal("opencyber-fuzz-profiles-v1"),
  version: integer(1, 1_000_000),
  profiles: Schema.Array(Profile).check(Schema.isMaxLength(32)),
})
export type File = typeof File.Type

export type Selected = {
  source: "builtin" | "file"
  path: string
  sha256: string
  profiles: readonly Profile[]
}
export type Issue = { field: string; reason: string }

// Recursive key sorting makes the digest independent of construction order. Arrays keep their declared order.
function sort(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sort)
  if (typeof value === "object" && value !== null) {
    const record = value as Record<string, unknown>
    return Object.fromEntries(
      Object.keys(record)
        .sort()
        .map((key) => [key, sort(record[key])]),
    )
  }
  return value
}

// The digest covers the profile without its own sha256 field, so a declared hash cannot hash itself.
export function canonical(value: unknown) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return JSON.stringify(sort(value))
  const record = { ...(value as Record<string, unknown>) }
  delete record.sha256
  return JSON.stringify(sort(record))
}

export function hash(value: unknown) {
  return createHash("sha256").update(canonical(value)).digest("hex")
}

function deepFreeze<T>(value: T): T {
  if (Array.isArray(value)) {
    value.forEach(deepFreeze)
    return Object.freeze(value) as T
  }
  if (typeof value === "object" && value !== null) {
    Object.values(value).forEach(deepFreeze)
    return Object.freeze(value) as T
  }
  return value
}

type Draft = Omit<Profile, "sha256">

function seal(profile: Draft): Profile {
  return deepFreeze({ ...profile, sha256: hash(profile) })
}

const apiReadOnly = seal({
  id: "api-readonly",
  version: 1,
  engine: "schemathesis",
  engine_version: SCHEMATHESIS_VERSION,
  mode: "read_only",
  methods: ["GET"],
  limits: { max_examples: 10, max_requests: 50, max_rps: 5, timeout_ms: 60000 },
  reviewed_by: "OpenCyber security review",
  reviewed_at: "2026-11-30",
})

const webReadOnly = seal({
  id: "web-readonly",
  version: 1,
  engine: "nuclei",
  engine_version: NUCLEI_VERSION,
  mode: "read_only",
  methods: ["GET"],
  limits: { max_requests: 100, max_rps: 5, timeout_ms: 60000 },
  template_set: TEMPLATE_SET,
  reviewed_by: "OpenCyber security review",
  reviewed_at: "2026-11-30",
})

export const builtin: readonly Profile[] = Object.freeze([apiReadOnly, webReadOnly])

function builtinState(path: string): Selected {
  return {
    source: "builtin",
    path,
    sha256: hash({ format: "opencyber-fuzz-profiles-v1", version: 1, profiles: builtin }),
    profiles: builtin,
  }
}

export function validate(profile: Profile): readonly string[] {
  const issues: string[] = []
  if (hash(profile) !== profile.sha256)
    issues.push("sha256 does not match the canonical profile content; fix the profile or its hash")
  const supported = profile.engine === "schemathesis" ? SCHEMATHESIS_VERSION : NUCLEI_VERSION
  if (profile.engine_version !== supported)
    issues.push("engine_version must be " + supported + " for the pinned " + profile.engine + " build")
  if (profile.engine === "nuclei" && profile.template_set !== TEMPLATE_SET)
    issues.push("template_set must be " + TEMPLATE_SET)
  if (new Set(profile.methods).size !== profile.methods.length) issues.push("methods must not repeat")
  return issues
}

export function select(profiles: readonly Profile[], id: string) {
  return profiles.find((profile) => profile.id === id)
}

// A missing file means the reviewed built-ins. A present file must decode strictly, including unknown fields, so
// an accidental argv, image or flag cannot be smuggled into an operator profile.
export const load = Effect.fn("ForkCyberFuzzProfiles.load")(function* (file: string) {
  const state = yield* ForkCyberJsonc.read(file, File, { onExcessProperty: "error" })
  if (state.status === "missing") return builtinState(file)
  if (state.status !== "ready") {
    const details =
      state.status === "invalid_jsonc"
        ? state.errors.map((error) => "offset " + error.offset + ": " + error.code).join("; ")
        : state.status === "invalid_schema"
          ? state.errors.map((error) => (error.field || "profile") + ": " + error.reason).join("; ")
          : ""
    return yield* Effect.fail(
      new ForkCyberDiagnostics.Failure({
        category: "configuration",
        operation: "cyber_fuzz.profile",
        message:
          "The fuzz profile file at " + file + " is not usable (" + state.status + ")" +
          (details === "" ? "" : ": " + details),
        target_started: false,
        effects: "not_started",
        recovery:
          "Correct opencyber-fuzz.jsonc in the operator configuration directory. Profiles are data: delete argv, flags, image and template fields; use the documented schema and a new version instead of editing a reviewed profile.",
        details: { file, status: state.status },
      }),
    )
  }
  const issues: string[] = []
  const seen = new Set<string>()
  for (const [index, profile] of state.value.profiles.entries()) {
    if (seen.has(profile.id)) issues.push("profiles." + index + ".id: duplicate profile id " + profile.id)
    seen.add(profile.id)
    for (const issue of validate(profile)) issues.push("profiles." + index + ": " + issue)
    const existing = select(builtin, profile.id)
    if (existing !== undefined && profile.version < existing.version)
      issues.push(
        "profiles." +
          index +
          ".version: " +
          profile.id +
          " cannot replace built-in version " +
          existing.version +
          " with version " +
          profile.version,
      )
  }
  if (issues.length > 0)
    return yield* Effect.fail(
      new ForkCyberDiagnostics.Failure({
        category: "configuration",
        operation: "cyber_fuzz.profile",
        message: "The fuzz profile file at " + file + " is invalid: " + issues.join("; "),
        target_started: false,
        effects: "not_started",
        recovery:
          "Publish a corrected profile with the canonical sha256. The model cannot supply argv, templates, versions or flags.",
        details: { file, issue_count: issues.length },
      }),
    )
  const profiles = new Map(builtin.map((profile) => [profile.id, profile]))
  for (const profile of state.value.profiles) profiles.set(profile.id, profile)
  return {
    source: "file" as const,
    path: file,
    sha256: hash(state.value),
    profiles: Object.freeze([...profiles.values()]),
  }
})

export const decode = Schema.decodeUnknownSync(Profile)
