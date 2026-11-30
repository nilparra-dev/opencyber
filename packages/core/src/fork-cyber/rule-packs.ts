export * as ForkCyberRulePacks from "./rule-packs.js"

import { createHash } from "node:crypto"
import { Schema } from "effect"
import { ForkCyberAsg } from "./asg.js"
import { ForkCyberRoles } from "./roles.js"

// Rule packs are versioned, reviewed data (coverage-runtime.md sections 4.5 and 7, A2). The compiler reads them;
// the model never chooses a pack, an image or a scope. The built-in table is frozen and hashed so an accidental
// edit changes the digest, and the migration stores the exact manifest that produced each obligation.

export const Method = Schema.Literals(["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"])
export type Method = typeof Method.Type

export const Class = Schema.Literals(["authz_object", "authz_function", "mass_assignment"])
export type Class = typeof Class.Type

export const Oracle = Schema.Literals(["cross_identity_diff", "role_matrix_diff", "field_effect_diff"])
export type Oracle = typeof Oracle.Type

export const When = Schema.Struct({
  asset: Schema.Literal("route"),
  method: Schema.optional(Schema.Array(Method)),
  body: Schema.optional(Schema.Literals(["json", "form", "none"])),
  auth: Schema.optional(Schema.Literals(["required", "anonymous", "any"])),
  location: Schema.optional(Schema.Array(ForkCyberAsg.InputLocation)),
  ownership: Schema.optional(Schema.Literals(["candidate_object", "any"])),
})
export type When = typeof When.Type

export const Requirement = Schema.Struct({
  class: Class,
  oracle: Oracle,
  risk: Schema.Literals(["R0", "R1", "R2"]),
  phase: ForkCyberRoles.Phase,
  equivalence: Schema.Literals(["route", "ownership", "role", "body"]),
  healthy_control: Schema.Literal("required"),
})
export type Requirement = typeof Requirement.Type

export const Rule = Schema.Struct({
  id: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(120)),
  when: When,
  require: Schema.Array(Requirement).check(Schema.isMinLength(1), Schema.isMaxLength(16)),
})
export type Rule = typeof Rule.Type

export const Pack = Schema.Struct({
  id: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(120)),
  version: Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(1)),
  title: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(200)),
  source: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(500)),
  reviewed_by: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(200)),
  reviewed_at: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(40)),
  rules: Schema.Array(Rule).check(Schema.isMinLength(1), Schema.isMaxLength(32)),
})
export type Pack = typeof Pack.Type

// Recursive key sorting makes the hash independent of object construction order. Arrays keep their declared order
// because rule order is part of the reviewed manifest.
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

export function canonical(value: unknown) {
  return JSON.stringify(sort(value))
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

// Conservative applicability: a bodyless read can be checked by cyber_authz.matrix today. State-changing
// authorization is applicable but stays explicitly untested until the R2 matrix lands (coverage-runtime.md A2).
const webJsonStateChange: Pack = {
  id: "web-json-state-change-v1",
  version: 1,
  title: "State-changing JSON endpoints",
  source: "OWASP API Security Top 10 2023 API3/API5; OWASP WSTG-ATHZ-01/02 and WSTG-BUSL-01. Reviewed for A2.",
  reviewed_by: "OpenCyber security review",
  reviewed_at: "2026-11-30",
  rules: [
    {
      id: "authz-object-state-change-v1",
      when: { asset: "route", method: ["POST", "PUT", "PATCH", "DELETE"], body: "json", auth: "required" },
      require: [
        {
          class: "authz_object",
          oracle: "cross_identity_diff",
          risk: "R1",
          phase: "cyber-validate",
          equivalence: "ownership",
          healthy_control: "required",
        },
      ],
    },
    {
      id: "mass-assignment-json-v1",
      when: { asset: "route", method: ["POST", "PUT", "PATCH"], body: "json", auth: "required" },
      require: [
        {
          class: "mass_assignment",
          oracle: "field_effect_diff",
          risk: "R1",
          phase: "cyber-validate",
          equivalence: "body",
          healthy_control: "required",
        },
      ],
    },
  ],
}

const apiObjectAuthorization: Pack = {
  id: "api-object-authorization-v1",
  version: 1,
  title: "Object-level authorization (BOLA/IDOR)",
  source: "OWASP API Security Top 10 2023 API1; OWASP WSTG-ATHZ-01. Reviewed for A2.",
  reviewed_by: "OpenCyber security review",
  reviewed_at: "2026-11-30",
  rules: [
    {
      id: "bola-bodyless-object-v1",
      when: {
        asset: "route",
        method: ["GET", "HEAD", "OPTIONS"],
        auth: "required",
        location: ["path", "query"],
        ownership: "candidate_object",
      },
      require: [
        {
          class: "authz_object",
          oracle: "cross_identity_diff",
          risk: "R1",
          phase: "cyber-validate",
          equivalence: "ownership",
          healthy_control: "required",
        },
      ],
    },
  ],
}

const apiFunctionAuthorization: Pack = {
  id: "api-function-authorization-v1",
  version: 1,
  title: "Function-level authorization (BFLA)",
  source: "OWASP API Security Top 10 2023 API5; OWASP WSTG-ATHZ-02. Reviewed for A2.",
  reviewed_by: "OpenCyber security review",
  reviewed_at: "2026-11-30",
  rules: [
    {
      id: "bfla-bodyless-function-v1",
      when: { asset: "route", method: ["GET", "HEAD", "OPTIONS"], auth: "required" },
      require: [
        {
          class: "authz_function",
          oracle: "role_matrix_diff",
          risk: "R1",
          phase: "cyber-validate",
          equivalence: "role",
          healthy_control: "required",
        },
      ],
    },
  ],
}

export const builtin: readonly Pack[] = deepFreeze([
  webJsonStateChange,
  apiObjectAuthorization,
  apiFunctionAuthorization,
])

// Decoding a reviewed pack through the schema is the boundary check used before storing or compiling it.
export const decode = Schema.decodeUnknownSync(Pack)
