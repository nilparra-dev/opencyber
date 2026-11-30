export * as ForkCyberAuthz from "./authz.js"

import { Schema } from "effect"

// Identity x operation x object matrix (coverage-runtime.md sections 4.6 and 6; A2). A2 runs bodyless read
// operations only. The oracle is separated from transport so it can be tested with recorded observations, and a
// summary never contains request headers or response bodies.

export const AuthzClass = Schema.Literals(["authz_object", "authz_function"])
export type AuthzClass = typeof AuthzClass.Type

export const Role = Schema.Literals(["owner", "peer", "anonymous", "higher", "lower"])
export type Role = typeof Role.Type

export const Method = Schema.Literals(["GET", "HEAD", "OPTIONS"])

const identifier = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(256))

export const Case = Schema.Struct({
  role: Role,
  source: Schema.optional(identifier),
  headers: Schema.optional(Schema.Record(Schema.String, Schema.String)),
}).check(
  Schema.makeFilter(
    (value) =>
      value.source === undefined ||
      value.headers === undefined ||
      "Supply either a recorded source artifact or explicit headers, not both",
  ),
)

export const HealthyControl = Schema.Struct({
  url: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(8192)),
})

export const Matrix = Schema.Struct({
  action: Schema.Literal("matrix"),
  url: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(8192)),
  class: AuthzClass,
  method: Schema.optional(Method),
  marker: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(200)),
  healthy_control: HealthyControl,
  cases: Schema.Array(Case).check(Schema.isMinLength(3), Schema.isMaxLength(8)),
}).check(
  Schema.makeFilter((value) => {
    const required: ReadonlyArray<Role> =
      value.class === "authz_object" ? ["owner", "peer", "anonymous"] : ["higher", "lower", "anonymous"]
    const roles = new Set(value.cases.map((item) => item.role))
    if (!required.every((role) => roles.has(role)))
      return value.class === "authz_object"
        ? "Object authorization requires owner, peer and anonymous cases"
        : "Function authorization requires higher, lower and anonymous cases"
    if (value.cases.some((item) => !required.includes(item.role)))
      return value.class === "authz_object"
        ? "Object authorization accepts only owner, peer and anonymous roles"
        : "Function authorization accepts only higher, lower and anonymous roles"
    if (
      value.cases.some((item) => item.role !== "anonymous" && item.source === undefined && item.headers === undefined)
    )
      return "Owner, peer, higher and lower cases require a recorded source artifact or explicit lab headers"
    return true
  }),
)
export type Matrix = typeof Matrix.Type

export const Observation = Schema.Struct({
  role: Role,
  target_status: Schema.Number,
  target_marker: Schema.Boolean,
  control_status: Schema.Number,
  control_marker: Schema.Boolean,
})
export type Observation = typeof Observation.Type

export const Result = Schema.Literals(["supported", "refuted", "inconclusive"])
export type Result = typeof Result.Type

export const Summary = Schema.Struct({
  format: Schema.Literal("opencyber-authz-v1"),
  class: AuthzClass,
  method: Method,
  target: Schema.String,
  control: Schema.String,
  marker_sha256: Schema.String,
  oracle: Result,
  reason: Schema.String,
  observation: Schema.NullOr(Schema.Literals(["anonymous_access"])),
  healthy_control: Schema.Struct({ passed: Schema.Boolean, reason: Schema.String }),
  cases: Schema.Array(Observation),
  evidence: Schema.Array(Schema.String),
  limitations: Schema.Array(Schema.String),
})
export type Summary = typeof Summary.Type

export type Oracle = {
  result: Result
  reason: string
  observation: "anonymous_access" | null
  healthy_control: { passed: boolean; reason: string }
}

// The healthy control must allow the owner/higher role and deny the peer/lower and anonymous roles. Any other
// behavior means the control cannot distinguish authorization from authentication or routing.
function healthy(classValue: AuthzClass, observations: ReadonlyArray<Observation>) {
  const owner = classValue === "authz_object" ? "owner" : "higher"
  const peer = classValue === "authz_object" ? "peer" : "lower"
  const owners = observations.filter((item) => item.role === owner)
  const peers = observations.filter((item) => item.role === peer)
  const anonymous = observations.filter((item) => item.role === "anonymous")
  if (owners.length === 0) return { passed: false as const, reason: `The healthy control has no ${owner} case` }
  if (owners.some((item) => !item.control_marker))
    return { passed: false as const, reason: `The healthy control denied the ${owner} role its own marker` }
  if (peers.some((item) => item.control_marker))
    return { passed: false as const, reason: `The healthy control allowed the ${peer} role to reach the marker` }
  if (anonymous.some((item) => item.control_marker))
    return { passed: false as const, reason: "The healthy control allowed anonymous access to the marker" }
  return {
    passed: true as const,
    reason: "The healthy control allowed the owner role and denied peer and anonymous roles",
  }
}

export function oracle(input: { class: AuthzClass; observations: ReadonlyArray<Observation> }): Oracle {
  const control = healthy(input.class, input.observations)
  if (!control.passed)
    return {
      result: "inconclusive",
      reason: control.reason,
      observation: null,
      healthy_control: control,
    }
  const owner = input.class === "authz_object" ? "owner" : "higher"
  const peer = input.class === "authz_object" ? "peer" : "lower"
  const owners = input.observations.filter((item) => item.role === owner)
  const peers = input.observations.filter((item) => item.role === peer)
  if (input.observations.some((item) => item.role === "anonymous" && item.target_marker))
    return {
      result: "inconclusive",
      reason:
        "Anonymous access returned the marker. This is a separate observation: the matrix cannot attribute the response to the peer role, so it is never reported as BOLA or BFLA.",
      observation: "anonymous_access",
      healthy_control: control,
    }
  if (owners.length === 0 || owners.some((item) => !item.target_marker))
    return {
      result: "inconclusive",
      reason: `The ${owner} role did not retrieve the marker from the target, so access cannot be attributed`,
      observation: null,
      healthy_control: control,
    }
  if (peers.some((item) => item.target_marker))
    return {
      result: "supported",
      reason: `The ${peer} role retrieved the marker from the target while the healthy control denied it`,
      observation: null,
      healthy_control: control,
    }
  return {
    result: "refuted",
    reason: `The ${peer} role was denied the marker by both the target and the healthy control`,
    observation: null,
    healthy_control: control,
  }
}
