import { Schema } from "effect"
import { Flag } from "effect/cli"
import { Spec } from "../framework/spec"

const jsonFlag = () =>
  Flag.Boolean("json").pipe(Flag.withDescription("Output structured JSON"), Flag.withDefault(false))

const imageFlag = () =>
  Flag.String("image").pipe(
    Flag.withDescription("Digest-pinned image reference, registry/repository@sha256:<64 hex characters>"),
  )

const networkFlag = () =>
  Flag.String("network").pipe(
    Flag.withDescription("Existing scoped container network for jobs; omit for network: none"),
    Flag.optional,
  )

const backendFlag = () =>
  Flag.String("backend").pipe(
    Flag.withSchema(Schema.String.check(Schema.isPattern(/^(docker|podman)$/))),
    Flag.withDescription("Container engine: docker or podman"),
    Flag.withDefault("docker"),
  )

const install = {
  image: imageFlag(),
  backend: backendFlag(),
  network: networkFlag(),
  json: jsonFlag(),
}

export const RuntimeCommand = Spec.make("runtime", {
  description: "Install, verify and diagnose the signed assessment runtime",
  commands: [
    Spec.make("install", {
      description: "Verify, pull and record a digest-pinned signed toolbox image",
      params: install,
    }),
    Spec.make("status", {
      description: "Show the managed or legacy runtime configuration and readiness",
      params: { json: jsonFlag() },
    }),
    Spec.make("doctor", {
      description: "Diagnose the runtime and exit 1 when a hard check fails",
      params: { json: jsonFlag() },
    }),
    Spec.make("update", {
      description: "Reinstall a different digest-pinned signed toolbox image",
      params: install,
    }),
  ],
})
