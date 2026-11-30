#!/usr/bin/env bun
// B2 daemonless check for the fork-runtime-podman workflow. It writes a synthetic managed configuration around the
// locally built image and runs the real Podman doctor, including the disclosed disposable capability probe.
// The reference digest is synthetic: a locally built image has no RepoDigests, so digest verification is expected to
// be "mismatch" and readiness is not claimed. Runtime, rootless, cgroup, network and capability checks must pass.
import { rm } from "node:fs/promises"
import path from "node:path"
import { Effect } from "effect"
import { ForkCyberRuntimeConfig } from "../src/fork-cyber/runtime-config.js"
import { ForkCyberRuntimePodman } from "../src/fork-cyber/runtime/podman.js"
import { ForkCyberRuntimeProbe } from "../src/fork-cyber/runtime-probe.js"

const image = process.env.OPENCYBER_TEST_KALI_IMAGE
if (!image) {
  console.error("OPENCYBER_TEST_KALI_IMAGE is required")
  process.exit(1)
}
const normalized = ForkCyberRuntimePodman.normalizeImageID(image)
const digest = `sha256:${"a".repeat(64)}`
const reference = `registry.example.test/opencyber/toolbox@${digest}`
const directory = path.join(process.env.TMPDIR ?? process.env.TEMP ?? "/tmp", `opencyber-podman-check-${crypto.randomUUID()}`)

const config: ForkCyberRuntimeConfig.Config = {
  format: ForkCyberRuntimeConfig.FORMAT,
  backend: "podman",
  image: { reference, digest, id: normalized },
  signature: {
    type: "cosign-keyless",
    issuer: ForkCyberRuntimeConfig.DEFAULT_ISSUER,
    identity: ForkCyberRuntimeConfig.DEFAULT_IDENTITY,
    verified_at: new Date().toISOString(),
    image_id: normalized,
    digest,
  },
  network: { kind: "none" },
}

await ForkCyberRuntimeConfig.write(directory, config).pipe(Effect.runPromise)
const report = await ForkCyberRuntimeConfig
  .doctor(directory, { podman: ForkCyberRuntimeProbe.podman })
  .pipe(Effect.runPromise)
await rm(directory, { recursive: true, force: true })

const checks = report.podman.checks.map((check) => ({ name: check.name, status: check.status, detail: check.detail }))
const failed = checks.filter((check) => check.status === "fail")
const summary = {
  backend: report.backend,
  engine: report.engine,
  rootless: report.podman.rootless,
  cgroup: { version: report.podman.cgroup_version, manager: report.podman.cgroup_manager },
  controllers: report.podman.controllers,
  network_backend: report.podman.network_backend,
  dns_backend: report.podman.dns_backend,
  image: report.image.status,
  digest: report.digest.status,
  checks,
  local_effects: report.local_effects,
}
console.log(JSON.stringify(summary, null, 2))

if (report.backend !== "podman") fail("the configured backend is not podman")
if (report.engine.status !== "available") fail("Podman is not available")
if (report.podman.rootless !== true) fail("Podman is not rootless")
if (report.podman.cgroup_version !== "v2") fail("cgroup v2 is required")
if (report.image.status !== "available") fail("the built image is not available")
if (failed.length > 0) fail(`readiness checks failed: ${failed.map((check) => check.name).join(", ")}`)
if (!checks.some((check) => check.name === "capability" && check.status === "pass"))
  fail("the disposable capability probe did not pass")

function fail(message: string): never {
  console.error(`Podman doctor failed: ${message}`)
  process.exit(1)
}
