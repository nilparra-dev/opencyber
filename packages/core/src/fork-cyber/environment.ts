export * as ForkCyberEnvironment from "./environment.js"

import { Effect } from "effect"
import path from "node:path"
import { ForkCyberBrowser } from "./browser.js"
import { ForkCyberDiagnostics } from "./diagnostics.js"
import { ForkCyberJsonc } from "./jsonc.js"
import { ForkCyberKali } from "./kali.js"
import { ForkCyberRuntimeConfig } from "./runtime-config.js"

export const configuration = ForkCyberJsonc.read

export const doctor = Effect.fn(function* (directory: string, runtime = false) {
  const kali = yield* ForkCyberRuntimeConfig.load(directory)
  const report = yield* ForkCyberRuntimeConfig.status(
    directory,
    runtime ? ForkCyberRuntimeConfig.probes() : {},
  )
  const browser = yield* configuration(path.join(directory, "opencyber-browser.jsonc"), ForkCyberBrowser.Config)
  const configured = browser.status === "ready" ? browser.value : undefined
  const executable = configured?.executable
  const installed =
    executable === undefined ? null : yield* Effect.promise(() => Bun.file(executable).exists())
  return {
    kali: {
      status: kali.status,
      path: kali.path,
      runtime_path: kali.runtime_path,
      legacy_path: kali.legacy_path,
      source: kali.status === "ready" ? kali.source : null,
      managed: kali.status === "ready" ? kali.managed : false,
      legacy: kali.status === "ready" ? kali.legacy : false,
      backend: report.backend,
      engine: report.engine.name,
      wsl: report.wsl,
      lima: report.lima,
      remote: report.remote,
      rootless: report.podman.rootless,
      digest: kali.status === "ready" ? kali.digest : null,
      signature:
        kali.status === "ready" && kali.signature
          ? {
              type: kali.signature.type,
              issuer: kali.signature.issuer,
              identity: kali.signature.identity,
              verified_at: kali.signature.verified_at,
              image_id: kali.signature.image_id,
              digest: kali.signature.digest,
            }
          : null,
      errors: kali.status === "ready" ? [] : kali.errors,
      limits: kali.status === "ready" ? ForkCyberKali.limits(kali.config) : null,
      image: report.image,
      network: report.network,
      runtime: report.runtime,
      checks: report.podman.checks,
      ok: report.ok,
      ready: report.ready,
      warnings: report.warnings,
      repair: report.repair.join(" "),
    },
    browser: {
      ...browser,
      installed,
      launch: "not_checked",
      repair: `Configure ${browser.path} with an installed Chromium executable, or a cdp endpoint for an operator-provided browser sidecar. For an isolated checkout profile, run bun packages/core/script/fork-cyber-setup.ts --profile <absolute-profile> --chromium <executable>. Browser launching is an explicit assessment action.`,
    },
    target_contacted: false,
    local_effects: report.checked
      ? [`read-only ${report.engine.name ?? "runtime"} engine/image/network inspection`, ...report.local_effects]
      : [],
  }
})

export function unavailable(operation: string, config: { status: string; path: string }) {
  return new ForkCyberDiagnostics.Failure({
    category: "configuration",
    operation,
    message: `${operation} is disabled or invalid or unavailable (${config.status}). Configuration: ${config.path}`,
    target_started: false,
    effects: "not_started",
    recovery:
      "Call cyber_capabilities with runtime: true, then use the operator setup flow to repair the reported cause. Continue independent available work.",
    details: { status: config.status, path: config.path },
  })
}
