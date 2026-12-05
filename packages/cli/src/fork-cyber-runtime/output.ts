import { EOL } from "node:os"
import type { ForkCyberRuntimeInstall } from "../../../core/src/fork-cyber/runtime-install"
import type { ForkCyberRuntimeConfig } from "../../../core/src/fork-cyber/runtime-config"

export function installText(result: ForkCyberRuntimeInstall.InstallResult) {
  return (
    [
      result.changed
        ? `Installed and verified ${result.reference}`
        : `Runtime already installed: ${result.reference}`,
      `Backend:  ${result.backend}`,
      ...(result.wsl === undefined
        ? []
        : [`WSL:      ${result.wsl.distro} (user ${result.wsl.user})`]),
      ...(result.lima === undefined ? [] : [`Lima:     ${result.lima.vm}`]),
      ...(result.remote === undefined
        ? []
        : [`Remote:   ${result.remote.user}@${result.remote.host}${result.remote.port ? `:${result.remote.port}` : ""}`]),
      `Image:    ${result.image_id}`,
      `Digest:   ${result.digest}`,
      `Signature: cosign-keyless`,
      `Identity: ${result.signature.identity}`,
      `Verified: ${result.verified_at}`,
      `Config:   ${result.path}`,
    ].join(EOL) + EOL
  )
}

export function reportText(report: ForkCyberRuntimeConfig.Report) {
  const lines = [
    `Runtime: ${report.source === "managed" ? "managed (signed)" : report.source === "legacy" ? "legacy (unmanaged)" : report.config.status}`,
    `Config:  ${report.path}`,
    `Backend: ${report.backend ?? "none"}`,
    `Engine:  ${report.engine.name ?? "none"}${report.engine.cli ? ` via ${report.engine.cli}` : ""} (${report.engine.status})`,
    ...(report.wsl.distro === null
      ? []
      : [
          `WSL:     ${report.wsl.status}${report.wsl.version ? ` ${report.wsl.version}` : ""}; distro ${report.wsl.distro} (${report.wsl.present ? "present" : "missing"}); user ${report.wsl.user} (${report.wsl.user_present ? "present" : "missing"})`,
        ]),
    ...(report.lima.vm === null
      ? []
      : [
          `Lima:    ${report.lima.status}${report.lima.version ? ` ${report.lima.version}` : ""}; VM ${report.lima.vm} (${report.lima.present ? report.lima.state ?? "present" : "missing"})`,
        ]),
    ...(report.remote.host === null
      ? []
      : [
          `Remote:  ${report.remote.status}${report.remote.version ? ` ${report.remote.version}` : ""}; ${report.remote.user}@${report.remote.host}${report.remote.port ? `:${report.remote.port}` : ""}; Podman ${report.remote.podman}${report.remote.rootless === null ? "" : report.remote.rootless ? " (rootless)" : " (rootful)"}`,
        ]),
    `Image:   ${report.image.status}${report.image.actual ? ` (${report.image.actual})` : ""}`,
    `Digest:  ${report.digest.status}${report.digest.digest ? ` (${report.digest.digest})` : ""}`,
    `Signature: ${report.signature.status}`,
    `Network: ${report.network.kind ?? report.network.status}${report.network.name ? ` (${report.network.name})` : ""}${report.network.kind !== null && report.network.status !== "available" ? ` [${report.network.status}]` : ""}`,
    `Ready:   ${report.ready ? "yes" : "no"}`,
    `OK:      ${report.ok ? "yes" : "no"}`,
  ]
  if (
    (report.backend === "podman" ||
      report.backend === "wsl" ||
      report.backend === "lima" ||
      report.backend === "remote") &&
    report.podman.checks.length
  )
    lines.push(
      "",
      report.backend === "wsl"
        ? "WSL2 Podman:"
        : report.backend === "lima"
          ? "Lima Podman:"
          : report.backend === "remote"
            ? "Remote Podman:"
            : "Podman:",
      ...report.podman.checks.map((check) => `- ${check.name}: ${check.status} (${check.detail})`),
    )
  if (report.local_effects.length) lines.push("", "Local effects:", ...report.local_effects.map((effect) => `- ${effect}`))
  if (report.warnings.length) lines.push("", "Warnings:", ...report.warnings.map((warning) => `- ${warning}`))
  if (report.repair.length) lines.push("", "Repair:", ...report.repair.map((hint) => `- ${hint}`))
  return lines.join(EOL) + EOL
}
