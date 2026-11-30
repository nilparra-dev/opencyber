import { EOL } from "node:os"
import type { ForkCyberRuntimeInstall } from "../../../core/src/fork-cyber/runtime-install"
import type { ForkCyberRuntimeConfig } from "../../../core/src/fork-cyber/runtime-config"

export function installText(result: ForkCyberRuntimeInstall.InstallResult) {
  return (
    [
      result.changed
        ? `Installed and verified ${result.reference}`
        : `Runtime already installed: ${result.reference}`,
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
    `Docker:  ${report.docker.status}`,
    `Image:   ${report.image.status}${report.image.actual ? ` (${report.image.actual})` : ""}`,
    `Digest:  ${report.digest.status}${report.digest.digest ? ` (${report.digest.digest})` : ""}`,
    `Signature: ${report.signature.status}`,
    `Network: ${report.network.status}${report.network.name ? ` (${report.network.name})` : ""}`,
    `Ready:   ${report.ready ? "yes" : "no"}`,
    `OK:      ${report.ok ? "yes" : "no"}`,
  ]
  if (report.warnings.length) lines.push("", "Warnings:", ...report.warnings.map((warning) => `- ${warning}`))
  if (report.repair.length) lines.push("", "Repair:", ...report.repair.map((hint) => `- ${hint}`))
  return lines.join(EOL) + EOL
}
