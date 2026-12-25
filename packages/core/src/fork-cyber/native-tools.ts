export * as ForkCyberNativeTools from "./native-tools.js"

// Reserved names of the native OpenCyber tool contract while the catalog is simplified to the eleven final tools.
// External plugin tools cannot shadow these names; collisions are rejected with a clear registration diagnostic.
export const names: ReadonlySet<string> = new Set([
  "cyber_artifacts",
  "cyber_binary",
  "cyber_capabilities",
  "cyber_cloud",
  "cyber_code_review",
  "cyber_container",
  "cyber_database",
  "cyber_directory",
  "cyber_discover",
  "cyber_fuzz",
  "cyber_host",
  "cyber_interact",
  "cyber_local_validation",
  "cyber_proxy",
  "cyber_report",
  "cyber_services",
  "cyber_supply_chain",
  "cyber_surface",
  "engagement",
  "evidence",
  "findings",
  "http_compare",
  "http_replay",
  "http_request",
  "http_sequence",
  "kali_environment",
  "kali_run",
  "notes",
])
