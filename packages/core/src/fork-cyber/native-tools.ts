export * as ForkCyberNativeTools from "./native-tools.js"

// Reserved names of the native OpenCyber tool contract while the catalog is simplified to the eleven final tools.
// External plugin tools cannot shadow these names; collisions are rejected with a clear registration diagnostic.
export const names: ReadonlySet<string> = new Set([
  "capabilities",
  "cyber_proxy",
  "engagement",
  "evidence",
  "findings",
  "compare",
  "replay",
  "request",
  "sequence",
  "notes",
  "report",
])
