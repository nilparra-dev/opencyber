export * as ForkCyberSupplyChainTools from "./supply-chain.js"

import { Effect } from "effect"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberSupplyChain } from "../supply-chain.js"
import { ForkCyberToolRuntime } from "./runtime.js"

export const register = Effect.fnUntraced(function* (runtime: ForkCyberToolRuntime.Runtime) {
  const ctx = runtime.context
  const permission = runtime.permission
  const store = runtime.store
  const topLevel = runtime.topLevel

  yield* ctx.tool.transform((editor) => {
    editor.add({
      name: "cyber_supply_chain",
      options: { codemode: false },
      input: ForkCyberSupplyChain.Action,
      description:
        'Analyze supply-chain inputs offline (R0) with no package manager, registry request, image pull or run. osv loads an operator-pinned opencyber-osv-snapshot-v1 JSON file, verifies its SHA-256 before reading, and matches explicit ecosystem/package/version pins; it reports advisory id, aliases, severity, fixed version, EPSS and KEV when present, and refuses a missing or mismatched digest. sbom parses explicit package-lock.json and requirements*.txt files into a CycloneDX 1.6 document stored as an artifact. vex reads that SBOM artifact plus advisory or alias IDs from the same snapshot and writes minimal OpenVEX (default) or CycloneDX VEX statements with not_affected, affected, fixed or under_investigation. image matches an opencyber-package-inventory-v1 artifact against the snapshot and never pulls or runs the image. Findings and VEX states are candidates, not proof of reachability. Example: {"action":"osv","snapshot":"advisories/osv.json","sha256":"<64 lowercase hex digits>","packages":[{"ecosystem":"npm","name":"example-package","version":"1.4.2"}]} or {"action":"sbom","files":["package-lock.json","requirements.txt"]}.',
      execute: (input, context) =>
        Effect.gen(function* () {
          const actor = {
            owner: yield* topLevel(context.sessionID),
            session: context.sessionID,
            agent: context.agent,
          }
          const resources =
            input.action === "sbom"
              ? input.files
              : input.action === "osv"
                ? [input.snapshot]
                : input.action === "vex"
                  ? [input.sbom, input.snapshot]
                  : [input.artifact, input.snapshot]
          yield* permission.assert({
            action: "cyber_supply_chain",
            resources,
            save: resources,
            sessionID: context.sessionID,
            agent: context.agent,
            source: { type: "tool", messageID: context.messageID, id: context.id },
          })
          const read = (file: string) =>
            Effect.forEach(["cyber_supply_chain", "read"], (action) =>
              permission.assert({
                action,
                resources: [file],
                save: [file],
                sessionID: context.sessionID,
                agent: context.agent,
                source: { type: "tool", messageID: context.messageID, id: context.id },
              }),
            ).pipe(
              Effect.asVoid,
              Effect.mapError((error) => new Error(String(error))),
            )
          return {
            content: JSON.stringify(
              yield* ForkCyberSupplyChain.run(
                store,
                { ...actor, directory: ctx.location.directory, permission: read },
                input,
              ),
            ),
          }
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_supply_chain"))),
    })
  })
})
