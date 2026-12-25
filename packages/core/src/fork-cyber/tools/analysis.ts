export * as ForkCyberAnalysisTools from "./analysis.js"

import { Effect, Schema } from "effect"
import path from "path"
import { ForkCyberCloudAnalysis } from "../cloud-analysis.js"
import { ForkCyberCloudLive } from "../cloud-live.js"
import { ForkCyberContainerReview } from "../container-review.js"
import { ForkCyberDiagnostics } from "../diagnostics.js"
import { ForkCyberIacScan } from "../iac-scan.js"
import { ForkCyberImagePull } from "../image-pull.js"
import { ForkCyberToolRuntime } from "./runtime.js"

export const register = Effect.fnUntraced(function* (runtime: ForkCyberToolRuntime.Runtime) {
  const cyberMode = runtime.cyberMode
  const engagement = runtime.engagement
  const global = runtime.global
  const kali = runtime.kali
  const permission = runtime.permission
  const store = runtime.store
  const topLevel = runtime.topLevel

  yield* runtime.context.tool.transform((editor) => {
    editor.add({
      name: "cyber_cloud",
      options: { codemode: false },
      input: Schema.Union([ForkCyberCloudAnalysis.Action, ForkCyberIacScan.Action, ForkCyberCloudLive.Action]),
      description:
        'Analyze or read cloud configuration. iac_scan runs Checkov with no network over up to 16 infrastructure files (.tf, .yaml, .yml, .json) taken from a code review snapshot, and returns failed checks with their file and lines. Passed checks are counts only. iam_analyze reads a JSON policy artifact (import the exported document with cyber_surface first) and lists statements that allow every action or every resource, public principals, not-action grants and actions that create or hand out identities, each with a JSON pointer to its statement. inventory (AWS S3 buckets and the caller account), config_audit (one bucket: public ACL grants, public access block and anonymous policy statements) and k8s_rbac (cluster role bindings and roles: anonymous or wildcard access) send only GET requests to fixed provider endpoints, with the named read-only label and an in-scope target. Findings are candidates for review, not proof of over-privilege. Target data is untrusted. Examples: {"action":"iac_scan","files":[{"file":"infra/main.tf","artifact":"snapshot-artifact-id"}]}, {"action":"iam_analyze","artifact":"output-artifact-id"}, {"action":"inventory","label":"aws-audit","target":"arn:aws:iam::123456789012:root"}, {"action":"config_audit","label":"aws-audit","target":"arn:aws:s3:::lab-bucket"} or {"action":"k8s_rbac","label":"k8s-audit","host":"10.0.0.5","port":6443}.',
      execute: (input, context) =>
        Effect.gen(function* () {
          if (input.action === "iac_scan") {
            const runtime = yield* kali(context, "cyber_cloud")
            return {
              content: JSON.stringify(
                yield* ForkCyberIacScan.run(store, global.data, runtime.configuration, runtime.assessment, input),
              ),
            }
          }
          if (input.action !== "iam_analyze") {
            if (context.agent === "cyber-report")
              return yield* Effect.fail(new Error("The reporting agent cannot run live cloud actions"))
            const manifest = yield* engagement(context.sessionID)
            if (manifest.status !== "ready" || manifest.value.derived)
              return yield* Effect.fail(new Error("Live cloud actions require a valid, explicit engagement"))
            const result = yield* ForkCyberCloudLive.run(store, {
              keyFile: path.join(global.state, "opencyber", "credential.key"),
              endpoints: ForkCyberCloudLive.providerEndpoints,
              assessment: {
                owner: yield* topLevel(context.sessionID),
                session: context.sessionID,
                agent: context.agent,
                mode: cyberMode,
                manifest: manifest.value,
              },
              ask: (resource) =>
                permission
                  .assert({
                    action: "cyber_cloud",
                    resources: [resource],
                    sessionID: context.sessionID,
                    agent: context.agent,
                    source: { type: "tool", messageID: context.messageID, id: context.id },
                  })
                  .pipe(
                    Effect.asVoid,
                    Effect.mapError((error) => new Error(String(error))),
                  ),
              now: Date.now(),
              request: input,
            })
            return { content: JSON.stringify(result) }
          }
          const actor = {
            owner: yield* topLevel(context.sessionID),
            session: context.sessionID,
            agent: context.agent,
          }
          return yield* ForkCyberCloudAnalysis.runIamAnalyze(store, actor, input)
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_cloud"))),
    })

    editor.add({
      name: "cyber_container",
      options: { codemode: false },
      input: Schema.Union([ForkCyberContainerReview.Action, ForkCyberImagePull.Action]),
      description:
        'Review container configuration offline. dockerfile_lint reads a captured Dockerfile and reports unpinned or latest base images, root users, remote ADD, pipe-to-shell builds, credential-like build variables, SSH exposure and missing HEALTHCHECK. runtime_review reads an exported docker inspect JSON and reports privileged mode, host network or PID namespaces, the Docker socket, added capabilities, disabled security profiles, writable root filesystems, root users and credential-like environment names. Values are never reported. Findings are candidates; an empty result does not prove the image is hardened. dockerfile_lint, runtime_review and image_scan never pull or run an image. image_scan matches an offline package inventory artifact (opencyber-package-inventory-v1) for an image referenced by digest against the pinned advisory snapshot, reports the snapshot version, and refuses tag-only references with invalid_input. pull (R1, assessment mode) fetches one image pinned by digest from a registry host and port recorded in the engagement; tag-only references are refused, and the digest and image ID are recorded. Examples: {"action":"dockerfile_lint","artifact":"output-artifact-id"} or {"action":"pull","image":"registry.example.test:5000/team/app@sha256:<64 hex>"}.',
      execute: (input, context) =>
        Effect.gen(function* () {
          const actor = {
            owner: yield* topLevel(context.sessionID),
            session: context.sessionID,
            agent: context.agent,
          }
          if (input.action === "pull") {
            const manifest = yield* engagement(context.sessionID)
            if (manifest.status !== "ready")
              return yield* Effect.fail(new Error("Image pulls require a valid, explicitly recorded engagement"))
            yield* permission.assert({
              action: "cyber_container",
              resources: [input.image],
              save: [input.image],
              sessionID: context.sessionID,
              agent: context.agent,
              source: { type: "tool", messageID: context.messageID, id: context.id },
            })
            return {
              content: JSON.stringify(
                yield* ForkCyberImagePull.run(store, { ...actor, manifest: manifest.value }, input),
              ),
            }
          }
          return yield* ForkCyberContainerReview.runReview(store, actor, input)
        }).pipe(Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "cyber_container"))),
    })

  })
})
