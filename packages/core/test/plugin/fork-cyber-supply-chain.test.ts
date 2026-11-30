import { expect, test } from "bun:test"
import { Effect, Schema } from "effect"
import path from "node:path"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { ForkCyberSupplyChain } from "@opencode/core/fork-cyber/supply-chain"
import { tmpdirScoped } from "../fixture/tmpdir"

// Every fixture below is synthetic and exists only for this test. OCFX names, advisory ids and image digests do
// not describe real software.
const osvText = JSON.stringify(
  {
    format: "opencyber-osv-snapshot-v1",
    schema_version: "1.6.0",
    source: "opencyber-test-fixture",
    snapshot_version: "osv-test-fixture-1",
    vulns: [
      {
        schema_version: "1.6.0",
        id: "OCFX-OSV-0001",
        aliases: ["CVE-2026-0001"],
        summary: "Synthetic fixture: the parser accepts unbounded input before 1.4.3. Not a real advisory.",
        severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
        affected: [
          {
            package: { ecosystem: "npm", name: "ocfx-parser" },
            ranges: [{ type: "SEMVER", events: [{ introduced: "1.0.0" }, { fixed: "1.4.3" }] }],
          },
        ],
        database_specific: {
          severity: "high",
          epss: 0.91,
          kev: { listed: true, due_date: "2026-01-15" },
        },
      },
      {
        schema_version: "1.6.0",
        id: "OCFX-OSV-0002",
        aliases: [],
        summary: "Synthetic fixture: the client skips certificate checks before 0.9.1. Not a real advisory.",
        affected: [
          {
            package: { ecosystem: "PyPI", name: "ocfx-py" },
            ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "0.9.1" }] }],
          },
        ],
        database_specific: { severity: "medium" },
      },
    ],
  },
  null,
  2,
)
const lockfile = JSON.stringify(
  {
    lockfileVersion: 3,
    packages: {
      "": { name: "ocfx-synthetic-app", version: "0.0.0" },
      "node_modules/ocfx-parser": { version: "1.4.2" },
      "node_modules/ocfx-tool": { version: "2.0.0" },
    },
  },
  null,
  2,
)
const requirements = [
  "# Synthetic fixture for this test only. Not real software.",
  "ocfx-py==0.9.0",
  "ocfx-unpinned>=1.0.0",
  "",
].join("\n")
const vexLockfile = JSON.stringify(
  {
    lockfileVersion: 3,
    packages: {
      "node_modules/ocfx-parser": { version: "1.4.2" },
      "node_modules/alpha/node_modules/ocfx-parser": { version: "0.9.0" },
      "node_modules/beta/node_modules/ocfx-parser": { version: "1.4.2rc1" },
      "node_modules/gamma/node_modules/ocfx-parser": { version: "1.4.3" },
    },
  },
  null,
  2,
)
const image = `registry.example.test/ocfx-app@sha256:${"1".repeat(64)}`
const fixedImage = `registry.example.test/ocfx-app@sha256:${"2".repeat(64)}`
const inventoryText = JSON.stringify(
  {
    format: "opencyber-package-inventory-v1",
    image,
    packages: [
      { ecosystem: "npm", name: "ocfx-parser", version: "1.4.2" },
      { ecosystem: "PyPI", name: "ocfx_py", version: "0.9.0" },
      { ecosystem: "Debian", name: "ocfx-os", version: "1.0.0" },
    ],
  },
  null,
  2,
)
const snapshotDigest = ForkCyberStore.digest(Buffer.from(osvText))
const assessment = (directory: string, agent = "build") => ({
  owner: "owner",
  session: "session",
  agent,
  directory,
  permission: () => Effect.void,
})

type Finding = {
  id: string
  aliases: string[]
  severity: string
  fixed: string | null
  epss: number | null
  kev: { listed?: boolean; due_date?: string } | null
  package: string
  version: string
}
type Statement = {
  id: string
  product: string
  version: string
  state: string
  fixed: string | null
}

const laboratory = (files: Record<string, string>) =>
  Effect.gen(function* () {
    const tmp = yield* tmpdirScoped()
    const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
    yield* Effect.forEach(Object.entries(files), ([file, text]) =>
      Effect.promise(() => Bun.write(path.join(tmp.path, file), text)),
    )
    return { store, directory: tmp.path }
  })

// Captures an artifact the same way an operator would: an execution with stored JSON bytes.
const captureArtifact = (store: Effect.Success<ReturnType<typeof ForkCyberStore.open>>, text: string) =>
  Effect.gen(function* () {
    const execution = crypto.randomUUID()
    yield* store.start({
      owner: "owner",
      session: "session",
      agent: "build",
      id: execution,
      tool: "fixture",
      input: {},
    })
    const artifact = yield* store.artifact(
      "owner",
      execution,
      "fixture.inventory",
      Buffer.from(text),
      "application/json",
    )
    yield* store.finish("owner", execution, "completed", {})
    return artifact[0]!.id
  })

test("osv matches a vulnerable npm pin with severity, fixed, EPSS and KEV", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const env = yield* laboratory({ "osv-snapshot.json": osvText })
        const result = yield* ForkCyberSupplyChain.run(env.store, assessment(env.directory), {
          action: "osv",
          snapshot: "osv-snapshot.json",
          sha256: snapshotDigest,
          packages: [{ ecosystem: "npm", name: "ocfx-parser", version: "1.4.2" }],
        })
        expect(result).toMatchObject({
          action: "osv",
          advisory: {
            source: "opencyber-test-fixture",
            snapshot_version: "osv-test-fixture-1",
            sha256: snapshotDigest,
            advisories: 2,
          },
          evaluated: 1,
          unevaluated_count: 0,
          finding_count: 1,
          next_offset: null,
        })
        expect(
          (result.findings as Finding[]).map((finding) => [
            finding.id,
            finding.aliases,
            finding.severity,
            finding.fixed,
            finding.epss,
            finding.kev,
          ]),
        ).toEqual([
          ["OCFX-OSV-0001", ["CVE-2026-0001"], "high", "1.4.3", 0.91, { listed: true, due_date: "2026-01-15" }],
        ])
        const artifact = yield* env.store.readArtifact("owner", result.results_artifact as string)
        expect(JSON.parse(artifact.bytes.toString("utf8")).findings).toHaveLength(1)
        const execution = (yield* env.store.executions("owner")).find((row) => row.id === result.execution)
        expect(execution).toMatchObject({ tool: "cyber_supply_chain", status: "completed" })
      }),
    ),
  )
})

test("osv reports nothing for a fixed npm pin", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const env = yield* laboratory({ "osv-snapshot.json": osvText })
        const result = yield* ForkCyberSupplyChain.run(env.store, assessment(env.directory), {
          action: "osv",
          snapshot: "osv-snapshot.json",
          sha256: snapshotDigest,
          packages: [{ ecosystem: "npm", name: "ocfx-parser", version: "1.4.3" }],
        })
        expect(result).toMatchObject({ evaluated: 1, finding_count: 0, findings: [], unevaluated_count: 0 })
      }),
    ),
  )
})

test("osv refuses a digest mismatch and records no execution", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const env = yield* laboratory({ "osv-snapshot.json": osvText })
        const result = yield* ForkCyberSupplyChain.run(env.store, assessment(env.directory), {
          action: "osv",
          snapshot: "osv-snapshot.json",
          sha256: "0".repeat(64),
          packages: [{ ecosystem: "npm", name: "ocfx-parser", version: "1.4.2" }],
        }).pipe(Effect.result)
        expect(result).toMatchObject({
          _tag: "Failure",
          failure: { diagnostic: { category: "invalid_input", kind: "input", operation: "cyber_supply_chain" } },
        })
        expect(yield* env.store.executions("owner")).toHaveLength(0)
      }),
    ),
  )
})

test("osv reports a missing package as evaluated without findings, not as unevaluated", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const env = yield* laboratory({ "osv-snapshot.json": osvText })
        const result = yield* ForkCyberSupplyChain.run(env.store, assessment(env.directory), {
          action: "osv",
          snapshot: "osv-snapshot.json",
          sha256: snapshotDigest,
          packages: [{ ecosystem: "npm", name: "ocfx-not-listed", version: "1.0.0" }],
        })
        expect(result).toMatchObject({
          evaluated: 1,
          finding_count: 0,
          findings: [],
          unevaluated_count: 0,
          unevaluated: [],
        })
      }),
    ),
  )
})

test("sbom parses an npm lockfile and a requirements file into CycloneDX 1.6", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const env = yield* laboratory({ "package-lock.json": lockfile, "requirements.txt": requirements })
        const result = yield* ForkCyberSupplyChain.run(env.store, assessment(env.directory), {
          action: "sbom",
          files: ["package-lock.json", "requirements.txt"],
        })
        expect(result).toMatchObject({
          action: "sbom",
          component_count: 3,
          media_type: "application/vnd.cyclonedx+json",
          files: [
            { file: "package-lock.json", packages: 2, unpinned: 0 },
            { file: "requirements.txt", packages: 1, unpinned: 1 },
          ],
        })
        const artifact = yield* env.store.readArtifact("owner", result.document_artifact as string)
        expect(artifact.media_type).toBe("application/vnd.cyclonedx+json")
        const sbom = JSON.parse(artifact.bytes.toString("utf8")) as {
          bomFormat: string
          specVersion: string
          serialNumber: string
          version: number
          components: { "bom-ref": string; name: string; version: string; purl: string; properties: unknown[] }[]
        }
        expect(sbom).toMatchObject({ bomFormat: "CycloneDX", specVersion: "1.6", version: 1 })
        expect(sbom.serialNumber).toMatch(/^urn:uuid:[0-9a-f-]{36}$/)
        expect(sbom.components.map((component) => [component["bom-ref"], component.name, component.version])).toEqual([
          ["pkg:npm/ocfx-parser@1.4.2", "ocfx-parser", "1.4.2"],
          ["pkg:npm/ocfx-tool@2.0.0", "ocfx-tool", "2.0.0"],
          ["pkg:pypi/ocfx-py@0.9.0", "ocfx-py", "0.9.0"],
        ])
        expect(sbom.components[0]!.properties).toEqual([{ name: "opencyber:source", value: "package-lock.json" }])
      }),
    ),
  )
})

test("vex writes OpenVEX statements with not_affected, affected, fixed and under_investigation", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const env = yield* laboratory({ "osv-snapshot.json": osvText, "package-lock.json": vexLockfile })
        const sbom = yield* ForkCyberSupplyChain.run(env.store, assessment(env.directory), {
          action: "sbom",
          files: ["package-lock.json"],
        })
        const result = yield* ForkCyberSupplyChain.run(env.store, assessment(env.directory), {
          action: "vex",
          snapshot: "osv-snapshot.json",
          sha256: snapshotDigest,
          sbom: sbom.document_artifact as string,
          ids: ["CVE-2026-0001"],
        })
        expect(result).toMatchObject({
          action: "vex",
          vex_format: "openvex",
          statement_count: 4,
          next_offset: null,
        })
        const states = Object.fromEntries(
          (result.statements as Statement[]).map((statement) => [statement.version, statement.state]),
        )
        expect(states).toEqual({
          "0.9.0": "not_affected",
          "1.4.2": "affected",
          "1.4.2rc1": "under_investigation",
          "1.4.3": "fixed",
        })
        const artifact = yield* env.store.readArtifact("owner", result.document_artifact as string)
        const vex = JSON.parse(artifact.bytes.toString("utf8")) as {
          "@context": string
          version: number
          statements: { vulnerability: { name: string }; products: { "@id": string }[]; status: string }[]
        }
        expect(vex).toMatchObject({ "@context": "https://openvex.dev/ns/v0.2.0", version: 1 })
        expect(vex.statements).toHaveLength(4)
        expect(vex.statements.map((statement) => statement.status).sort()).toEqual([
          "affected",
          "fixed",
          "not_affected",
          "under_investigation",
        ])
        expect(vex.statements.every((statement) => statement.vulnerability.name === "OCFX-OSV-0001")).toBe(true)
        expect(vex.statements.find((statement) => statement.status === "affected")?.products).toEqual([
          { "@id": "pkg:npm/ocfx-parser@1.4.2" },
        ])
      }),
    ),
  )
})

test("vex maps the same states to CycloneDX analysis states", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const env = yield* laboratory({ "osv-snapshot.json": osvText, "package-lock.json": vexLockfile })
        const sbom = yield* ForkCyberSupplyChain.run(env.store, assessment(env.directory), {
          action: "sbom",
          files: ["package-lock.json"],
        })
        const result = yield* ForkCyberSupplyChain.run(env.store, assessment(env.directory), {
          action: "vex",
          format: "cyclonedx",
          snapshot: "osv-snapshot.json",
          sha256: snapshotDigest,
          sbom: sbom.document_artifact as string,
          ids: ["OCFX-OSV-0001"],
        })
        const artifact = yield* env.store.readArtifact("owner", result.document_artifact as string)
        const vex = JSON.parse(artifact.bytes.toString("utf8")) as {
          bomFormat: string
          specVersion: string
          vulnerabilities: { id: string; analysis: { state: string }; affects: { ref: string }[] }[]
        }
        expect(vex).toMatchObject({ bomFormat: "CycloneDX", specVersion: "1.6" })
        expect(vex.vulnerabilities.map((vulnerability) => vulnerability.analysis.state)).toEqual([
          "not_affected",
          "exploitable",
          "in_triage",
          "resolved",
        ])
      }),
    ),
  )
})

test("image matches an offline inventory against the pinned snapshot and never pulls the image", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const env = yield* laboratory({ "osv-snapshot.json": osvText })
        const artifact = yield* captureArtifact(env.store, inventoryText)
        const result = yield* ForkCyberSupplyChain.run(env.store, assessment(env.directory), {
          action: "image",
          snapshot: "osv-snapshot.json",
          sha256: snapshotDigest,
          artifact,
          image,
        })
        expect(result).toMatchObject({
          action: "image",
          image,
          inventory: { packages: 3, evaluated: 2, unevaluated: 1 },
          finding_count: 2,
          next_offset: null,
        })
        expect((result.findings as Finding[]).map((finding) => [finding.id, finding.package])).toEqual([
          ["OCFX-OSV-0001", "ocfx-parser"],
          ["OCFX-OSV-0002", "ocfx_py"],
        ])
      }),
    ),
  )
})

test("image refuses a tag-only reference, a different digest and a non-inventory artifact", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const env = yield* laboratory({ "osv-snapshot.json": osvText, "package-lock.json": lockfile })
        const inventory = yield* captureArtifact(env.store, inventoryText)
        const lock = yield* captureArtifact(env.store, lockfile)
        const tag = yield* ForkCyberSupplyChain.run(env.store, assessment(env.directory), {
          action: "image",
          snapshot: "osv-snapshot.json",
          sha256: snapshotDigest,
          artifact: inventory,
          image: "registry.example.test/ocfx-app:1.4.2",
        }).pipe(Effect.result)
        expect(tag).toMatchObject({ _tag: "Failure", failure: { diagnostic: { category: "invalid_input" } } })
        const mismatch = yield* ForkCyberSupplyChain.run(env.store, assessment(env.directory), {
          action: "image",
          snapshot: "osv-snapshot.json",
          sha256: snapshotDigest,
          artifact: inventory,
          image: fixedImage,
        }).pipe(Effect.result)
        expect(mismatch).toMatchObject({ _tag: "Failure", failure: { diagnostic: { category: "invalid_input" } } })
        const notInventory = yield* ForkCyberSupplyChain.run(env.store, assessment(env.directory), {
          action: "image",
          snapshot: "osv-snapshot.json",
          sha256: snapshotDigest,
          artifact: lock,
        }).pipe(Effect.result)
        expect(notInventory).toMatchObject({
          _tag: "Failure",
          failure: { diagnostic: { category: "invalid_input" } },
        })
      }),
    ),
  )
})

test("the action discriminator accepts the four actions and rejects unknown or incomplete inputs", () => {
  const digest = "a".repeat(64)
  const packages = [{ ecosystem: "npm", name: "ocfx-parser", version: "1.4.2" }]
  expect(
    Schema.is(ForkCyberSupplyChain.Action)({
      action: "osv",
      snapshot: "osv.json",
      sha256: digest,
      packages,
    }),
  ).toBe(true)
  expect(Schema.is(ForkCyberSupplyChain.Action)({ action: "sbom", files: ["package-lock.json"] })).toBe(true)
  expect(
    Schema.is(ForkCyberSupplyChain.Action)({
      action: "vex",
      snapshot: "osv.json",
      sha256: digest,
      sbom: "artifact-id",
      ids: ["OCFX-OSV-0001"],
    }),
  ).toBe(true)
  expect(
    Schema.is(ForkCyberSupplyChain.Action)({
      action: "image",
      snapshot: "osv.json",
      sha256: digest,
      artifact: "artifact-id",
    }),
  ).toBe(true)
  expect(Schema.is(ForkCyberSupplyChain.Action)({ action: "osv", snapshot: "osv.json", packages })).toBe(false)
  expect(Schema.is(ForkCyberSupplyChain.Action)({ action: "scan", snapshot: "osv.json", sha256: digest })).toBe(false)
  expect(
    Schema.is(ForkCyberSupplyChain.Action)({
      action: "vex",
      snapshot: "osv.json",
      sha256: digest,
      sbom: "artifact-id",
      ids: [],
    }),
  ).toBe(false)
})

test("a phase outside the role table is denied before any snapshot read or execution", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const env = yield* laboratory({ "osv-snapshot.json": osvText })
        const result = yield* ForkCyberSupplyChain.run(env.store, assessment(env.directory, "cyber-postex"), {
          action: "osv",
          snapshot: "osv-snapshot.json",
          sha256: snapshotDigest,
          packages: [{ ecosystem: "npm", name: "ocfx-parser", version: "1.4.2" }],
        }).pipe(Effect.result)
        expect(result).toMatchObject({
          _tag: "Failure",
          failure: { message: "Phase cyber-postex cannot execute cyber_supply_chain" },
        })
        expect(yield* env.store.executions("owner")).toHaveLength(0)
      }),
    ),
  )
})

test("the supply chain modules contain no network client API", async () => {
  const sources = await Promise.all(
    ["supply-chain.ts", "tools/supply-chain.ts"].map((file) =>
      Bun.file(path.resolve(import.meta.dir, "../../src/fork-cyber", file)).text(),
    ),
  )
  for (const source of sources)
    expect(source).not.toMatch(/\bfetch\(|node:(net|http|https|dns|tls|dgram)\b|Bun\.(connect|listen)|WebSocket/)
})
