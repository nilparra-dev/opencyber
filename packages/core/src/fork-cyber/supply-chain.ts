export * as ForkCyberSupplyChain from "./supply-chain.js"

import { Effect, Option, Schema } from "effect"
import { realpath } from "node:fs/promises"
import path from "node:path"
import { ForkCyberAdvisory } from "./advisory.js"
import { ForkCyberDependencyInventory } from "./dependency-inventory.js"
import { ForkCyberDiagnostics } from "./diagnostics.js"
import { ForkCyberRoles } from "./roles.js"
import { ForkCyberStore } from "./store.js"

const text = (maximum: number) => Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(maximum))
const sha256 = Schema.String.check(Schema.isPattern(/^[a-f0-9]{64}$/))
const filename = text(4096)
const digestReference = /^[^\s@]+@sha256:[a-f0-9]{64}$/
const ecosystems = ["npm", "PyPI"] as const
const maximumSnapshot = 16 * 1024 * 1024
const maximumSource = 512 * 1024
const maximumSources = 2 * 1024 * 1024
const maximumInventory = 1024 * 1024
const maximumSbom = 16 * 1024 * 1024
const maximumComponents = 50_000

const Package = Schema.Struct({
  ecosystem: text(64),
  name: text(214),
  version: text(128),
})
export type Package = typeof Package.Type

const Event = Schema.Struct({
  introduced: Schema.optional(text(128)),
  fixed: Schema.optional(text(128)),
  last_affected: Schema.optional(text(128)),
  limit: Schema.optional(text(128)),
})
const Range = Schema.Struct({
  type: Schema.Literals(["SEMVER", "ECOSYSTEM", "GIT"]),
  events: Schema.Array(Event).check(Schema.isMinLength(1), Schema.isMaxLength(1000)),
})
const Affected = Schema.Struct({
  package: Schema.Struct({ ecosystem: text(64), name: text(214) }),
  ranges: Schema.optional(Schema.Array(Range).check(Schema.isMaxLength(100))),
  versions: Schema.optional(Schema.Array(text(128)).check(Schema.isMaxLength(10000))),
})
const Severity = Schema.Struct({ type: text(32), score: text(256) })
const Kev = Schema.Struct({
  listed: Schema.optional(Schema.Boolean),
  due_date: Schema.optional(text(32)),
})
// OSV has no slot for EPSS or KEV. The snapshot carries them under database_specific, next to the operator's
// severity label, and this module passes them through only when present. Absent enrichment stays null, never zero.
const Enrichment = Schema.Struct({
  severity: Schema.optional(Schema.Literals(["critical", "high", "medium", "low", "unknown"])),
  epss: Schema.optional(Schema.Number.check(Schema.isBetween({ minimum: 0, maximum: 1 }))),
  kev: Schema.optional(Kev),
})
const Advisory = Schema.Struct({
  id: text(100),
  aliases: Schema.optional(Schema.Array(text(100)).check(Schema.isMaxLength(100))),
  summary: Schema.optional(text(500)),
  severity: Schema.optional(Schema.Array(Severity).check(Schema.isMaxLength(16))),
  affected: Schema.Array(Affected).check(Schema.isMinLength(1), Schema.isMaxLength(1000)),
  database_specific: Schema.optional(Enrichment),
})
// The snapshot is our own envelope around OSV Schema 1.6 advisory documents. The vulns key mirrors the OSV.dev
// response shape. The envelope keeps a source and version label, which a bare OSV array cannot carry.
const Snapshot = Schema.Struct({
  format: Schema.Literal("opencyber-osv-snapshot-v1"),
  schema_version: Schema.optional(text(32)),
  source: text(200),
  snapshot_version: text(100),
  vulns: Schema.Array(Advisory).check(Schema.isMaxLength(20000)),
})
export type Loaded = typeof Snapshot.Type & { sha256: string }

const Component = Schema.Struct({
  "bom-ref": text(512),
  type: Schema.optional(text(32)),
  name: text(214),
  version: Schema.optional(text(128)),
  purl: Schema.optional(text(512)),
})
const Sbom = Schema.Struct({
  bomFormat: Schema.Literal("CycloneDX"),
  specVersion: Schema.Literal("1.6"),
  components: Schema.Array(Component).check(Schema.isMaxLength(maximumComponents)),
})
const Inventory = Schema.Struct({
  format: Schema.Literal("opencyber-package-inventory-v1"),
  image: Schema.String.check(Schema.isPattern(digestReference)),
  packages: Schema.Array(Package).check(Schema.isMaxLength(10000)),
})

const pinned = { snapshot: filename, sha256 }
export const Action = Schema.Union([
  Schema.Struct({
    action: Schema.Literal("osv"),
    ...pinned,
    packages: Schema.Array(Package).check(Schema.isMinLength(1), Schema.isMaxLength(1000)),
  }),
  Schema.Struct({
    action: Schema.Literal("sbom"),
    files: Schema.Array(filename).check(Schema.isMinLength(1), Schema.isMaxLength(25)),
  }),
  Schema.Struct({
    action: Schema.Literal("vex"),
    ...pinned,
    sbom: text(256),
    ids: Schema.Array(text(100)).check(Schema.isMinLength(1), Schema.isMaxLength(200)),
    format: Schema.optional(Schema.Literals(["openvex", "cyclonedx"])),
  }),
  Schema.Struct({
    action: Schema.Literal("image"),
    ...pinned,
    artifact: text(256),
    image: Schema.optional(Schema.String.check(Schema.isMaxLength(512))),
  }),
])
export type Action = typeof Action.Type

type Store = Effect.Success<ReturnType<typeof ForkCyberStore.open>>
export type Assessment = {
  owner: string
  session: string
  agent: string
  directory: string
  permission: (file: string) => Effect.Effect<void, Error>
}
type Document = { field: string; kind: string; mediaType: string; bytes: Uint8Array }
type Capture = {
  format: "opencyber-supply-chain-v1"
  execution: string
  action: Action["action"]
  output: string
  completion_evidence: string[]
} & Record<string, unknown>

type Evaluation =
  | { state: "affected"; fixed: string | null }
  | { state: "not_affected"; fixed: string | null }
  | { state: "unevaluable"; fixed: null }
type VexState = "not_affected" | "affected" | "fixed" | "under_investigation"
type Statement = {
  advisory: typeof Advisory.Type
  reference: string
  version: string
  state: VexState
  fixed: string | null
  detail: string | null
}
export const run = Effect.fn("ForkCyberSupplyChain.run")(function* (
  store: Store,
  assessment: Assessment,
  input: Action,
) {
  if (!ForkCyberRoles.allowed(assessment.agent, "cyber_supply_chain"))
    return yield* Effect.fail(new Error(`Phase ${assessment.agent} cannot execute cyber_supply_chain`))
  if (input.action === "osv") {
    const snapshot = yield* load(assessment.directory, input.snapshot, input.sha256, assessment.permission)
    const matched = match(snapshot, input.packages)
    const page = ForkCyberAdvisory.page(matched.findings)
    return yield* captured(
      store,
      assessment,
      input,
      [
        {
          field: "results_artifact",
          kind: "supply-chain.results",
          mediaType: "application/json",
          bytes: Buffer.from(
            JSON.stringify({
              advisory: identity(snapshot),
              findings: matched.findings,
              unevaluated: matched.unevaluated,
            }),
          ),
        },
      ],
      (artifacts) => ({
        advisory: identity(snapshot),
        evaluated: matched.evaluated,
        unevaluated_count: matched.unevaluated.length,
        unevaluated: matched.unevaluated,
        finding_count: matched.findings.length,
        findings: page.items,
        next_offset: page.next_offset,
        results_artifact: artifacts.results_artifact,
        limitations: osvLimits,
      }),
    )
  }
  if (input.action === "sbom") {
    const root = yield* Effect.tryPromise({
      try: () => realpath(assessment.directory),
      catch: () => inputFailure("The project directory cannot be read."),
    })
    const files = [...new Set(input.files)]
    const sources = yield* Effect.forEach(files, (file) => readSource(root, file, maximumSource, assessment.permission))
    if (sources.reduce((total, source) => total + source.bytes.byteLength, 0) > maximumSources)
      return yield* Effect.fail(inputFailure("An SBOM input can read at most 2 MiB across its files."))
    const inventories = yield* Effect.try({
      try: () =>
        sources.map((source) => ({
          ...source,
          inventory: ForkCyberDependencyInventory.parse(source.file, source.text),
        })),
      catch: (error) => (error instanceof ForkCyberDiagnostics.Failure ? error : inputFailure(String(error))),
    })
    const document = buildSbom(inventories)
    if (document.components.length > maximumComponents)
      return yield* Effect.fail(inputFailure(`An SBOM can describe at most ${maximumComponents} components.`))
    const bytes = Buffer.from(JSON.stringify(document))
    return yield* captured(
      store,
      assessment,
      input,
      [
        {
          field: "document_artifact",
          kind: "supply-chain.sbom",
          mediaType: "application/vnd.cyclonedx+json",
          bytes,
        },
      ],
      (artifacts) => ({
        files: inventories.map((source) => ({
          file: source.file,
          sha256: source.sha256,
          packages: source.inventory.packages.length,
          unpinned: source.inventory.unpinned,
        })),
        component_count: document.components.length,
        sbom_sha256: ForkCyberStore.digest(bytes),
        media_type: "application/vnd.cyclonedx+json",
        document_artifact: artifacts.document_artifact,
        limitations: sbomLimits,
      }),
    )
  }
  if (input.action === "vex") {
    const snapshot = yield* load(assessment.directory, input.snapshot, input.sha256, assessment.permission)
    const sbom = yield* readSbom(store, assessment.owner, input.sbom)
    const ids = [...new Set(input.ids)]
    const missing = ids.filter((id) => findAdvisory(snapshot, id) === undefined)
    if (missing.length > 0)
      return yield* Effect.fail(
        inputFailure(
          `The pinned OSV snapshot does not contain ${missing.join(", ")}.`,
          "Use an advisory id or alias present in the pinned snapshot, or pin a snapshot that contains it.",
        ),
      )
    const generated = statementsFor(sbom, snapshot, ids, input.format ?? "openvex")
    const page = ForkCyberAdvisory.page(generated.statements)
    const bytes = Buffer.from(JSON.stringify(generated.document))
    return yield* captured(
      store,
      assessment,
      input,
      [
        {
          field: "document_artifact",
          kind: "supply-chain.vex",
          mediaType: generated.format === "openvex" ? "application/vnd.openvex+json" : "application/vnd.cyclonedx+json",
          bytes,
        },
      ],
      (artifacts) => ({
        sbom_artifact: input.sbom,
        vex_format: generated.format,
        advisory: identity(snapshot),
        statement_count: generated.statements.length,
        statements: page.items.map((statement) => ({
          id: statement.advisory.id,
          aliases: statement.advisory.aliases ?? [],
          product: statement.reference,
          version: statement.version,
          state: statement.state,
          fixed: statement.fixed,
        })),
        next_offset: page.next_offset,
        unmatched: generated.unmatched,
        document_artifact: artifacts.document_artifact,
        limitations: vexLimits,
      }),
    )
  }
  if (input.image !== undefined && !digestReference.test(input.image))
    return yield* Effect.fail(
      inputFailure(
        "image must be a digest reference: repository@sha256:<64 lowercase hex digits>.",
        "Resolve the tag to its digest outside this tool, then retry.",
      ),
    )
  const source = yield* store
    .readArtifact(assessment.owner, input.artifact)
    .pipe(Effect.mapError(() => inputFailure("The package inventory artifact is missing from this engagement.")))
  if (source.bytes.byteLength > maximumInventory)
    return yield* Effect.fail(inputFailure("A package inventory artifact can be at most 1 MiB."))
  const inventory = Option.getOrUndefined(
    Schema.decodeUnknownOption(Schema.fromJsonString(Inventory))(source.bytes.toString("utf8")),
  )
  if (inventory === undefined)
    return yield* Effect.fail(
      inputFailure(
        "The artifact is not an opencyber-package-inventory-v1 document.",
        "Write the inventory with its image digest and packages, capture it as an artifact, and select that artifact.",
      ),
    )
  if (input.image !== undefined && inventory.image !== input.image)
    return yield* Effect.fail(
      inputFailure(
        "The inventory describes a different image digest.",
        "Select the inventory exported for this digest, or request the digest that the inventory describes.",
      ),
    )
  const snapshot = yield* load(assessment.directory, input.snapshot, input.sha256, assessment.permission)
  const matched = match(snapshot, inventory.packages)
  const page = ForkCyberAdvisory.page(matched.findings)
  return yield* captured(
    store,
    assessment,
    input,
    [
      {
        field: "results_artifact",
        kind: "supply-chain.results",
        mediaType: "application/json",
        bytes: Buffer.from(
          JSON.stringify({
            advisory: identity(snapshot),
            image: inventory.image,
            findings: matched.findings,
            unevaluated: matched.unevaluated,
          }),
        ),
      },
    ],
    (artifacts) => ({
      image: inventory.image,
      advisory: identity(snapshot),
      inventory: {
        packages: inventory.packages.length,
        evaluated: matched.evaluated,
        unevaluated: matched.unevaluated.length,
      },
      finding_count: matched.findings.length,
      findings: page.items,
      next_offset: page.next_offset,
      results_artifact: artifacts.results_artifact,
      limitations: imageLimits,
    }),
  )
})

// The digest is checked before any record is decoded, so a swapped file never reaches the matcher.
export const load = Effect.fn("ForkCyberSupplyChain.load")(function* (
  directory: string,
  file: string,
  pinnedDigest: string,
  permission: Assessment["permission"],
) {
  const target = path.isAbsolute(file) ? file : path.resolve(directory, file)
  const resolved = yield* Effect.tryPromise({
    try: () => realpath(target),
    catch: () => inputFailure("The OSV snapshot file cannot be read. Check the path and its permissions."),
  })
  yield* permission(resolved)
  const source = Bun.file(resolved)
  const stat = yield* Effect.tryPromise({
    try: () => source.stat(),
    catch: () => inputFailure("The OSV snapshot file cannot be read. Check the path and its permissions."),
  })
  if (!stat.isFile() || stat.size > maximumSnapshot)
    return yield* Effect.fail(
      inputFailure(`An OSV snapshot must be a regular file of at most ${maximumSnapshot} bytes.`),
    )
  const bytes = yield* Effect.tryPromise({
    try: () => source.bytes(),
    catch: () => inputFailure("The OSV snapshot file cannot be read."),
  })
  const digest = ForkCyberStore.digest(bytes)
  if (digest !== pinnedDigest)
    return yield* Effect.fail(
      inputFailure(
        "The OSV snapshot does not match its pinned SHA-256 digest.",
        "Read the file again, compute its SHA-256 with the same bytes, and pin that digest.",
      ),
    )
  const snapshot = yield* Schema.decodeUnknownEffect(Schema.fromJsonString(Snapshot))(
    Buffer.from(bytes).toString("utf8"),
  ).pipe(
    Effect.mapError(() => inputFailure("The file is not a valid opencyber OSV snapshot (opencyber-osv-snapshot-v1).")),
  )
  return { ...snapshot, sha256: digest }
})

export function identity(snapshot: Loaded) {
  return {
    source: snapshot.source,
    snapshot_version: snapshot.snapshot_version,
    sha256: snapshot.sha256,
    advisories: snapshot.vulns.length,
  }
}

// Only npm and PyPI pins with a plain dotted version are evaluated. Everything else is reported, never called clean.
export function match(snapshot: Loaded, packages: readonly Package[]) {
  const unevaluated = packages.flatMap((pkg) => {
    const reason = unevaluable(pkg)
    return reason === undefined ? [] : [{ ecosystem: pkg.ecosystem, package: pkg.name, version: pkg.version, reason }]
  })
  const findings = packages.flatMap((pkg) => {
    if (unevaluable(pkg) !== undefined) return []
    const seen = new Set<string>()
    return snapshot.vulns.flatMap((advisory) =>
      advisory.affected.flatMap((affected) => {
        if (affected.package.ecosystem !== pkg.ecosystem) return []
        if (normalize(pkg.ecosystem, affected.package.name) !== normalize(pkg.ecosystem, pkg.name)) return []
        const evaluation = evaluate(affected, pkg.version)
        if (evaluation?.state !== "affected" || seen.has(advisory.id)) return []
        seen.add(advisory.id)
        return [
          {
            id: advisory.id,
            aliases: advisory.aliases ?? [],
            summary: advisory.summary ?? null,
            severity: advisory.database_specific?.severity ?? "unknown",
            cvss: advisory.severity ?? [],
            ecosystem: pkg.ecosystem,
            package: pkg.name,
            version: pkg.version,
            fixed: evaluation.fixed,
            epss: advisory.database_specific?.epss ?? null,
            kev: advisory.database_specific?.kev ?? null,
          },
        ]
      }),
    )
  })
  return { evaluated: packages.length - unevaluated.length, findings, unevaluated }
}

function unevaluable(pkg: Package) {
  if (!ecosystems.some((ecosystem) => ecosystem === pkg.ecosystem)) return "unsupported_ecosystem"
  if (ForkCyberAdvisory.compare(pkg.version, pkg.version) === undefined) return "unparsed_version"
  return undefined
}

// PyPI names compare case-insensitively with runs of "-", "_" and "." equal (PEP 503). npm names are exact.
function normalize(ecosystem: string, name: string) {
  return ecosystem === "PyPI" ? name.toLowerCase().replace(/[-_.]+/g, "-") : name
}

function evaluate(affected: typeof Affected.Type, installed: string): Evaluation | undefined {
  const explicit = affected.versions?.includes(installed) ?? false
  let unevaluableRange = false
  let fallback: Evaluation | undefined
  for (const range of affected.ranges ?? []) {
    // Git ranges are commit or tag ranges. This module has no repository, so it cannot decide them.
    if (range.type === "GIT") {
      unevaluableRange = true
      continue
    }
    const evaluation = evaluateRange(range.events, installed)
    if (evaluation === undefined) {
      unevaluableRange = true
      continue
    }
    if (evaluation.state === "affected") return evaluation
    fallback ??= evaluation
  }
  if (explicit) return { state: "affected", fixed: fallback?.fixed ?? null }
  if (fallback !== undefined) return fallback
  return unevaluableRange ? { state: "unevaluable", fixed: null } : { state: "not_affected", fixed: null }
}

// OSV events are ordered introduced/fixed pairs. The fixed version is reported even when the installed version is
// already above it, because a VEX statement needs it. Advisories with disjoint ranges report the first fixed event.
function evaluateRange(events: readonly (typeof Event.Type)[], installed: string): Evaluation | undefined {
  let affected = false
  let opened = false
  let fixed: string | null = null
  for (const event of events) {
    if (event.introduced !== undefined) {
      opened = true
      if (event.introduced === "0") affected = true
      else {
        const order = ForkCyberAdvisory.compare(installed, event.introduced)
        if (order === undefined) return undefined
        if (order >= 0) affected = true
      }
    }
    if (event.fixed !== undefined) {
      const order = ForkCyberAdvisory.compare(installed, event.fixed)
      if (order === undefined) return undefined
      if (opened && fixed === null) fixed = event.fixed
      if (order >= 0) affected = false
    }
    if (event.last_affected !== undefined) {
      const order = ForkCyberAdvisory.compare(installed, event.last_affected)
      if (order === undefined) return undefined
      if (order > 0) affected = false
    }
    if (event.limit !== undefined) {
      const order = ForkCyberAdvisory.compare(installed, event.limit)
      if (order === undefined) return undefined
      if (order >= 0) affected = false
    }
  }
  return { state: affected ? "affected" : "not_affected", fixed }
}

const priority: Record<VexState, number> = {
  not_affected: 0,
  under_investigation: 1,
  fixed: 2,
  affected: 3,
}

function statementsFor(
  sbom: typeof Sbom.Type,
  snapshot: Loaded,
  ids: readonly string[],
  format: "openvex" | "cyclonedx",
) {
  const selected = new Map<string, { priority: number; statement: Statement }>()
  const unmatched: { id: string; ecosystem: string; package: string }[] = []
  for (const id of ids) {
    const advisory = findAdvisory(snapshot, id)!
    for (const affected of advisory.affected) {
      const components = sbom.components.flatMap((component) => {
        const target = componentTarget(component)
        if (target === undefined) return []
        if (target.ecosystem !== affected.package.ecosystem) return []
        if (normalize(target.ecosystem, target.name) !== normalize(affected.package.ecosystem, affected.package.name))
          return []
        return [{ component, version: target.version }]
      })
      if (components.length === 0) {
        unmatched.push({
          id: advisory.id,
          ecosystem: affected.package.ecosystem,
          package: affected.package.name,
        })
        continue
      }
      for (const { component, version } of components) {
        const evaluation = deriveState(affected, version)
        const reference = component["bom-ref"]
        const key = `${advisory.id}|${reference}`
        const existing = selected.get(key)
        if (existing !== undefined && existing.priority >= priority[evaluation.state]) continue
        selected.set(key, {
          priority: priority[evaluation.state],
          statement: { advisory, reference, version, ...evaluation },
        })
      }
    }
  }
  const statements = [...selected.values()]
    .map((entry) => entry.statement)
    .sort((left, right) =>
      left.advisory.id < right.advisory.id
        ? -1
        : left.advisory.id > right.advisory.id
          ? 1
          : left.reference < right.reference
            ? -1
            : left.reference > right.reference
              ? 1
              : 0,
    )
  return {
    format,
    statements,
    unmatched,
    document: format === "openvex" ? openvex(statements) : cyclonedx(statements, snapshot),
  }
}

function findAdvisory(snapshot: Loaded, id: string) {
  return snapshot.vulns.find((advisory) => advisory.id === id || (advisory.aliases ?? []).some((alias) => alias === id))
}

// A VEX state comes from the pinned advisory range and the SBOM version. It does not claim that the vulnerable code is
// reachable, and not_affected only means the version is outside every declared affected range.
function deriveState(
  affected: typeof Affected.Type,
  version: string,
): { state: VexState; fixed: string | null; detail: string | null } {
  const evaluation = evaluate(affected, version)
  if (evaluation === undefined || evaluation.state === "unevaluable")
    return {
      state: "under_investigation",
      fixed: null,
      detail: `Version ${version} cannot be compared with the advisory range.`,
    }
  if (evaluation.state === "affected")
    return {
      state: "affected",
      fixed: evaluation.fixed,
      detail: `Version ${version} is inside the affected range.`,
    }
  const order = evaluation.fixed === null ? undefined : ForkCyberAdvisory.compare(version, evaluation.fixed)
  if (order !== undefined && order >= 0)
    return {
      state: "fixed",
      fixed: evaluation.fixed,
      detail: `Version ${version} is at or above the fixed version ${evaluation.fixed}.`,
    }
  return {
    state: "not_affected",
    fixed: evaluation.fixed,
    detail: `Version ${version} is outside the affected range.`,
  }
}

function openvex(statements: readonly Statement[]) {
  return {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "@id": `urn:uuid:${uuid(ForkCyberStore.digest(Buffer.from(JSON.stringify(statements))))}`,
    author: "OpenCyber cyber_supply_chain",
    timestamp: new Date().toISOString(),
    version: 1,
    statements: statements.map((statement) => ({
      vulnerability: {
        name: statement.advisory.id,
        ...((statement.advisory.aliases ?? []).length ? { aliases: statement.advisory.aliases } : {}),
      },
      products: [{ "@id": statement.reference }],
      status: statement.state,
      ...(statement.state === "not_affected" || statement.state === "under_investigation"
        ? { impact_statement: statement.detail ?? undefined }
        : {}),
      ...(statement.state === "affected" && statement.fixed !== null
        ? { action_statement: `Upgrade to ${statement.fixed} or later.` }
        : {}),
    })),
  }
}

// CycloneDX 1.6 uses its own analysis vocabulary. The OpenVEX state stays in detail, so the source decision is
// still readable after the mapping.
const cyclonedxState = {
  affected: "exploitable",
  fixed: "resolved",
  not_affected: "not_affected",
  under_investigation: "in_triage",
} as const

function cyclonedx(statements: readonly Statement[], snapshot: Loaded) {
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${uuid(ForkCyberStore.digest(Buffer.from(JSON.stringify(statements))))}`,
    version: 1,
    metadata: {
      tools: { components: [{ type: "application", name: "OpenCyber cyber_supply_chain", version: "1" }] },
    },
    vulnerabilities: statements.map((statement) => ({
      id: statement.advisory.id,
      source: { name: snapshot.source },
      analysis: {
        state: cyclonedxState[statement.state],
        detail: `VEX state: ${statement.state}. ${statement.detail ?? ""}`.trim(),
      },
      affects: [{ ref: statement.reference }],
    })),
  }
}

function componentTarget(component: typeof Component.Type) {
  if (component.purl === undefined) return undefined
  // Greedy name matching keeps scoped names such as pkg:npm/@scope/pkg@1.0.0 intact; the version is after the last @.
  const match = /^pkg:([a-z]+)\/(.+)@([^@?#]+)(?:\?[^#]*)?(?:#.*)?$/.exec(component.purl)
  if (match === null) return undefined
  const ecosystem = match[1] === "npm" ? "npm" : match[1] === "pypi" ? "PyPI" : undefined
  if (ecosystem === undefined) return undefined
  return { ecosystem, name: component.name, version: component.version ?? match[3]! }
}

function buildSbom(sources: readonly { file: string; inventory: ForkCyberDependencyInventory.Inventory }[]) {
  const components = new Map<string, { name: string; version: string; sources: Set<string> }>()
  for (const source of sources) {
    for (const pkg of source.inventory.packages) {
      const reference = purl(pkg)
      const existing = components.get(reference)
      if (existing !== undefined) {
        existing.sources.add(source.file)
        continue
      }
      components.set(reference, { name: pkg.name, version: pkg.version, sources: new Set([source.file]) })
    }
  }
  const entries = [...components.entries()].sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
  const digest = ForkCyberStore.digest(Buffer.from(entries.map(([reference]) => reference).join("\n")))
  return {
    bomFormat: "CycloneDX" as const,
    specVersion: "1.6" as const,
    serialNumber: `urn:uuid:${uuid(digest)}`,
    version: 1,
    metadata: {
      tools: { components: [{ type: "application", name: "OpenCyber cyber_supply_chain", version: "1" }] },
      component: { type: "application", name: "supply-chain-sbom", "bom-ref": `urn:opencyber:sbom:${digest}` },
    },
    components: entries.map(([reference, component]) => ({
      type: "library",
      "bom-ref": reference,
      name: component.name,
      version: component.version,
      purl: reference,
      properties: [...component.sources]
        .sort((left, right) => (left < right ? -1 : left > right ? 1 : 0))
        .map((file) => ({ name: "opencyber:source", value: file })),
    })),
  }
}

function purl(pkg: Package) {
  if (pkg.ecosystem === "npm") return `pkg:npm/${npmName(pkg.name)}@${encodeURIComponent(pkg.version)}`
  if (pkg.ecosystem === "PyPI") return `pkg:pypi/${pypiName(pkg.name)}@${encodeURIComponent(pkg.version)}`
  return `pkg:generic/${encodeURIComponent(pkg.name)}@${encodeURIComponent(pkg.version)}`
}

function npmName(name: string) {
  return name
    .split("/")
    .map((part, index) => (index === 0 && part.startsWith("@") ? `%40${part.slice(1)}` : encodeURIComponent(part)))
    .join("/")
}

function pypiName(name: string) {
  return encodeURIComponent(name.toLowerCase().replace(/[-_.]+/g, "-"))
}

function uuid(hex: string) {
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`
}

const readSource = Effect.fn(function* (
  root: string,
  file: string,
  maximum: number,
  permission: Assessment["permission"],
) {
  if (path.isAbsolute(file) || /[\\:]|^[\/]|[?#\x00]/.test(file))
    return yield* Effect.fail(
      inputFailure("Use a project-relative file path with forward slashes, without URI query or fragment."),
    )
  const target = yield* Effect.tryPromise({
    try: () => realpath(path.resolve(root, file)),
    catch: () => inputFailure(`${file} cannot be read.`),
  })
  const relative = path.relative(root, target)
  if (!relative || relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative))
    return yield* Effect.fail(inputFailure("The SBOM input is outside this project."))
  yield* permission(target)
  const source = Bun.file(target)
  const stat = yield* Effect.tryPromise({
    try: () => source.stat(),
    catch: () => inputFailure(`${file} cannot be read.`),
  })
  if (!stat.isFile() || stat.size > maximum)
    return yield* Effect.fail(inputFailure(`${file} is not a regular file or exceeds ${maximum} bytes.`))
  const bytes = yield* Effect.tryPromise({
    try: () => source.bytes(),
    catch: () => inputFailure(`${file} cannot be read.`),
  })
  const text = yield* Effect.try({
    try: () => new TextDecoder("utf-8", { fatal: true }).decode(bytes),
    catch: () => inputFailure(`${file} must be UTF-8 text.`),
  })
  if (text.includes("\0")) return yield* Effect.fail(inputFailure(`${file} must be UTF-8 text, not binary content.`))
  return { file, bytes, text, sha256: ForkCyberStore.digest(bytes) }
})

const readSbom = Effect.fn(function* (store: Store, owner: string, id: string) {
  const source = yield* store
    .readArtifact(owner, id)
    .pipe(Effect.mapError(() => inputFailure("The SBOM artifact is missing from this engagement.")))
  if (source.bytes.byteLength > maximumSbom)
    return yield* Effect.fail(inputFailure("An SBOM artifact can be at most 16 MiB."))
  const sbom = Option.getOrUndefined(
    Schema.decodeUnknownOption(Schema.fromJsonString(Sbom))(source.bytes.toString("utf8")),
  )
  if (sbom === undefined)
    return yield* Effect.fail(
      inputFailure(
        "The artifact is not a CycloneDX 1.6 SBOM with named components.",
        "Run the sbom action first and pass its document_artifact.",
      ),
    )
  return sbom
})

const capture = Effect.fn(function* (
  store: Store,
  assessment: Assessment,
  input: Action,
  documents: readonly Document[],
) {
  const execution = crypto.randomUUID()
  yield* store.start({
    owner: assessment.owner,
    session: assessment.session,
    agent: assessment.agent,
    id: execution,
    tool: "cyber_supply_chain",
    input,
    provenance: { module: "supply-chain-v1", operation_class: "analysis", network: "none" },
  })
  const artifactIDs = yield* Effect.forEach(documents, (document) =>
    store
      .artifact(assessment.owner, execution, document.kind, document.bytes, document.mediaType)
      .pipe(Effect.map((rows) => rows[0]!.id)),
  )
  return {
    execution,
    artifacts: Object.fromEntries(
      documents.map((document, index) => [document.field, artifactIDs[index]!]),
    ) as Readonly<Record<string, string>>,
  }
})

const captured = Effect.fn(function* (
  store: Store,
  assessment: Assessment,
  input: Action,
  documents: readonly Document[],
  body: (artifacts: Readonly<Record<string, string>>) => Record<string, unknown>,
) {
  const started = yield* capture(store, assessment, input, documents)
  const result = yield* Effect.gen(function* () {
    const output = {
      format: "opencyber-supply-chain-v1" as const,
      execution: started.execution,
      action: input.action,
      ...body(started.artifacts),
    }
    const finished = yield* store.finish(assessment.owner, started.execution, "completed", output)
    return {
      ...output,
      output: finished[0]!.id,
      completion_evidence: [finished[0]!.id],
    }
  }).pipe(Effect.result)
  if (result._tag === "Success") return result.success as Capture
  yield* store.finish(assessment.owner, started.execution, "error", { message: String(result.failure) })
  return yield* Effect.fail(result.failure)
})

const osvLimits = [
  "Matching uses only the pinned snapshot named in advisory. The snapshot's completeness and freshness are the operator's responsibility.",
  "Only npm and PyPI package names with plain dotted versions are evaluated. Unsupported ecosystems and unparsable versions are unevaluated, not clean.",
  "A match means the pinned version falls in a declared affected range. It does not prove the vulnerable code path is reachable or exploitable.",
]
const sbomLimits = [
  "Only explicit package-lock.json (npm lockfile version 2 or 3) and requirements*.txt files are read. No package manager, registry or project code runs.",
  "Only exact pins become components. Requirement lines without == and option lines are counted as unpinned, not resolved.",
  "The CycloneDX document names declared components only. It is not a build graph, does not resolve transitive dependencies, and does not prove the SBOM is complete.",
]
const vexLimits = [
  "VEX states come from the pinned OSV ranges and the SBOM versions. They do not prove reachability, exploitability or that a fix is deployed.",
  "not_affected means the version is outside every declared affected range, not that the vulnerable code was reviewed.",
  "Git ranges and versions that are not plain dotted versions produce under_investigation. Advisories with disjoint ranges report the first fixed event.",
  "CycloneDX VEX maps affected to exploitable, fixed to resolved, not_affected to not_affected and under_investigation to in_triage; the OpenVEX state stays in analysis.detail.",
]
const imageLimits = [
  "The inventory is an offline export captured as an artifact. The tool never pulls, runs, mounts or inspects the image.",
  "The export's declared digest is trusted. Verifying it requires pulling the image, which this tool does not do.",
  "Only npm and PyPI packages with plain dotted versions are evaluated. Other ecosystems and unparsable versions are unevaluated, not clean.",
  "Matches use the pinned snapshot only. An empty result does not prove that the image is free of known vulnerabilities.",
]

function inputFailure(message: string, recovery?: string) {
  return new ForkCyberDiagnostics.Failure({
    category: "input",
    operation: "cyber_supply_chain",
    message,
    target_started: false,
    effects: "not_started",
    recovery,
  })
}
