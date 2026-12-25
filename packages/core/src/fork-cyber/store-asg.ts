export * as ForkCyberStoreAsg from "./store-asg.js"

import { Effect, Option, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { ForkCyberAsg } from "./asg.js"
import { ForkCyberPagination } from "./pagination.js"

type AssetRow = {
  id: string
  owner: string
  kind: string
  locator: string
  label: string
  provenance: string
  confidence: string
  first_seen: number
  last_seen: number
  attributes: string
}
type InputRow = {
  id: string
  owner: string
  asset: string
  location: string
  name: string
  type: string
  constraints: string
  required: number
  auth: string
  ownership: string
  sink: string
  canonicalization: string
  provenance: string
  confidence: string
  first_seen: number
  last_seen: number
}
type EdgeRow = {
  owner: string
  from_asset: string
  to_asset: string
  kind: string
  provenance: string
  confidence: string
}
type EdgeJoinRow = EdgeRow & { other_kind: string; other_locator: string; other_label: string }
type GapRow = {
  seq: number
  owner: string
  source: string
  asset: string | null
  reason: string
  blocker: string
  next_action: string
  created_at: number
}
type IngestRow = {
  seq: number
  owner: string
  execution: string
  source: string
  artifact: string | null
  sha256: string
  bytes: number
  counts: string
  created_at: number
}

export type Asset = {
  id: string
  owner: string
  kind: ForkCyberAsg.NodeKind
  locator: string
  label: string
  provenance: ForkCyberAsg.Provenance
  confidence: ForkCyberAsg.Confidence
  first_seen: number
  last_seen: number
  attributes: Record<string, unknown>
}
export type SurfaceInput = {
  id: string
  owner: string
  asset: string
  location: ForkCyberAsg.InputLocation
  name: string
  type: string
  constraints: Record<string, unknown>
  required: boolean
  auth: string
  ownership: string
  sink: string
  canonicalization: string
  provenance: ForkCyberAsg.Provenance
  confidence: ForkCyberAsg.Confidence
  first_seen: number
  last_seen: number
}
export type SurfaceEdge = {
  direction: "outgoing" | "incoming"
  kind: ForkCyberAsg.EdgeKind
  asset: { id: string; kind: ForkCyberAsg.NodeKind; locator: string; label: string }
  provenance: ForkCyberAsg.Provenance
  confidence: ForkCyberAsg.Confidence
}
export type SurfaceGap = {
  seq: number
  owner: string
  source: ForkCyberAsg.Source
  asset: string | null
  reason: ForkCyberAsg.GapReason
  blocker: string
  next_action: string
  created_at: number
}
export type SurfaceIngest = {
  seq: number
  owner: string
  execution: string
  source: ForkCyberAsg.Source
  artifact: string | null
  sha256: string
  bytes: number
  counts: Record<string, unknown>
  created_at: number
}
export type IngestCounts = {
  assets: number
  inputs: number
  edges: number
  gaps: number
  new_gaps: number
  created: number
  merged: number
}
export type IngestInput = {
  owner: string
  execution: string
  source: ForkCyberAsg.Source
  artifact: string | null
  sha256: string
  bytes: number
  graph: ForkCyberAsg.Graph
}

const JsonObject = Schema.Record(Schema.String, Schema.Unknown)
const decodeJson = Schema.decodeUnknownOption(Schema.fromJsonString(JsonObject))

function jsonObject(text: string) {
  return Option.getOrElse(decodeJson(text), () => ({}))
}

function sourceList(value: unknown) {
  return Array.isArray(value) ? value.filter((item) => Schema.is(ForkCyberAsg.Provenance)(item)) : []
}

function mergedSources(existing: Record<string, unknown>, current: string, incoming: ForkCyberAsg.Provenance) {
  const sources = new Set([
    ...sourceList(existing.sources),
    ...(Schema.is(ForkCyberAsg.Provenance)(current) ? [current] : []),
    incoming,
  ])
  return [...sources].sort(
    (left, right) => ForkCyberAsg.provenanceRank(right) - ForkCyberAsg.provenanceRank(left) || left.localeCompare(right),
  )
}

function mergedAuth(current: string, incoming: string) {
  const values = new Set(
    [...current.split(","), ...incoming.split(",")].map((value) => value.trim()).filter((value) => value.length > 0),
  )
  if (values.size > 1) values.delete("anonymous")
  return [...values].sort().join(",")
}

function assetFrom(row: AssetRow): Asset {
  return {
    id: row.id,
    owner: row.owner,
    kind: row.kind as ForkCyberAsg.NodeKind,
    locator: row.locator,
    label: row.label,
    provenance: row.provenance as ForkCyberAsg.Provenance,
    confidence: row.confidence as ForkCyberAsg.Confidence,
    first_seen: row.first_seen,
    last_seen: row.last_seen,
    attributes: jsonObject(row.attributes),
  }
}

function inputFrom(row: InputRow): SurfaceInput {
  return {
    id: row.id,
    owner: row.owner,
    asset: row.asset,
    location: row.location as ForkCyberAsg.InputLocation,
    name: row.name,
    type: row.type,
    constraints: jsonObject(row.constraints),
    required: row.required === 1,
    auth: row.auth,
    ownership: row.ownership,
    sink: row.sink,
    canonicalization: row.canonicalization,
    provenance: row.provenance as ForkCyberAsg.Provenance,
    confidence: row.confidence as ForkCyberAsg.Confidence,
    first_seen: row.first_seen,
    last_seen: row.last_seen,
  }
}

function gapFrom(row: GapRow): SurfaceGap {
  return {
    seq: row.seq,
    owner: row.owner,
    source: row.source as ForkCyberAsg.Source,
    asset: row.asset,
    reason: row.reason as ForkCyberAsg.GapReason,
    blocker: row.blocker,
    next_action: row.next_action,
    created_at: row.created_at,
  }
}

export function make(
  sql: SqlClient.SqlClient,
  dependencies: { obligations: (owner: string) => Effect.Effect<unknown, unknown> },
) {
  const upsertAsset = Effect.fnUntraced(function* (
    owner: string,
    draft: ForkCyberAsg.AssetDraft,
    timestamp: number,
  ) {
    const id = ForkCyberAsg.assetID(owner, draft.kind, draft.locator)
    const existing = yield* sql<AssetRow>`SELECT * FROM surface_asset WHERE owner = ${owner} AND id = ${id}`
    if (!existing[0]) {
      yield* sql`INSERT INTO surface_asset VALUES (${id}, ${owner}, ${draft.kind}, ${draft.locator},
        ${draft.label}, ${draft.provenance}, ${draft.confidence}, ${timestamp}, ${timestamp},
        ${JSON.stringify({ ...draft.attributes, sources: [draft.provenance] })})`
      return "created" as const
    }
    const current = existing[0]
    const attributes = jsonObject(current.attributes)
    yield* sql`UPDATE surface_asset SET label = ${current.label || draft.label},
      provenance = ${ForkCyberAsg.strongerProvenance(
        current.provenance as ForkCyberAsg.Provenance,
        draft.provenance,
      )},
      confidence = ${ForkCyberAsg.strongerConfidence(
        current.confidence as ForkCyberAsg.Confidence,
        draft.confidence,
      )},
      last_seen = ${timestamp},
      attributes = ${JSON.stringify({
        ...draft.attributes,
        ...attributes,
        sources: mergedSources(attributes, current.provenance, draft.provenance),
      })}
      WHERE owner = ${owner} AND id = ${id}`
    return "merged" as const
  })

  const upsertInput = Effect.fnUntraced(function* (
    owner: string,
    draft: ForkCyberAsg.InputDraft,
    timestamp: number,
  ) {
    const asset = ForkCyberAsg.assetID(owner, draft.asset.kind, draft.asset.locator)
    const id = ForkCyberAsg.inputID(owner, asset, draft.location, draft.name)
    const existing = yield* sql<InputRow>`SELECT * FROM surface_input WHERE owner = ${owner} AND id = ${id}`
    if (!existing[0]) {
      yield* sql`INSERT INTO surface_input VALUES (${id}, ${owner}, ${asset}, ${draft.location}, ${draft.name},
        ${draft.type}, ${JSON.stringify(draft.constraints)}, ${draft.required ? 1 : 0}, ${draft.auth},
        ${draft.ownership}, ${draft.sink},
        ${ForkCyberAsg.canonicalInputKey(draft.asset.locator, draft.location, draft.name)},
        ${draft.provenance}, ${draft.confidence}, ${timestamp}, ${timestamp})`
      return "created" as const
    }
    const current = existing[0]
    yield* sql`UPDATE surface_input SET type = ${current.type || draft.type},
      constraints = ${JSON.stringify({ ...draft.constraints, ...jsonObject(current.constraints) })},
      required = ${current.required === 1 || draft.required ? 1 : 0},
      auth = ${mergedAuth(current.auth, draft.auth)},
      ownership = ${current.ownership || draft.ownership},
      sink = ${current.sink || draft.sink},
      provenance = ${ForkCyberAsg.strongerProvenance(
        current.provenance as ForkCyberAsg.Provenance,
        draft.provenance,
      )},
      confidence = ${ForkCyberAsg.strongerConfidence(
        current.confidence as ForkCyberAsg.Confidence,
        draft.confidence,
      )},
      last_seen = ${timestamp}
      WHERE owner = ${owner} AND id = ${id}`
    return "merged" as const
  })

  const upsertEdge = Effect.fnUntraced(function* (owner: string, draft: ForkCyberAsg.EdgeDraft) {
    const from = ForkCyberAsg.assetID(owner, draft.from.kind, draft.from.locator)
    const to = ForkCyberAsg.assetID(owner, draft.to.kind, draft.to.locator)
    const existing =
      yield* sql<EdgeRow>`SELECT * FROM surface_edge WHERE owner = ${owner} AND from_asset = ${from}
        AND to_asset = ${to} AND kind = ${draft.kind}`
    if (!existing[0]) {
      yield* sql`INSERT INTO surface_edge VALUES (${owner}, ${from}, ${to}, ${draft.kind}, ${draft.provenance}, ${draft.confidence})`
      return "created" as const
    }
    const current = existing[0]
    yield* sql`UPDATE surface_edge SET
      provenance = ${ForkCyberAsg.strongerProvenance(
        current.provenance as ForkCyberAsg.Provenance,
        draft.provenance,
      )},
      confidence = ${ForkCyberAsg.strongerConfidence(
        current.confidence as ForkCyberAsg.Confidence,
        draft.confidence,
      )}
      WHERE owner = ${owner} AND from_asset = ${from} AND to_asset = ${to} AND kind = ${draft.kind}`
    return "merged" as const
  })

  const recordGaps = Effect.fnUntraced(function* (
    owner: string,
    source: ForkCyberAsg.Source,
    gaps: readonly ForkCyberAsg.GapDraft[],
    timestamp = Date.now(),
  ) {
    const inserted = yield* Effect.forEach(gaps, (draft) => {
      const asset = draft.asset === undefined ? null : ForkCyberAsg.assetID(owner, draft.asset.kind, draft.asset.locator)
      return sql<{ seq: number }>`INSERT INTO surface_gap (owner, source, asset, reason, blocker, next_action, created_at)
        SELECT ${owner}, ${source}, ${asset}, ${draft.reason}, ${draft.blocker}, ${draft.next_action}, ${timestamp}
        WHERE NOT EXISTS (SELECT 1 FROM surface_gap WHERE owner = ${owner} AND source = ${source}
          AND reason = ${draft.reason} AND blocker = ${draft.blocker} AND asset IS ${asset})
        RETURNING seq`
    })
    return inserted.filter((rows) => rows.length > 0).length
  })

  const ingest = Effect.fnUntraced(function* (input: IngestInput) {
    const timestamp = Date.now()
    return yield* sql.withTransaction(
      Effect.gen(function* () {
        const assets = yield* Effect.forEach(input.graph.assets, (draft) =>
          upsertAsset(input.owner, draft, timestamp),
        )
        const inputs = yield* Effect.forEach(input.graph.inputs, (draft) =>
          upsertInput(input.owner, draft, timestamp),
        )
        const edges = yield* Effect.forEach(input.graph.edges, (draft) => upsertEdge(input.owner, draft))
        const newGaps = yield* recordGaps(input.owner, input.source, input.graph.gaps, timestamp)
        const counts: IngestCounts = {
          assets: assets.length,
          inputs: inputs.length,
          edges: edges.length,
          gaps: input.graph.gaps.length,
          new_gaps: newGaps,
          created: [...assets, ...inputs, ...edges].filter((result) => result === "created").length,
          merged: [...assets, ...inputs, ...edges].filter((result) => result === "merged").length,
        }
        yield* sql`INSERT INTO surface_ingest (owner, execution, source, artifact, sha256, bytes, counts, created_at)
          VALUES (${input.owner}, ${input.execution}, ${input.source}, ${input.artifact}, ${input.sha256},
            ${input.bytes}, ${JSON.stringify(counts)}, ${timestamp})`
        return counts
      }),
    )
  })

  const list = Effect.fnUntraced(function* (
    owner: string,
    input: {
      kind?: ForkCyberAsg.NodeKind
      provenance?: ForkCyberAsg.Provenance
      confidence?: ForkCyberAsg.Confidence
      offset?: number
      limit?: number
    } = {},
  ) {
    const limit = Math.min(Math.max(input.limit ?? 25, 1), 100)
    const offset = Math.max(input.offset ?? 0, 0)
    const rows = yield* sql<AssetRow>`SELECT * FROM surface_asset WHERE owner = ${owner}
      AND (${input.kind ?? null} IS NULL OR kind = ${input.kind ?? null})
      AND (${input.provenance ?? null} IS NULL OR provenance = ${input.provenance ?? null})
      AND (${input.confidence ?? null} IS NULL OR confidence = ${input.confidence ?? null})
      ORDER BY kind, locator, id LIMIT ${limit + 1} OFFSET ${offset}`
    const page = ForkCyberPagination.page(rows, offset, limit)
    return {
      items: page.items.map(assetFrom),
      limit: page.limit,
      has_more: page.has_more,
      next_cursor: page.next_offset,
    }
  })

  const get = Effect.fnUntraced(function* (owner: string, id: string) {
    const assetRows = yield* sql<AssetRow>`SELECT * FROM surface_asset WHERE owner = ${owner} AND id = ${id}`
    if (!assetRows[0]) return yield* Effect.fail(new Error("Surface asset not found in this engagement"))
    const asset = assetFrom(assetRows[0])
    const inputs = yield* sql<InputRow>`SELECT * FROM surface_input WHERE owner = ${owner} AND asset = ${id}
      ORDER BY location, name`
    const outgoing = yield* sql<EdgeJoinRow>`SELECT e.*, a.kind AS other_kind, a.locator AS other_locator, a.label AS other_label
      FROM surface_edge e JOIN surface_asset a ON a.owner = e.owner AND a.id = e.to_asset
      WHERE e.owner = ${owner} AND e.from_asset = ${id} ORDER BY e.kind, a.locator`
    const incoming = yield* sql<EdgeJoinRow>`SELECT e.*, a.kind AS other_kind, a.locator AS other_locator, a.label AS other_label
      FROM surface_edge e JOIN surface_asset a ON a.owner = e.owner AND a.id = e.from_asset
      WHERE e.owner = ${owner} AND e.to_asset = ${id} ORDER BY e.kind, a.locator`
    const edge = (direction: SurfaceEdge["direction"], row: EdgeJoinRow): SurfaceEdge => ({
      direction,
      kind: row.kind as ForkCyberAsg.EdgeKind,
      asset: {
        id: direction === "outgoing" ? row.to_asset : row.from_asset,
        kind: row.other_kind as ForkCyberAsg.NodeKind,
        locator: row.other_locator,
        label: row.other_label,
      },
      provenance: row.provenance as ForkCyberAsg.Provenance,
      confidence: row.confidence as ForkCyberAsg.Confidence,
    })
    return {
      asset,
      provenance: {
        primary: asset.provenance,
        confidence: asset.confidence,
        sources: sourceList(asset.attributes.sources),
        first_seen: asset.first_seen,
        last_seen: asset.last_seen,
      },
      inputs: inputs.map(inputFrom),
      edges: {
        outgoing: outgoing.map((row) => edge("outgoing", row)),
        incoming: incoming.map((row) => edge("incoming", row)),
      },
    }
  })

  const gaps = Effect.fnUntraced(function* (
    owner: string,
    input: { source?: ForkCyberAsg.Source; offset?: number; limit?: number } = {},
  ) {
    const limit = Math.min(Math.max(input.limit ?? 25, 1), 100)
    const offset = Math.max(input.offset ?? 0, 0)
    const rows = yield* sql<GapRow>`SELECT * FROM surface_gap WHERE owner = ${owner}
      AND (${input.source ?? null} IS NULL OR source = ${input.source ?? null})
      ORDER BY seq LIMIT ${limit + 1} OFFSET ${offset}`
    const page = ForkCyberPagination.page(rows, offset, limit)
    return {
      items: page.items.map(gapFrom),
      limit: page.limit,
      has_more: page.has_more,
      next_cursor: page.next_offset,
    }
  })

  const ingests = Effect.fnUntraced(function* (
    owner: string,
    input: { offset?: number; limit?: number } = {},
  ) {
    const limit = Math.min(Math.max(input.limit ?? 25, 1), 100)
    const offset = Math.max(input.offset ?? 0, 0)
    const rows = yield* sql<IngestRow>`SELECT * FROM surface_ingest WHERE owner = ${owner}
      ORDER BY seq LIMIT ${limit + 1} OFFSET ${offset}`
    const page = ForkCyberPagination.page(rows, offset, limit)
    return {
      items: page.items.map((row): SurfaceIngest => ({
        seq: row.seq,
        owner: row.owner,
        execution: row.execution,
        source: row.source as ForkCyberAsg.Source,
        artifact: row.artifact,
        sha256: row.sha256,
        bytes: row.bytes,
        counts: jsonObject(row.counts),
        created_at: row.created_at,
      })),
      limit: page.limit,
      has_more: page.has_more,
      next_cursor: page.next_offset,
    }
  })

  const report = Effect.fnUntraced(function* (owner: string) {
    const assets = yield* sql<{ kind: string; provenance: string; confidence: string; count: number }>`SELECT kind, provenance, confidence, COUNT(*) AS count
      FROM surface_asset WHERE owner = ${owner} GROUP BY kind, provenance, confidence`
    const inputs = yield* sql<{ location: string; type: string; provenance: string; count: number }>`SELECT location, type, provenance, COUNT(*) AS count
      FROM surface_input WHERE owner = ${owner} GROUP BY location, type, provenance`
    const gapsBySource = yield* sql<{ source: string; count: number }>`SELECT source, COUNT(*) AS count
      FROM surface_gap WHERE owner = ${owner} GROUP BY source`
    const gapsByReason = yield* sql<{ reason: string; count: number }>`SELECT reason, COUNT(*) AS count
      FROM surface_gap WHERE owner = ${owner} GROUP BY reason`
    const ingests = yield* sql<{ count: number; last_at: number | null }>`SELECT COUNT(*) AS count, MAX(created_at) AS last_at
      FROM surface_ingest WHERE owner = ${owner}`
    const routes = yield* sql<{ total: number; documented: number }>`SELECT COUNT(*) AS total,
      SUM(CASE WHEN provenance = 'spec' THEN 1 ELSE 0 END) AS documented
      FROM surface_asset WHERE owner = ${owner} AND kind = 'route'`
    const routeInputs = yield* sql<{ total: number; documented: number }>`SELECT COUNT(*) AS total,
      SUM(CASE WHEN provenance = 'spec' THEN 1 ELSE 0 END) AS documented
      FROM surface_input WHERE owner = ${owner}`
    const byKind: Record<string, number> = {}
    const byProvenance: Record<string, number> = {}
    const byConfidence: Record<string, number> = {}
    for (const row of assets) {
      byKind[row.kind] = (byKind[row.kind] ?? 0) + Number(row.count)
      byProvenance[row.provenance] = (byProvenance[row.provenance] ?? 0) + Number(row.count)
      byConfidence[row.confidence] = (byConfidence[row.confidence] ?? 0) + Number(row.count)
    }
    const inputsByLocation: Record<string, number> = {}
    const inputsByType: Record<string, number> = {}
    for (const row of inputs) {
      inputsByLocation[row.location] = (inputsByLocation[row.location] ?? 0) + Number(row.count)
      inputsByType[row.type] = (inputsByType[row.type] ?? 0) + Number(row.count)
    }
    const assetTotal = assets.reduce((total, row) => total + Number(row.count), 0)
    const inputTotal = inputs.reduce((total, row) => total + Number(row.count), 0)
    const routeTotal = Number(routes[0]?.total ?? 0)
    const documentedRoutes = Number(routes[0]?.documented ?? 0)
    const documentedInputs = Number(routeInputs[0]?.documented ?? 0)
    return {
      format: "opencyber-asg-report-v1" as const,
      owner,
      assets: {
        total: assetTotal,
        by_kind: byKind,
        by_provenance: byProvenance,
        by_confidence: byConfidence,
      },
      inputs: {
        total: inputTotal,
        by_location: inputsByLocation,
        by_type: inputsByType,
      },
      coverage: {
        total_routes: routeTotal,
        documented_routes: documentedRoutes,
        documented_route_ratio: routeTotal === 0 ? null : documentedRoutes / routeTotal,
        total_inputs: inputTotal,
        documented_inputs: documentedInputs,
        documented_input_ratio: inputTotal === 0 ? null : documentedInputs / inputTotal,
      },
      gaps: {
        total: gapsBySource.reduce((total, row) => total + Number(row.count), 0),
        by_source: Object.fromEntries(gapsBySource.map((row) => [row.source, Number(row.count)])),
        by_reason: Object.fromEntries(gapsByReason.map((row) => [row.reason, Number(row.count)])),
      },
      ingests: { count: Number(ingests[0]?.count ?? 0), last_at: ingests[0]?.last_at ?? null },
      obligations: yield* dependencies.obligations(owner),
      limitations: [
        "Counts describe recorded static ingestion. They are not a measurement of tested application coverage.",
        "Documented routes and inputs carry spec provenance; routes observed only in captures or code are not documented by a specification.",
        "Candidate assets are not authorized targets and do not establish a request was made.",
        "Historical obligations remain readable in cyber_report; no current tool compiles new obligations. This report shows what is recorded, not every applicable class.",
        "Gaps list known unknowns only. Unrecorded blind spots remain unknown.",
      ],
    }
  })

  return { ingest, list, get, gaps, ingests, report, recordGaps }
}
