export * as ForkCyberWriteup from "./writeup.js"

import { Effect, Option, Schema } from "effect"
import { createHash } from "node:crypto"
import { existsSync } from "node:fs"
import { mkdir, rm } from "node:fs/promises"
import path from "node:path"
import { pathToFileURL } from "node:url"
import { ForkCyberExport } from "./export.js"
import { ForkCyberFindings } from "./findings.js"
import { ForkCyberHttp } from "./http.js"
import { ForkCyberPolicy } from "./policy.js"
import { ForkCyberRedaction } from "./redaction.js"
import type { Permission } from "../permission.js"
import type { ForkCyberStore } from "./store.js"
import { escapeHtml, renderHtml } from "./writeup-html.js"

const decodeStringArray = Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Array(Schema.String)))
const decodeCapture = Schema.decodeUnknownOption(Schema.fromJsonString(ForkCyberHttp.Capture))
const decodeRequest = Schema.decodeUnknownOption(Schema.fromJsonString(ForkCyberHttp.Request))
const decodeValidation = Schema.decodeUnknownOption(Schema.fromJsonString(ForkCyberFindings.Validation))

const StoredFindingRow = Schema.Struct({
  id: Schema.String,
  title: Schema.String,
  status: Schema.Literals(["candidate", "confirmed", "discarded"]),
  rationale: Schema.String,
  severity: Schema.optional(Schema.NullOr(Schema.String)),
  cwe: Schema.optional(Schema.NullOr(Schema.String)),
  cvss: Schema.optional(Schema.NullOr(Schema.String)),
  cvss_score: Schema.optional(Schema.NullOr(Schema.Number)),
  remediation: Schema.optional(Schema.NullOr(Schema.String)),
  references_json: Schema.optional(Schema.NullOr(Schema.String)),
  validation: Schema.optional(Schema.NullOr(Schema.String)),
  evidence: Schema.optional(Schema.NullOr(Schema.String)),
})
const decodeJson = Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Json))
const decodeStoredFinding = Schema.decodeUnknownOption(StoredFindingRow)

const Severity = Schema.Literals(["critical", "high", "medium", "low", "info"])
export type Severity = typeof Severity.Type

const ScreenshotRef = Schema.Struct({
  artifact_id: Schema.optional(Schema.String),
  path: Schema.optional(Schema.String),
  caption: Schema.optional(Schema.String),
})

const FindingScreenshot = Schema.Struct({
  finding_id: Schema.String,
  artifact_id: Schema.optional(Schema.String),
  path: Schema.optional(Schema.String),
  caption: Schema.optional(Schema.String),
})

const ExtraFinding = Schema.Struct({
  id: Schema.optional(Schema.String),
  title: Schema.String,
  status: Schema.optional(Schema.Literals(["confirmed", "candidate", "discarded"])),
  severity: Schema.optional(Severity),
  cvss_score: Schema.optional(Schema.Number),
  cvss_vector: Schema.optional(Schema.String),
  cwe: Schema.optional(Schema.String),
  asset: Schema.optional(Schema.String),
  rationale: Schema.optional(Schema.String),
  impact: Schema.optional(Schema.String),
  reproduction: Schema.optional(Schema.String),
  remediation: Schema.optional(Schema.String),
  references: Schema.optional(Schema.Array(Schema.String)),
  raw_evidence: Schema.optional(Schema.String),
  screenshots: Schema.optional(Schema.Array(ScreenshotRef)),
})

export const Input = Schema.Struct({
  title: Schema.optional(Schema.String),
  target: Schema.optional(Schema.String),
  author: Schema.optional(Schema.String),
  executive_summary: Schema.optional(Schema.String),
  output_dir: Schema.optional(Schema.String),
  finding_screenshots: Schema.optional(Schema.Array(FindingScreenshot)),
  extra_findings: Schema.optional(Schema.Array(ExtraFinding)),
  render_pdf: Schema.optional(Schema.Boolean),
  include_notes: Schema.optional(Schema.Boolean).annotate({
    description:
      "Include private assessment notes in the shared report bundle. Defaults to false: notes stay out of reports shared externally unless explicitly requested.",
  }),
  include_unlinked_captures: Schema.optional(Schema.Boolean).annotate({
    description:
      "Include browser screenshots not linked to any finding in the appendix. Defaults to false: unlinked captures stay out unless explicitly requested.",
  }),
  preview: Schema.optional(Schema.Boolean).annotate({
    description:
      "Return the exact inclusion manifest, excluded defaults, destination and planned files without writing anything or asking for export approval.",
  }),
})
export type Input = typeof Input.Type

export type VisualAsset = {
  readonly file: string
  readonly mime: string
  readonly caption: string
  readonly provenance: "real_capture" | "rendered_evidence"
  readonly sha256: string
  readonly dataUri: string
  readonly bytes: Uint8Array
}

export type FindingStatus = "confirmed" | "candidate" | "discarded" | "imported"

export type Summary = {
  readonly findings: number
  readonly by_status: Record<FindingStatus, number>
  readonly by_severity: Record<Severity, number>
  readonly evidence: {
    readonly real_captures: number
    readonly rendered_representations: number
  }
}

export type RawEvidence = {
  readonly label: string
  readonly sha256?: string
  readonly text: string
  /** Set when the artifact is an HTTP capture, so the report can show both sides instead of the stored record. */
  readonly exchange?: {
    readonly sentAt: number
    readonly summary: string
    readonly request: string
    readonly response: string
  }
}

export type NormalizedFinding = {
  readonly id: string
  readonly code: string
  readonly title: string
  readonly status: FindingStatus
  /** Imported findings are never confirmed by OpenCyber; the source's declared state stays metadata. */
  readonly imported: boolean
  readonly sourceStatus?: "confirmed" | "candidate" | "discarded"
  readonly severity: Severity
  readonly cvssScore?: number
  readonly cvssVector?: string
  readonly cwe?: string
  readonly asset?: string
  readonly rationale: string
  readonly impact?: string
  readonly expected?: string
  readonly observed?: string
  readonly controls?: string
  readonly reproduction?: string
  readonly remediation?: string
  readonly references: readonly string[]
  readonly rawEvidence: readonly RawEvidence[]
  readonly visuals: VisualAsset[]
}

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
}

export type Store = Effect.Success<ReturnType<typeof ForkCyberStore.open>>

export const generate = Effect.fn("ForkCyberWriteup.generate")(function* (params: {
  store: Store
  owner: string
  directory: string
  workspace?: string
  data?: string
  configDir: string
  cyberMode: ForkCyberPolicy.Mode
  report: Record<string, unknown>
  input: Input
  permission?: Permission.Interface
  context?: ForkCyberExport.Invocation
}) {
  const { store, owner, directory, workspace, data, configDir, cyberMode, report, input, permission, context } =
    params
  const includeNotes = input.include_notes === true
  const includeUnlinkedCaptures = input.include_unlinked_captures === true
  const storedFindings: Array<typeof StoredFindingRow.Type> = []
  for (let offset = 0; ; offset += 25) {
    const page = yield* store.findings(owner, offset)
    for (const raw of page) {
      const decoded = decodeStoredFinding(raw)
      if (Option.isSome(decoded)) storedFindings.push(decoded.value)
    }
    if (page.length < 25) break
  }
  // Number the findings in the order the report lists them: worst first, ruled out last.
  const rank = (row: typeof StoredFindingRow.Type) =>
    (row.status === "discarded" ? 10 : 0) +
    SEVERITY_ORDER[normalizeSeverity(row.severity ?? undefined, row.cvss_score ?? undefined)]
  storedFindings.sort((a, b) => rank(a) - rank(b) || (b.cvss_score ?? 0) - (a.cvss_score ?? 0))
  const storedNotes = yield* store.notes(owner, Number.MAX_SAFE_INTEGER, 10000)
  const allScreenshots = yield* store.artifactsByKind(owner, "browser.screenshot")
  const usedArtifacts = new Set<string>()

  const linkedByFinding = new Map<string, Array<{ artifact_id?: string; path?: string; caption?: string }>>()
  for (const item of input.finding_screenshots ?? []) {
    const list = linkedByFinding.get(item.finding_id) ?? []
    list.push(item)
    linkedByFinding.set(item.finding_id, list)
  }

  const normalized: NormalizedFinding[] = []

  const loadExchange = Effect.fnUntraced(function* (record: string) {
    const capture = Option.getOrUndefined(decodeCapture(record))
    if (!capture) return undefined
    const sent = yield* store.readArtifact(owner, capture.request_artifact).pipe(Effect.option)
    const received = yield* store.readArtifact(owner, capture.response_body).pipe(Effect.option)
    const request =
      sent._tag === "Some"
        ? Option.getOrUndefined(decodeRequest(Buffer.from(sent.value.bytes).toString("utf8")))
        : undefined
    const method = capture.request_method ?? request?.method ?? "GET"
    const target = new URL(capture.url)
    const location = ForkCyberRedaction.text(`${target.pathname}${target.search}`)
    const headerLines = Array.from({ length: Math.floor(capture.headers.length / 2) }, (_, index) =>
      ForkCyberRedaction.text(`${capture.headers[index * 2]}: ${capture.headers[index * 2 + 1]}`),
    ).filter((line) => !/^(?:connection|keep-alive|transfer-encoding):/i.test(line))
    const readable = /json|text|xml|javascript|urlencoded/.test(capture.media_type ?? "")
    const body =
      received._tag === "None"
        ? "[response body not available]"
        : readable
          ? readableBody(Buffer.from(received.value.bytes).toString("utf8"))
          : `[${capture.bytes} bytes, ${capture.media_type ?? "unknown type"}]`
    return {
      sentAt: capture.admitted_at,
      summary: `${method} ${location}, answered ${capture.status}`,
      request: [
        `${method} ${location} HTTP/${capture.http_version}`,
        `Host: ${target.host}`,
        ...Object.entries(request?.headers ?? {}).map(([name, value]) => ForkCyberRedaction.text(`${name}: ${value}`)),
        ...(typeof request?.body === "string"
          ? ["", readableBody(request.body)]
          : request?.body
            ? ["", `[${capture.request_bytes ?? "unknown"} bytes, binary]`]
            : []),
      ].join("\n"),
      response: [
        `HTTP/${capture.http_version} ${capture.status}`,
        ...headerLines,
        ...(body ? ["", body] : []),
        ...(capture.capture_truncated ? ["[response truncated during capture]"] : []),
      ].join("\n"),
    }
  })

  const loadImageAsset = Effect.fnUntraced(function* (
    ref: { artifact_id?: string; path?: string; caption?: string },
    prefix: string,
    index: number,
  ) {
    if (ref.artifact_id) {
      const loaded = yield* store.readArtifact(owner, ref.artifact_id).pipe(Effect.option)
      if (loaded._tag === "None" || !loaded.value.media_type.startsWith("image/")) return undefined
      usedArtifacts.add(ref.artifact_id)
      const ext = imageExt(loaded.value.media_type)
      const file = `${prefix}-${index}.${ext}`
      return {
        file: `assets/${file}`,
        mime: loaded.value.media_type,
        caption: ref.caption ?? `Real surface capture (${ref.artifact_id.slice(0, 8)})`,
        provenance: "real_capture" as const,
        sha256: loaded.value.sha256,
        dataUri: `data:${loaded.value.media_type};base64,${Buffer.from(loaded.value.bytes).toString("base64")}`,
        bytes: loaded.value.bytes,
      }
    }
    if (ref.path) {
      const resolved = yield* ForkCyberExport.local({
        directory,
        workspace,
        data,
        cyberMode,
        path: ref.path,
      })
      if (!resolved || !existsSync(resolved)) return undefined
      const bytes = new Uint8Array(yield* Effect.promise(() => Bun.file(resolved).arrayBuffer()))
      if (bytes.byteLength === 0 || bytes.byteLength > 12 * 1024 * 1024) return undefined
      const mime = mimeFromPath(resolved)
      const ext = imageExt(mime)
      const file = `${prefix}-${index}.${ext}`
      const sha256 = sha256Hex(bytes)
      return {
        file: `assets/${file}`,
        mime,
        caption: ref.caption ?? path.basename(resolved),
        provenance: "real_capture" as const,
        sha256,
        dataUri: `data:${mime};base64,${Buffer.from(bytes).toString("base64")}`,
        bytes,
      }
    }
    return undefined
  })

  for (const [idx, item] of storedFindings.entries()) {
    const code = `F-${String(idx + 1).padStart(3, "0")}`
    const slug = slugify(`${code}-${item.title}`)
    const visuals: VisualAsset[] = []
    const rawEvidence: RawEvidence[] = []
    const evidenceIds = Option.getOrElse(
      item.evidence ? decodeStringArray(item.evidence) : Option.none(),
      () => [] as readonly string[],
    )
    const validation = Option.getOrUndefined(
      item.validation ? decodeValidation(item.validation) : Option.none(),
    )
    const references = Option.getOrElse(
      item.references_json ? decodeStringArray(item.references_json) : Option.none(),
      () => [] as readonly string[],
    )
    let visualIdx = 1

    for (const artifactID of evidenceIds) {
      const loaded = yield* store.readArtifact(owner, artifactID).pipe(Effect.option)
      if (loaded._tag === "None") continue
      if (loaded.value.media_type.startsWith("image/")) {
        usedArtifacts.add(artifactID)
        const ext = imageExt(loaded.value.media_type)
        const file = `${slug}-${visualIdx}.${ext}`
        visuals.push({
          file: `assets/${file}`,
          mime: loaded.value.media_type,
          caption: `Real surface capture (${loaded.value.kind})`,
          provenance: "real_capture",
          sha256: loaded.value.sha256,
          dataUri: `data:${loaded.value.media_type};base64,${Buffer.from(loaded.value.bytes).toString("base64")}`,
          bytes: loaded.value.bytes,
        })
        visualIdx++
        continue
      }
      const original = Buffer.from(loaded.value.bytes).toString("utf8")
      const exchange = yield* loadExchange(original)
      const decoded = exchange ? `${exchange.request}\n\n${exchange.response}` : ForkCyberRedaction.text(original).trim()
      if (decoded) {
        rawEvidence.push({
          label: `${loaded.value.kind} (${artifactID.slice(0, 8)})`,
          sha256: loaded.value.sha256,
          text: decoded.slice(0, 6000),
          ...(exchange ? { exchange } : {}),
        })
      }
    }

    // The store does not keep the order of the evidence, and a reader follows requests in the order they were sent.
    rawEvidence.sort((a, b) => (a.exchange?.sentAt ?? 0) - (b.exchange?.sentAt ?? 0))

    for (const extraRef of linkedByFinding.get(item.id) ?? []) {
      const asset = yield* loadImageAsset(extraRef, slug, visualIdx)
      if (asset) {
        visuals.push(asset)
        visualIdx++
      }
    }

    if (visuals.length === 0) {
      const snippet =
        rawEvidence[0]?.text ??
        validation?.observed ??
        validation?.reproduction ??
        item.rationale
      if (snippet) {
        const card = renderEvidenceCardSvg({
          title: `${code} · ${item.title}`,
          subtitle: rawEvidence[0]?.label ?? "Archived Evidence",
          sha256: rawEvidence[0]?.sha256,
          body: snippet,
        })
        const bytes = Buffer.from(card, "utf8")
        const file = `${slug}-evidence.svg`
        visuals.push({
          file: `assets/${file}`,
          mime: "image/svg+xml",
          caption: `Rendered evidence snapshot (${rawEvidence[0]?.label ?? "finding record"})`,
          provenance: "rendered_evidence",
          sha256: rawEvidence[0]?.sha256 ?? sha256Hex(bytes),
          dataUri: `data:image/svg+xml;base64,${bytes.toString("base64")}`,
          bytes,
        })
      }
    }

    const severity = normalizeSeverity(item.severity ?? undefined, item.cvss_score ?? undefined)
    normalized.push({
      id: item.id,
      code,
      title: item.title,
      status: item.status,
      imported: false,
      severity,
      cvssScore: item.cvss_score ?? undefined,
      cvssVector: item.cvss ?? undefined,
      cwe: item.cwe ?? undefined,
      asset: validation?.asset,
      rationale: item.rationale,
      impact: validation?.impact,
      expected: validation?.expected,
      observed: validation?.observed,
      controls: validation?.controls,
      reproduction: validation?.reproduction,
      remediation: validation?.remediation ?? item.remediation ?? undefined,
      references,
      rawEvidence,
      visuals,
    })
  }

  for (const extra of input.extra_findings ?? []) {
    const code = `F-${String(normalized.length + 1).padStart(3, "0")}`
    const slug = slugify(`${code}-${extra.title}`)
    const visuals: VisualAsset[] = []
    let visualIdx = 1

    for (const ref of extra.screenshots ?? []) {
      const asset = yield* loadImageAsset(ref, slug, visualIdx)
      if (asset) {
        visuals.push(asset)
        visualIdx++
      }
    }

    const rawEvidence = extra.raw_evidence
      ? [{ label: "Provided evidence", text: ForkCyberRedaction.text(extra.raw_evidence).slice(0, 6000) }]
      : []

    if (visuals.length === 0) {
      const snippet = rawEvidence[0]?.text ?? extra.reproduction ?? extra.rationale
      if (snippet) {
        const card = renderEvidenceCardSvg({
          title: `${code} · ${extra.title}`,
          subtitle: "Evidence Snapshot",
          body: snippet,
        })
        const bytes = Buffer.from(card, "utf8")
        const file = `${slug}-evidence.svg`
        visuals.push({
          file: `assets/${file}`,
          mime: "image/svg+xml",
          caption: "Rendered evidence snapshot",
          provenance: "rendered_evidence",
          sha256: sha256Hex(bytes),
          dataUri: `data:image/svg+xml;base64,${bytes.toString("base64")}`,
          bytes,
        })
      }
    }

    normalized.push({
      id: extra.id ?? code,
      code,
      title: extra.title,
      status: "imported",
      imported: true,
      ...(extra.status === undefined ? {} : { sourceStatus: extra.status }),
      severity: normalizeSeverity(extra.severity, extra.cvss_score),
      cvssScore: extra.cvss_score,
      cvssVector: extra.cvss_vector,
      cwe: extra.cwe,
      asset: extra.asset,
      rationale: extra.rationale ?? extra.impact ?? "",
      impact: extra.impact,
      reproduction: extra.reproduction,
      remediation: extra.remediation,
      references: extra.references ?? [],
      rawEvidence,
      visuals,
    })
  }

  normalized.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity])

  const unlinkedScreenshots = allScreenshots.filter((row) => !usedArtifacts.has(row.id))
  const appendixCaptures: VisualAsset[] = []
  if (includeUnlinkedCaptures) {
    let appendixIdx = 1
    for (const row of unlinkedScreenshots) {
      const loaded = yield* store.readArtifact(owner, row.id).pipe(Effect.option)
      if (loaded._tag === "None" || !loaded.value.media_type.startsWith("image/")) continue
      const ext = imageExt(loaded.value.media_type)
      const file = `appendix-capture-${appendixIdx}.${ext}`
      appendixCaptures.push({
        file: `assets/${file}`,
        mime: loaded.value.media_type,
        caption: `Surface capture (${row.tool}, ${new Date(row.started_at).toISOString()})`,
        provenance: "real_capture",
        sha256: loaded.value.sha256,
        dataUri: `data:${loaded.value.media_type};base64,${Buffer.from(loaded.value.bytes).toString("base64")}`,
        bytes: loaded.value.bytes,
      })
      appendixIdx++
    }
  }

  const summary = summarize(normalized, appendixCaptures)
  const meta = {
    title: input.title?.trim() || "Security Assessment Writeup",
    target: input.target?.trim() || "Current engagement",
    author: input.author?.trim() || "OpenCyber",
    date: new Date().toISOString().slice(0, 10),
    owner,
    executiveSummary: input.executive_summary?.trim() || buildDefaultSummary(normalized, input.target?.trim() || "the target"),
  }

  const notes = includeNotes
    ? storedNotes.toReversed().map((row) => ({
        seq: row.seq,
        created: new Date(row.created_at).toISOString(),
        text: ForkCyberRedaction.text(row.content),
      }))
    : []

  const limitations = Array.isArray(report.limitations)
    ? report.limitations.filter((item): item is string => typeof item === "string")
    : []
  const reportRow = (value: unknown) =>
    value && typeof value === "object" ? (value as Record<string, unknown>) : undefined
  const reportCoverage = reportRow(report.coverage)
  const coverageNotEvaluated =
    report.coverage_status === "not_evaluated" ||
    report.coverage_evaluated === false ||
    reportCoverage?.status === "not_evaluated" ||
    reportCoverage?.evaluated === false
  const obligationCoverage = reportRow(report.obligation_coverage)
  const obligationNotEvaluated =
    obligationCoverage?.status === "not_evaluated" || obligationCoverage?.evaluated === false
  if (coverageNotEvaluated && !limitations.some((item) => item.startsWith("Coverage not evaluated")))
    limitations.push(
      "Coverage not evaluated: no historical task coverage was recorded for this engagement. Absence of tasks is not complete coverage.",
    )
  if (obligationNotEvaluated && !limitations.some((item) => item.includes("obligations")))
    limitations.push(
      "Coverage not evaluated: no compiled obligations are recorded for this engagement. Absence of obligations is not complete coverage.",
    )

  const destination = yield* ForkCyberExport.resolve({
    directory,
    workspace,
    data,
    cyberMode,
    requested: input.output_dir,
    permission: input.preview ? undefined : permission,
    context: input.preview ? undefined : context,
  })
  const destinationSummary =
    destination.status === "allowed"
      ? {
          status: "allowed" as const,
          output_dir: destination.output_dir,
          resolved: destination.resolved,
          requested: destination.requested,
          alternative: destination.alternative,
          scope: destination.scope,
          allowed: destination.allowed,
          approval_required: destination.approval_required,
        }
      : input.preview && destination.reason === "approval_unavailable"
        ? {
            status: "requires_approval" as const,
            requested: destination.requested,
            resolved: destination.resolved ?? null,
            alternative: destination.alternative,
            reason: "approval_required",
            message: destination.message,
            allowed: destination.allowed,
          }
        : {
            status: "rejected" as const,
            requested: destination.requested,
            resolved: destination.resolved ?? null,
            alternative: destination.alternative,
            reason: destination.reason,
            message: destination.message,
            allowed: destination.allowed,
            denied_by: destination.denied_by,
          }
  const visualFiles = [
    ...normalized.flatMap((finding) => finding.visuals.map((visual) => visual.file)),
    ...appendixCaptures.map((visual) => visual.file),
  ]
  const excludedDefaults = {
    notes:
      !includeNotes && storedNotes.length > 0
        ? {
            count: storedNotes.length,
            opt_in_field: "include_notes",
            reason:
              "Private assessment notes are excluded from shared reports by default. Set writeup.include_notes: true to include them.",
          }
        : null,
    unlinked_captures:
      !includeUnlinkedCaptures && unlinkedScreenshots.length > 0
        ? {
            count: unlinkedScreenshots.length,
            artifact_ids: unlinkedScreenshots.slice(0, 25).map((row) => row.id),
            opt_in_field: "include_unlinked_captures",
            reason:
              "Captures not linked to any finding are excluded from the appendix by default. Set writeup.include_unlinked_captures: true to include them.",
          }
        : null,
  }
  const findingManifest = normalized.map((f) => ({
    id: f.id,
    code: f.code,
    title: f.title,
    severity: f.severity,
    status: f.status,
    imported: f.imported,
    ...(f.sourceStatus === undefined ? {} : { source_status: f.sourceStatus }),
    asset: f.asset ?? null,
    cwe: f.cwe ?? null,
    cvss_score: f.cvssScore ?? null,
    cvss_vector: f.cvssVector ?? null,
    rationale: f.rationale,
    raw_evidence_blocks: f.rawEvidence.length,
    visuals: f.visuals.map((v) => ({ file: v.file, provenance: v.provenance })),
  }))
  if (input.preview) {
    const outputDir = destination.status === "allowed" ? destination.output_dir : null
    return {
      status: "preview" as const,
      written: false,
      destination: destinationSummary,
      output_dir: outputDir,
      files:
        outputDir === null
          ? null
          : {
              markdown: path.join(outputDir, "report.md"),
              html: path.join(outputDir, "report.html"),
              pdf: input.render_pdf === false ? null : path.join(outputDir, "report.pdf"),
              assets_dir: path.join(outputDir, "assets"),
              assets: visualFiles,
            },
      markdown: outputDir === null ? "" : path.join(outputDir, "report.md"),
      html: outputDir === null ? "" : path.join(outputDir, "report.html"),
      pdf: null,
      pdf_status: "preview" as const,
      pdf_error: null,
      assets_dir: outputDir === null ? "" : path.join(outputDir, "assets"),
      title: meta.title,
      target: meta.target,
      author: meta.author,
      date: meta.date,
      summary,
      findings_by_status: summary.by_status,
      evidence_summary: summary.evidence,
      findings_count: summary.findings,
      real_captures_count: summary.evidence.real_captures,
      rendered_evidence_count: summary.evidence.rendered_representations,
      findings: findingManifest,
      included: {
        notes: includeNotes ? notes.length : 0,
        unlinked_captures: includeUnlinkedCaptures ? appendixCaptures.length : 0,
        visual_assets: visualFiles.length,
      },
      excluded_defaults: excludedDefaults,
      limitations,
      pdf_note:
        input.render_pdf === false
          ? "PDF rendering is disabled for this request."
          : "PDF rendering will be attempted only when an existing headless Chromium/Chrome/Edge binary is available; Markdown and HTML always export.",
    }
  }
  if (destination.status === "rejected")
    return yield* Effect.fail(new ForkCyberExport.RejectedError(destination))
  const outputDir = destination.output_dir
  const assetsDir = path.join(outputDir, "assets")
  const write = (file: string, data: string | Uint8Array) =>
    Effect.tryPromise({
      try: () => Bun.write(file, data),
      catch: (error) => new ForkCyberExport.RejectedError(ForkCyberExport.osRejection(destination, file, error)),
    })
  yield* Effect.tryPromise({
    try: () => mkdir(assetsDir, { recursive: true }),
    catch: (error) => new ForkCyberExport.RejectedError(ForkCyberExport.osRejection(destination, assetsDir, error)),
  })
  for (const visual of [...normalized.flatMap((finding) => finding.visuals), ...appendixCaptures])
    yield* write(path.join(outputDir, visual.file), visual.bytes)

  const markdownPath = path.join(outputDir, "report.md")
  const htmlPath = path.join(outputDir, "report.html")
  const pdfPath = path.join(outputDir, "report.pdf")

  const markdown = renderMarkdown({ meta, summary, findings: normalized, notes, limitations, appendixCaptures })
  const html = renderHtml({ meta, summary, findings: normalized, notes, limitations, appendixCaptures })

  yield* write(markdownPath, markdown)
  yield* write(htmlPath, html)

  let renderedPdf: string | null = null
  let pdfNote: string | null = null
  let pdfStatus: "rendered" | "failed" | "skipped_no_browser" | "not_requested" | "preview" =
    input.render_pdf === false ? "not_requested" : "skipped_no_browser"
  let pdfError: string | null = null
  if (input.render_pdf !== false) {
    const browser = yield* findBrowserExecutable(configDir)
    if (browser) {
      const rendered = yield* printHtmlToPdf(browser, htmlPath, pdfPath)
      if (rendered.ok) {
        renderedPdf = pdfPath
        pdfStatus = "rendered"
      } else {
        pdfStatus = "failed"
        pdfError = rendered.error ?? null
        pdfNote = `Headless browser PDF rendering did not complete${pdfError ? `: ${pdfError}` : ""}; report.html and report.md were preserved. Open report.html and print to PDF.`
        yield* Effect.promise(() => rm(pdfPath, { force: true })).pipe(Effect.ignore)
      }
    } else {
      pdfNote = "No headless Chromium/Chrome/Edge binary was detected; open report.html and print to PDF."
    }
  }

  return {
    status: "exported" as const,
    output_dir: outputDir,
    markdown: markdownPath,
    html: htmlPath,
    pdf: renderedPdf,
    pdf_note: pdfNote,
    pdf_status: pdfStatus,
    pdf_error: pdfError,
    assets_dir: assetsDir,
    summary,
    findings_by_status: summary.by_status,
    evidence_summary: summary.evidence,
    findings_count: summary.findings,
    real_captures_count: summary.evidence.real_captures,
    rendered_evidence_count: summary.evidence.rendered_representations,
    findings: findingManifest,
    included: {
      notes: includeNotes ? notes.length : 0,
      unlinked_captures: includeUnlinkedCaptures ? appendixCaptures.length : 0,
      visual_assets: visualFiles.length,
    },
    excluded_defaults: excludedDefaults,
  }
})

function normalizeSeverity(severity: string | undefined, cvss: number | undefined): Severity {
  if (
    severity === "critical" ||
    severity === "high" ||
    severity === "medium" ||
    severity === "low" ||
    severity === "info"
  )
    return severity
  if (typeof cvss === "number") {
    if (cvss >= 9.0) return "critical"
    if (cvss >= 7.0) return "high"
    if (cvss >= 4.0) return "medium"
    if (cvss > 0) return "low"
  }
  return "info"
}

const statusOrder: readonly FindingStatus[] = ["confirmed", "candidate", "discarded", "imported"]
const statusLabels: Record<FindingStatus, string> = {
  confirmed: "Confirmed",
  candidate: "Candidate",
  discarded: "Discarded",
  imported: "Imported",
}

function summarize(findings: readonly NormalizedFinding[], appendixCaptures: readonly VisualAsset[]): Summary {
  const by_status: Record<FindingStatus, number> = { confirmed: 0, candidate: 0, discarded: 0, imported: 0 }
  const by_severity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  const evidence = { real_captures: appendixCaptures.length, rendered_representations: 0 }
  for (const finding of findings) {
    by_status[finding.status]++
    by_severity[finding.severity]++
    for (const visual of finding.visuals) {
      if (visual.provenance === "real_capture") evidence.real_captures++
      else evidence.rendered_representations++
    }
  }
  return { findings: findings.length, by_status, by_severity, evidence }
}

function readableBody(value: string) {
  const text = ForkCyberRedaction.text(value).trim()
  const parsed = Option.getOrUndefined(decodeJson(text))
  return (parsed === undefined ? text : JSON.stringify(parsed, null, 2)).slice(0, 3000)
}

function buildDefaultSummary(findings: readonly NormalizedFinding[], target: string) {
  if (findings.length === 0)
    return "No vulnerability findings were recorded in this engagement. Review the observations and limitations sections for coverage details."
  const having = (status: FindingStatus) => findings.filter((finding) => finding.status === status)
  const plural = (count: number, one: string, many: string) => `${count} ${count === 1 ? one : many}`
  const confirmed = having("confirmed")
  const severities = (["critical", "high", "medium", "low", "info"] as const)
    .map((severity) => ({ severity, count: confirmed.filter((finding) => finding.severity === severity).length }))
    .filter((item) => item.count > 0)
    .map((item) => `${item.count} ${item.severity === "info" ? "informational" : item.severity}`)
  return [
    `OpenCyber tested ${target} and confirmed ${plural(confirmed.length, "finding", "findings")}${severities.length > 0 ? `: ${severities.join(", ")}` : ""}.`,
    having("candidate").length > 0
      ? `${plural(having("candidate").length, "candidate still needs", "candidates still need")} validation.`
      : "",
    having("discarded").length > 0
      ? `${plural(having("discarded").length, "hypothesis was", "hypotheses were")} tested and ruled out.`
      : "",
    having("imported").length > 0
      ? `${plural(having("imported").length, "finding was", "findings were")} imported from another source and not verified by OpenCyber.`
      : "",
  ]
    .filter(Boolean)
    .join(" ")
}

function slugify(value: string) {
  return (
    value
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 48) || "finding"
  )
}

function imageExt(mime: string) {
  if (mime === "image/jpeg") return "jpg"
  if (mime === "image/webp") return "webp"
  if (mime === "image/svg+xml") return "svg"
  return "png"
}

function mimeFromPath(file: string) {
  const ext = path.extname(file).toLowerCase()
  if (ext === ".jpg" || ext === ".jpeg") return "image/jpeg"
  if (ext === ".webp") return "image/webp"
  if (ext === ".svg") return "image/svg+xml"
  return "image/png"
}

function sha256Hex(bytes: Uint8Array) {
  return createHash("sha256").update(bytes).digest("hex")
}

export function renderEvidenceCardSvg(input: {
  title: string
  subtitle: string
  sha256?: string
  body: string
}) {
  const rawLines = input.body.replace(/\r\n/g, "\n").split("\n")
  const wrapped: string[] = []
  for (const raw of rawLines) {
    if (wrapped.length >= 34) break
    if (raw.length <= 96) {
      wrapped.push(raw)
      continue
    }
    for (let i = 0; i < raw.length && wrapped.length < 34; i += 96) {
      wrapped.push(raw.slice(i, i + 96))
    }
  }
  if (rawLines.length > 34) wrapped.push("... (truncated; see full raw evidence in report)")

  const lineHeight = 18
  const paddingTop = 64
  const height = paddingTop + wrapped.length * lineHeight + 40
  const width = 920
  const mono = `font-family="Consolas, Menlo, ui-monospace, monospace"`
  const sans = `font-family="Helvetica Neue, Helvetica, Arial, sans-serif"`

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">`,
    `<rect width="${width}" height="${height}" fill="#f6f6f4"/>`,
    `<text x="24" y="30" fill="#17181a" ${sans} font-size="14" font-weight="700">${escapeHtml(input.title.slice(0, 84))}</text>`,
    `<text x="${width - 24}" y="30" text-anchor="end" fill="#63666b" ${mono} font-size="11">${escapeHtml(input.subtitle.slice(0, 36))}</text>`,
    ...wrapped.map(
      (line, index) =>
        `<text x="24" y="${paddingTop + index * lineHeight}" fill="#17181a" ${mono} font-size="12.5" xml:space="preserve">${escapeHtml(line)}</text>`,
    ),
    `<text x="24" y="${height - 14}" fill="#63666b" ${sans} font-size="11">Rendered from archived evidence${input.sha256 ? `, SHA-256 ${escapeHtml(input.sha256.slice(0, 16))}` : ""}</text>`,
    `</svg>`,
  ].join("\n")
}

function renderMarkdown(data: {
  meta: {
    title: string
    target: string
    author: string
    date: string
    owner: string
    executiveSummary: string
  }
  summary: Summary
  findings: readonly NormalizedFinding[]
  notes: readonly { seq: number; created: string; text: string }[]
  limitations: readonly string[]
  appendixCaptures: readonly VisualAsset[]
}) {
  const counts = data.summary.by_severity
  const lines: string[] = [
    `# ${data.meta.title}`,
    "",
    "| Field | Value |",
    "| --- | --- |",
    `| Target | ${data.meta.target} |`,
    `| Date | ${data.meta.date} |`,
    `| Author | ${data.meta.author} |`,
    `| Engagement | \`${data.meta.owner}\` |`,
    "",
    "## Executive Summary",
    "",
    data.meta.executiveSummary,
    "",
    "### Severity Distribution",
    "",
    "| Severity | Count |",
    "| --- | --- |",
    `| Critical | ${counts.critical} |`,
    `| High | ${counts.high} |`,
    `| Medium | ${counts.medium} |`,
    `| Low | ${counts.low} |`,
    `| Info | ${counts.info} |`,
    "",
    "### Findings by Status",
    "",
    "| Status | Count |",
    "| --- | --- |",
    ...statusOrder.map((status) => `| ${statusLabels[status]} | ${data.summary.by_status[status]} |`),
    "",
    "### Evidence Summary",
    "",
    "| Evidence type | Count |",
    "| --- | --- |",
    `| Real captures | ${data.summary.evidence.real_captures} |`,
    `| Rendered evidence representations | ${data.summary.evidence.rendered_representations} |`,
    "",
    "## Findings Summary",
    "",
  ]

  if (data.findings.length === 0) {
    lines.push("_No findings recorded._", "")
  } else {
    lines.push("| ID | Title | Severity | Status | CVSS | Asset |", "| --- | --- | --- | --- | --- | --- |")
    for (const f of data.findings) {
      lines.push(
        `| ${f.code} | ${f.title.replaceAll("|", "\\|")} | ${f.severity.toUpperCase()} | ${f.status} | ${f.cvssScore !== undefined ? f.cvssScore.toFixed(1) : "—"} | ${(f.asset ?? "—").replaceAll("|", "\\|")} |`,
      )
    }
    lines.push("")
  }

  lines.push("## Detailed Findings", "")

  for (const f of data.findings) {
    lines.push(`### ${f.code}: ${f.title}`, "")
    lines.push(
      `- **Severity:** ${f.severity.toUpperCase()}${f.cvssScore !== undefined ? ` (CVSS ${f.cvssScore.toFixed(1)}${f.cvssVector ? ` · \`${f.cvssVector}\`` : ""})` : ""}`,
    )
    lines.push(
      `- **Status:** ${f.status}${f.sourceStatus ? ` (source declared ${f.sourceStatus}; not independently verified by OpenCyber)` : ""}`,
    )
    if (f.cwe) lines.push(`- **CWE:** ${f.cwe}`)
    if (f.asset) lines.push(`- **Asset:** \`${f.asset}\``)
    lines.push("")
    if (f.rationale) lines.push("#### Description", "", f.rationale, "")
    if (f.impact) lines.push("#### Security Impact", "", f.impact, "")
    if (f.reproduction) lines.push("#### Reproduction Steps", "", f.reproduction, "")
    if (f.expected || f.observed || f.controls) {
      lines.push("#### Validation Details", "")
      if (f.expected) lines.push(`- **Expected:** ${f.expected}`)
      if (f.observed) lines.push(`- **Observed:** ${f.observed}`)
      if (f.controls) lines.push(`- **Controls:** ${f.controls}`)
      lines.push("")
    }
    if (f.visuals.length > 0) {
      lines.push("#### Visual Evidence", "")
      for (const visual of f.visuals) {
        const tag = visual.provenance === "real_capture" ? "Real Surface Capture" : "Rendered from Archived Evidence"
        lines.push(`![${visual.caption}](${visual.file})`, "", `_${visual.caption} — ${tag} (\`${visual.sha256.slice(0, 16)}\`)_`, "")
      }
    }
    if (f.rawEvidence.length > 0) {
      lines.push("#### Raw Evidence", "")
      for (const ev of f.rawEvidence) {
        lines.push(`**${ev.label}**${ev.sha256 ? ` (\`${ev.sha256.slice(0, 16)}\`)` : ""}`, "", "```text", ev.text, "```", "")
      }
    }
    if (f.remediation) lines.push("#### Remediation", "", f.remediation, "")
    if (f.references.length > 0) {
      lines.push("#### References", "")
      for (const ref of f.references) lines.push(`- ${ref}`)
      lines.push("")
    }
  }

  if (data.notes.length > 0) {
    lines.push("## Assessment Log & Blockers", "")
    for (const note of data.notes) lines.push(`- **[#${note.seq} · ${note.created}]** ${note.text}`)
    lines.push("")
  }

  if (data.limitations.length > 0) {
    lines.push("## Scope & Limitations", "")
    for (const item of data.limitations) lines.push(`- ${item}`)
    lines.push("")
  }

  if (data.appendixCaptures.length > 0) {
    lines.push("## Appendix: Surface Captures", "")
    for (const visual of data.appendixCaptures) {
      lines.push(`![${visual.caption}](${visual.file})`, "", `_${visual.caption} (\`${visual.sha256.slice(0, 16)}\`)_`, "")
    }
  }

  return lines.join("\n")
}

const findBrowserExecutable = Effect.fnUntraced(function* (configDir: string) {
  if (process.env.OPENCYBER_TEST_BROWSER !== undefined) {
    const fromEnv = process.env.OPENCYBER_TEST_BROWSER.trim()
    return fromEnv && existsSync(fromEnv) ? fromEnv : undefined
  }

  const configFile = path.join(configDir, "opencyber-browser.jsonc")
  if (existsSync(configFile)) {
    const raw = yield* Effect.promise(() => Bun.file(configFile).text()).pipe(Effect.orElseSucceed(() => ""))
    const match = /"executable"\s*:\s*"([^"]*)"/.exec(raw)
    if (match) {
      const configured = match[1]!.trim()
      return configured && existsSync(configured) ? configured : undefined
    }
  }

  const candidates =
    process.platform === "win32"
      ? [
          "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
          "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
          "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
          "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
        ]
      : process.platform === "darwin"
        ? [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
          ]
        : [
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
            "/usr/bin/google-chrome",
            "/usr/bin/google-chrome-stable",
          ]

  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate
  }
  return undefined
})

const printHtmlToPdf = (browser: string, htmlPath: string, pdfPath: string) =>
  Effect.tryPromise(async () => {
    let timedOut = false
    const child = Bun.spawn(
      [
        browser,
        "--headless",
        "--disable-gpu",
        "--no-pdf-header-footer",
        `--print-to-pdf=${pdfPath}`,
        pathToFileURL(htmlPath).href,
      ],
      { stdout: "ignore", stderr: "ignore" },
    )
    const timer = setTimeout(() => {
      timedOut = true
      if (child.exitCode === null) child.kill()
    }, 30_000)
    try {
      const exit = await child.exited
      if (timedOut) return { ok: false, error: "browser exceeded the 30000 ms PDF deadline" }
      if (exit !== 0) return { ok: false, error: `browser exited with code ${exit}` }
      if (!existsSync(pdfPath)) return { ok: false, error: "browser did not create report.pdf" }
      return { ok: true }
    } finally {
      clearTimeout(timer)
    }
  }).pipe(
    Effect.catch((error) =>
      Effect.succeed({ ok: false as const, error: error instanceof Error ? error.message : String(error) }),
    ),
  )
