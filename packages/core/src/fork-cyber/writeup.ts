export * as ForkCyberWriteup from "./writeup.js"

import { Effect, Option, Schema } from "effect"
import { createHash } from "node:crypto"
import { existsSync } from "node:fs"
import { mkdir, rm } from "node:fs/promises"
import path from "node:path"
import { pathToFileURL } from "node:url"
import { ForkCyberExport } from "./export.js"
import { ForkCyberFindings } from "./findings.js"
import { ForkCyberPolicy } from "./policy.js"
import { ForkCyberRedaction } from "./redaction.js"
import type { Permission } from "../permission.js"
import type { ForkCyberStore } from "./store.js"

const decodeStringArray = Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Array(Schema.String)))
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
const decodeStoredFinding = Schema.decodeUnknownOption(StoredFindingRow)

const Severity = Schema.Literals(["critical", "high", "medium", "low", "info"])
type Severity = typeof Severity.Type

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

type VisualAsset = {
  readonly file: string
  readonly mime: string
  readonly caption: string
  readonly provenance: "real_capture" | "rendered_evidence"
  readonly sha256: string
  readonly dataUri: string
  readonly bytes: Uint8Array
}

type FindingStatus = "confirmed" | "candidate" | "discarded" | "imported"

type Summary = {
  readonly findings: number
  readonly by_status: Record<FindingStatus, number>
  readonly by_severity: Record<Severity, number>
  readonly evidence: {
    readonly real_captures: number
    readonly rendered_representations: number
  }
}

type NormalizedFinding = {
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
  readonly rawEvidence: readonly { label: string; sha256?: string; text: string }[]
  readonly visuals: VisualAsset[]
}

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
}

const SEVERITY_COLOR: Record<Severity, { bg: string; fg: string; border: string }> = {
  critical: { bg: "#fef2f2", fg: "#b91c1c", border: "#fecaca" },
  high: { bg: "#fff7ed", fg: "#c2410c", border: "#fed7aa" },
  medium: { bg: "#fffbeb", fg: "#b45309", border: "#fde68a" },
  low: { bg: "#eff6ff", fg: "#1d4ed8", border: "#bfdbfe" },
  info: { bg: "#f8fafc", fg: "#475569", border: "#cbd5e1" },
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
    const rawEvidence: Array<{ label: string; sha256?: string; text: string }> = []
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
      const decoded = ForkCyberRedaction.text(Buffer.from(loaded.value.bytes).toString("utf8")).trim()
      if (decoded) {
        rawEvidence.push({
          label: `${loaded.value.kind} (${artifactID.slice(0, 8)})`,
          sha256: loaded.value.sha256,
          text: decoded.slice(0, 6000),
        })
      }
    }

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
    executiveSummary: input.executive_summary?.trim() || buildDefaultSummary(summary),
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

function buildDefaultSummary(summary: Summary) {
  if (summary.findings === 0)
    return "No vulnerability findings were recorded in this engagement. Review the observations and limitations sections for coverage details."
  const parts = (["critical", "high", "medium", "low", "info"] as const)
    .filter((sev) => summary.by_severity[sev] > 0)
    .map((sev) => `${summary.by_severity[sev]} ${sev}`)
  const counts = statusOrder
    .filter((status) => summary.by_status[status] > 0)
    .map((status) => `${summary.by_status[status]} ${status}`)
  return `This assessment recorded ${summary.findings} finding(s) (${parts.join(", ")}; ${counts.join(", ")}). Each finding below includes its recorded status, evidence and recommended remediation; imported findings remain unverified by OpenCyber.`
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

function escapeHtml(value: string) {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;")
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
  const paddingTop = 74
  const height = Math.max(180, paddingTop + wrapped.length * lineHeight + 42)
  const width = 920
  const digestText = input.sha256 ? `SHA-256 ${input.sha256.slice(0, 16)}` : "Archived Evidence"

  const textLines = wrapped
    .map(
      (line, index) =>
        `<text x="24" y="${paddingTop + index * lineHeight}" fill="#e2e8f0" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="12.5" xml:space="preserve">${escapeHtml(line)}</text>`,
    )
    .join("\n")

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">`,
    `<rect width="${width}" height="${height}" rx="10" fill="#0f172a"/>`,
    `<rect x="1" y="1" width="${width - 2}" height="${height - 2}" rx="9" fill="none" stroke="#334155" stroke-width="1"/>`,
    `<rect x="1" y="1" width="${width - 2}" height="44" rx="9" fill="#1e293b"/>`,
    `<circle cx="22" cy="23" r="5" fill="#ef4444"/>`,
    `<circle cx="38" cy="23" r="5" fill="#f59e0b"/>`,
    `<circle cx="54" cy="23" r="5" fill="#22c55e"/>`,
    `<text x="76" y="27" fill="#f8fafc" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="13" font-weight="600">${escapeHtml(input.title.slice(0, 72))}</text>`,
    `<text x="${width - 20}" y="27" text-anchor="end" fill="#94a3b8" font-family="ui-monospace, Menlo, Consolas, monospace" font-size="11">${escapeHtml(input.subtitle.slice(0, 36))}</text>`,
    textLines,
    `<line x1="20" y1="${height - 30}" x2="${width - 20}" y2="${height - 30}" stroke="#1e293b" stroke-width="1"/>`,
    `<text x="24" y="${height - 12}" fill="#64748b" font-family="system-ui, -apple-system, sans-serif" font-size="11">Rendered from archived evidence · ${escapeHtml(digestText)}</text>`,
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

function renderHtml(data: {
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
  const kpiCards = (["critical", "high", "medium", "low", "info"] as const)
    .map((sev) => {
      const c = SEVERITY_COLOR[sev]
      return `<div class="kpi" style="background:${c.bg};border-color:${c.border};color:${c.fg}"><div class="kpi-num">${counts[sev]}</div><div class="kpi-label">${sev.toUpperCase()}</div></div>`
    })
    .join("")
  const statusRows = statusOrder
    .map((status) => `<tr><td>${statusLabels[status]}</td><td>${data.summary.by_status[status]}</td></tr>`)
    .join("")
  const evidenceRows = `<tr><td>Real captures</td><td>${data.summary.evidence.real_captures}</td></tr>
    <tr><td>Rendered evidence representations</td><td>${data.summary.evidence.rendered_representations}</td></tr>`

  const summaryRows = data.findings
    .map((f) => {
      const c = SEVERITY_COLOR[f.severity]
      return `<tr>
        <td><a href="#${escapeHtml(f.code)}"><strong>${escapeHtml(f.code)}</strong></a></td>
        <td><a href="#${escapeHtml(f.code)}">${escapeHtml(f.title)}</a></td>
        <td><span class="badge" style="background:${c.bg};color:${c.fg};border-color:${c.border}">${f.severity.toUpperCase()}</span></td>
        <td>${escapeHtml(f.status)}</td>
        <td>${f.cvssScore !== undefined ? f.cvssScore.toFixed(1) : "—"}</td>
        <td><code>${escapeHtml(f.asset ?? "—")}</code></td>
      </tr>`
    })
    .join("")

  const findingCards = data.findings
    .map((f) => {
      const c = SEVERITY_COLOR[f.severity]
      const visualsHtml = f.visuals
        .map((v) => {
          const pill =
            v.provenance === "real_capture" ? "Real Surface Capture" : "Rendered from Archived Evidence"
          return `<figure class="evidence-fig">
            <img src="${v.dataUri}" alt="${escapeHtml(v.caption)}" />
            <figcaption><span>${escapeHtml(v.caption)}</span><span class="prov">${pill} · ${escapeHtml(v.sha256.slice(0, 12))}</span></figcaption>
          </figure>`
        })
        .join("")

      const rawHtml = f.rawEvidence
        .map(
          (ev) => `<div class="raw-block"><div class="raw-head">${escapeHtml(ev.label)}${ev.sha256 ? ` · ${escapeHtml(ev.sha256.slice(0, 12))}` : ""}</div><pre>${escapeHtml(ev.text)}</pre></div>`,
        )
        .join("")

      const refsHtml =
        f.references.length > 0
          ? `<h4>References</h4><ul>${f.references.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}</ul>`
          : ""

      return `<article class="finding" id="${escapeHtml(f.code)}">
        <header class="finding-head">
          <div>
            <span class="code">${escapeHtml(f.code)}</span>
            <h3>${escapeHtml(f.title)}</h3>
          </div>
          <div class="finding-badges">
            <span class="badge" style="background:${c.bg};color:${c.fg};border-color:${c.border}">${f.severity.toUpperCase()}</span>
            ${f.cvssScore !== undefined ? `<span class="meta-pill">CVSS ${f.cvssScore.toFixed(1)}</span>` : ""}
            ${f.cwe ? `<span class="meta-pill">${escapeHtml(f.cwe)}</span>` : ""}
            <span class="meta-pill">${escapeHtml(f.status)}</span>
            ${f.sourceStatus ? `<span class="meta-pill">source: ${escapeHtml(f.sourceStatus)}</span>` : ""}
          </div>
        </header>
        <div class="finding-meta">
          ${f.asset ? `<div><strong>Asset:</strong> <code>${escapeHtml(f.asset)}</code></div>` : ""}
          ${f.cvssVector ? `<div><strong>Vector:</strong> <code>${escapeHtml(f.cvssVector)}</code></div>` : ""}
        </div>
        ${f.rationale ? `<h4>Description</h4><p class="prose">${escapeHtml(f.rationale)}</p>` : ""}
        ${f.impact ? `<h4>Security Impact</h4><p class="prose">${escapeHtml(f.impact)}</p>` : ""}
        ${f.reproduction ? `<h4>Reproduction Steps</h4><p class="prose">${escapeHtml(f.reproduction)}</p>` : ""}
        ${
          f.expected || f.observed || f.controls
            ? `<h4>Validation Details</h4><ul>
              ${f.expected ? `<li><strong>Expected:</strong> ${escapeHtml(f.expected)}</li>` : ""}
              ${f.observed ? `<li><strong>Observed:</strong> ${escapeHtml(f.observed)}</li>` : ""}
              ${f.controls ? `<li><strong>Controls:</strong> ${escapeHtml(f.controls)}</li>` : ""}
            </ul>`
            : ""
        }
        ${visualsHtml ? `<h4>Visual Evidence</h4>${visualsHtml}` : ""}
        ${rawHtml ? `<h4>Raw Evidence</h4>${rawHtml}` : ""}
        ${f.remediation ? `<h4>Remediation</h4><p class="prose">${escapeHtml(f.remediation)}</p>` : ""}
        ${refsHtml}
      </article>`
    })
    .join("")

  const appendixHtml =
    data.appendixCaptures.length > 0
      ? `<section><h2>Appendix: Surface Captures</h2>${data.appendixCaptures
          .map(
            (v) => `<figure class="evidence-fig"><img src="${v.dataUri}" alt="${escapeHtml(v.caption)}" /><figcaption><span>${escapeHtml(v.caption)}</span><span class="prov">Real Surface Capture · ${escapeHtml(v.sha256.slice(0, 12))}</span></figcaption></figure>`,
          )
          .join("")}</section>`
      : ""

  const notesHtml =
    data.notes.length > 0
      ? `<section><h2>Assessment Log &amp; Blockers</h2><ul class="log-list">${data.notes
          .map((n) => `<li><code>#${n.seq}</code> <span class="muted">${escapeHtml(n.created)}</span> — ${escapeHtml(n.text)}</li>`)
          .join("")}</ul></section>`
      : ""

  const limitsHtml =
    data.limitations.length > 0
      ? `<section><h2>Scope &amp; Limitations</h2><ul>${data.limitations.map((l) => `<li>${escapeHtml(l)}</li>`).join("")}</ul></section>`
      : ""

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${escapeHtml(data.meta.title)}</title>
<style>
  :root { --ink:#0f172a; --muted:#475569; --line:#e2e8f0; --bg:#ffffff; --soft:#f8fafc; --code-bg:#0f172a; --code-fg:#e2e8f0; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; color:var(--ink); background:var(--bg); line-height:1.58; }
  .wrap { max-width: 980px; margin: 0 auto; padding: 40px 32px 72px; }
  .cover { border-bottom: 2px solid var(--ink); padding-bottom: 24px; margin-bottom: 32px; }
  .eyebrow { font-size: 12px; font-weight: 700; letter-spacing: .1em; text-transform: uppercase; color: #b91c1c; margin-bottom: 8px; }
  h1 { margin: 0 0 12px; font-size: 32px; line-height: 1.15; letter-spacing: -.02em; }
  h2 { margin: 36px 0 14px; font-size: 20px; border-bottom: 1px solid var(--line); padding-bottom: 6px; }
  h3 { margin: 4px 0 0; font-size: 18px; line-height: 1.25; }
  h4 { margin: 18px 0 6px; font-size: 13px; text-transform: uppercase; letter-spacing: .05em; color: var(--muted); }
  .meta-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-top: 16px; }
  .meta-item { background: var(--soft); border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; font-size: 13px; }
  .meta-item span { display: block; font-size: 11px; text-transform: uppercase; letter-spacing: .05em; color: var(--muted); }
  .kpis { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 10px; margin: 18px 0 24px; }
  .kpi { border: 1px solid; border-radius: 10px; padding: 14px 12px; text-align: center; }
  .kpi-num { font-size: 28px; font-weight: 700; line-height: 1.1; }
  .kpi-label { font-size: 11px; font-weight: 700; letter-spacing: .06em; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 13.5px; margin: 12px 0 24px; }
  th, td { border-bottom: 1px solid var(--line); padding: 9px 10px; text-align: left; vertical-align: top; }
  th { background: var(--soft); font-size: 11.5px; text-transform: uppercase; letter-spacing: .05em; color: var(--muted); }
  a { color: inherit; text-decoration: none; }
  a:hover { text-decoration: underline; }
  .badge { display: inline-block; padding: 2px 9px; border-radius: 999px; border: 1px solid; font-size: 11px; font-weight: 700; letter-spacing: .04em; }
  .meta-pill { display: inline-block; padding: 2px 8px; border-radius: 999px; background: var(--soft); border: 1px solid var(--line); font-size: 11px; color: var(--muted); font-weight: 600; }
  .finding { border: 1px solid var(--line); border-radius: 12px; padding: 22px 24px; margin: 20px 0; background: #fff; break-inside: avoid; }
  .finding-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; border-bottom: 1px solid var(--line); padding-bottom: 14px; }
  .code { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 12px; color: var(--muted); font-weight: 600; }
  .finding-badges { display: flex; flex-wrap: wrap; gap: 6px; justify-content: flex-end; }
  .finding-meta { display: flex; flex-wrap: wrap; gap: 18px; margin-top: 10px; font-size: 13px; color: var(--muted); }
  .prose { margin: 0 0 8px; white-space: pre-wrap; font-size: 14px; }
  .evidence-fig { margin: 12px 0 18px; border: 1px solid var(--line); border-radius: 10px; overflow: hidden; background: var(--soft); break-inside: avoid; }
  .evidence-fig img { display: block; width: 100%; height: auto; max-height: 620px; object-fit: contain; background: #0f172a; }
  .evidence-fig figcaption { display: flex; justify-content: space-between; gap: 12px; padding: 8px 12px; font-size: 12px; color: var(--muted); border-top: 1px solid var(--line); }
  .prov { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 11px; white-space: nowrap; }
  .raw-block { margin: 10px 0 14px; border: 1px solid #334155; border-radius: 8px; overflow: hidden; break-inside: avoid; }
  .raw-head { background: #1e293b; color: #cbd5e1; padding: 6px 12px; font-size: 11.5px; font-family: ui-monospace, Menlo, Consolas, monospace; }
  pre { margin: 0; padding: 12px 14px; background: var(--code-bg); color: var(--code-fg); font-size: 12px; line-height: 1.45; overflow-x: auto; white-space: pre-wrap; word-break: break-word; }
  code { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: .92em; }
  .muted { color: var(--muted); }
  .log-list li { margin-bottom: 6px; font-size: 13.5px; }
  @page { size: A4; margin: 14mm; }
  @media print {
    .wrap { max-width: none; padding: 0; }
    .finding { page-break-inside: avoid; }
    .evidence-fig { page-break-inside: avoid; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header class="cover">
    <div class="eyebrow">OpenCyber Security Assessment Report</div>
    <h1>${escapeHtml(data.meta.title)}</h1>
    <div class="meta-grid">
      <div class="meta-item"><span>Target</span><strong>${escapeHtml(data.meta.target)}</strong></div>
      <div class="meta-item"><span>Date</span><strong>${escapeHtml(data.meta.date)}</strong></div>
      <div class="meta-item"><span>Author</span><strong>${escapeHtml(data.meta.author)}</strong></div>
      <div class="meta-item"><span>Engagement</span><code>${escapeHtml(data.meta.owner)}</code></div>
    </div>
  </header>

  <section>
    <h2>Executive Summary</h2>
    <p class="prose">${escapeHtml(data.meta.executiveSummary)}</p>
    <div class="kpis">${kpiCards}</div>
  </section>

  <section>
    <h2>Findings Summary</h2>
    ${
      data.findings.length === 0
        ? '<p class="muted">No findings recorded.</p>'
        : `<table><thead><tr><th>ID</th><th>Title</th><th>Severity</th><th>Status</th><th>CVSS</th><th>Asset</th></tr></thead><tbody>${summaryRows}</tbody></table>`
    }
    <h3>Findings by Status</h3>
    <table><thead><tr><th>Status</th><th>Count</th></tr></thead><tbody>${statusRows}</tbody></table>
    <h3>Evidence Summary</h3>
    <table><thead><tr><th>Evidence type</th><th>Count</th></tr></thead><tbody>${evidenceRows}</tbody></table>
  </section>

  <section>
    <h2>Detailed Findings</h2>
    ${findingCards || '<p class="muted">No findings recorded.</p>'}
  </section>

  ${notesHtml}
  ${limitsHtml}
  ${appendixHtml}
</div>
</body>
</html>`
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
