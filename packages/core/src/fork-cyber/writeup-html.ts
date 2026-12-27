// The report follows the layout consultancies use for their deliverables: cover, contents, numbered chapters, one
// page per finding, and appendices with the ratings and the evidence index. It has to stay a single offline file,
// so it only uses fonts the reader already has.

export type Severity = "critical" | "high" | "medium" | "low" | "info"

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

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const

const SEVERITY: Record<Severity, { label: string; color: string; score: string; meaning: string }> = {
  critical: {
    label: "Critical",
    color: "#7d1128",
    score: "9.0 to 10.0",
    meaning: "Gives an attacker control of the system or its data with little or no effort. Fix immediately.",
  },
  high: {
    label: "High",
    color: "#c62f3b",
    score: "7.0 to 8.9",
    meaning: "Exposes or changes sensitive data, or bypasses a main security control. Fix as a priority.",
  },
  medium: {
    label: "Medium",
    color: "#d9812e",
    score: "4.0 to 6.9",
    meaning: "Has limited impact alone, or needs specific conditions. Plan the fix.",
  },
  low: {
    label: "Low",
    color: "#c2a93a",
    score: "0.1 to 3.9",
    meaning: "Gives an attacker little on its own, but can help another attack.",
  },
  info: {
    label: "Informational",
    color: "#8b8f95",
    score: "None",
    meaning: "Has no direct impact, or no severity was recorded.",
  },
}

const STATUS: Record<FindingStatus, { label: string; meaning: string }> = {
  confirmed: { label: "Confirmed", meaning: "Validated with recorded evidence and supported by an independent review." },
  candidate: { label: "Candidate", meaning: "Recorded, but not validated yet. Treat it as unproven." },
  discarded: { label: "Discarded", meaning: "Tested and ruled out." },
  imported: { label: "Imported", meaning: "Taken from another source. OpenCyber has not verified it." },
}

// The pixel wordmark in colors that hold up on white paper.
const WORDMARK = `<svg class="wordmark" viewBox="0 0 43 7" shape-rendering="crispEdges" role="img" aria-label="OpenCyber"><path fill="#d6d6d6" d="M1 2h2v1h-2zM6 2h2v1h-2zM11 2h2v1h-2zM1 3h2v1h-2zM6 3h2v1h-2zM1 4h2v1h-2zM6 4h2v1h-2z"/><path fill="#6b6b6b" d="M0 1h4v1h-4zM5 1h4v1h-4zM10 1h4v1h-4zM15 1h4v1h-4zM0 2h1v1h-1zM3 2h1v1h-1zM5 2h1v1h-1zM8 2h1v1h-1zM10 2h1v1h-1zM13 2h1v1h-1zM15 2h1v1h-1zM18 2h1v1h-1zM0 3h1v1h-1zM3 3h1v1h-1zM5 3h1v1h-1zM8 3h1v1h-1zM10 3h4v1h-4zM15 3h1v1h-1zM18 3h1v1h-1zM0 4h1v1h-1zM3 4h1v1h-1zM5 4h1v1h-1zM8 4h1v1h-1zM10 4h1v1h-1zM15 4h1v1h-1zM18 4h1v1h-1zM0 5h4v1h-4zM5 5h4v1h-4zM10 5h4v1h-4zM15 5h1v1h-1zM18 5h1v1h-1zM5 6h1v1h-1z"/><path fill="#f0d5d8" d="M31 2h2v1h-2zM36 2h2v1h-2zM31 3h2v1h-2zM31 4h2v1h-2z"/><path fill="#b4232d" d="M30 0h1v1h-1zM20 1h4v1h-4zM25 1h1v1h-1zM28 1h1v1h-1zM30 1h4v1h-4zM35 1h4v1h-4zM40 1h3v1h-3zM20 2h1v1h-1zM25 2h1v1h-1zM28 2h1v1h-1zM30 2h1v1h-1zM33 2h1v1h-1zM35 2h1v1h-1zM38 2h1v1h-1zM40 2h1v1h-1zM20 3h1v1h-1zM25 3h1v1h-1zM28 3h1v1h-1zM30 3h1v1h-1zM33 3h1v1h-1zM35 3h4v1h-4zM40 3h1v1h-1zM20 4h1v1h-1zM25 4h4v1h-4zM30 4h1v1h-1zM33 4h1v1h-1zM35 4h1v1h-1zM40 4h1v1h-1zM20 5h4v1h-4zM28 5h1v1h-1zM30 5h4v1h-4zM35 5h4v1h-4zM40 5h1v1h-1zM25 6h3v1h-3z"/></svg>`

export function escapeHtml(value: string) {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;")
}

// The page footer repeats the title through CSS `content`, where HTML escaping does not apply.
function cssString(value: string) {
  return `"${value.replace(/[^\p{L}\p{N} .,:/()-]/gu, (char) => `\\${char.codePointAt(0)!.toString(16)} `)}"`
}

function severityMark(severity: Severity) {
  return `<span class="mark" style="background:${SEVERITY[severity].color}"></span>${SEVERITY[severity].label}`
}

function rows(items: readonly (readonly [string, string | undefined])[]) {
  return items.flatMap(([name, value]) => (value ? [`<tr><th>${name}</th><td>${value}</td></tr>`] : [])).join("")
}

function evidenceFigure(evidence: RawEvidence, caption: string) {
  return `<figure>${
    evidence.exchange
      ? `<div class="exchange"><pre>${escapeHtml(evidence.exchange.request)}</pre><pre>${escapeHtml(evidence.exchange.response)}</pre></div>`
      : `<pre>${escapeHtml(evidence.text)}</pre>`
  }<figcaption>${caption}. ${escapeHtml(evidence.exchange?.summary ?? evidence.label)}.</figcaption></figure>`
}

function findingPage(finding: NormalizedFinding) {
  const captures = finding.visuals.filter((visual) => visual.provenance === "real_capture")
  const block = (title: string, value: string | undefined) =>
    value ? `<h4>${title}</h4><p class="prose">${escapeHtml(value)}</p>` : ""
  return `<article class="finding" id="${escapeHtml(finding.code)}">
    <h3>${escapeHtml(finding.title)}</h3>
    <div class="fields">
      <table>${rows([
        ["Finding", finding.code],
        ["Status", STATUS[finding.status].label],
        ["Declared by source", finding.sourceStatus ? STATUS[finding.sourceStatus].label : undefined],
        ["Asset", finding.asset ? `<code>${escapeHtml(finding.asset)}</code>` : undefined],
      ])}</table>
      <table>${rows([
        ["Severity", severityMark(finding.severity)],
        ["CVSS", finding.cvssScore === undefined ? undefined : finding.cvssScore.toFixed(1)],
        ["Vector", finding.cvssVector ? `<code>${escapeHtml(finding.cvssVector)}</code>` : undefined],
        ["Weakness", finding.cwe ? escapeHtml(finding.cwe) : undefined],
      ])}</table>
    </div>
    ${block("Impact", finding.impact)}
    ${finding.rationale === finding.impact ? "" : block("Description", finding.rationale)}
    ${block("Recommendation", finding.remediation)}
    ${
      finding.expected || finding.observed || finding.controls
        ? `<h4>Validation</h4><table class="validation">${rows([
            ["Expected", finding.expected && escapeHtml(finding.expected)],
            ["Observed", finding.observed && escapeHtml(finding.observed)],
            ["Control", finding.controls && escapeHtml(finding.controls)],
          ])}</table>`
        : ""
    }
    ${block("Steps to reproduce", finding.reproduction)}
    ${
      finding.rawEvidence.length + captures.length > 0
        ? `<h4>Evidence</h4>${finding.rawEvidence
            .map((evidence, index) => evidenceFigure(evidence, `Figure ${finding.code}.${index + 1}`))
            .join("")}${captures
            .map((visual, index) => captureFigure(visual, `Figure ${finding.code}.${finding.rawEvidence.length + index + 1}`))
            .join("")}`
        : ""
    }
    ${
      finding.references.length > 0
        ? `<h4>References</h4><ul>${finding.references.map((reference) => `<li>${escapeHtml(reference)}</li>`).join("")}</ul>`
        : ""
    }
  </article>`
}

function captureFigure(visual: VisualAsset, caption: string) {
  return `<figure><img src="${visual.dataUri}" alt="${escapeHtml(visual.caption)}" /><figcaption>${caption}. ${escapeHtml(visual.caption)}.</figcaption></figure>`
}

export function renderHtml(data: {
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
  const reported = data.findings.filter((finding) => finding.status !== "discarded")
  const discarded = data.findings.filter((finding) => finding.status === "discarded")
  const confirmed = reported.filter((finding) => finding.status === "confirmed")
  const fixes = reported.filter((finding) => finding.remediation)
  const link = (finding: NormalizedFinding, text: string) =>
    `<a href="#${escapeHtml(finding.code)}">${escapeHtml(text)}</a>`
  const none = '<p class="muted">No findings recorded.</p>'

  const evidenceIndex = data.findings.flatMap((finding) => [
    ...finding.rawEvidence.map((item) => ({ code: finding.code, label: item.label, sha256: item.sha256 })),
    ...finding.visuals
      .filter((visual) => visual.provenance === "real_capture")
      .map((visual) => ({ code: finding.code, label: visual.caption, sha256: visual.sha256 as string | undefined })),
  ])

  const chapters = [
    {
      id: "summary",
      title: "Executive summary",
      body: `${data.meta.executiveSummary
        .split(/\n{2,}/)
        .map((paragraph) => `<p class="prose">${escapeHtml(paragraph)}</p>`)
        .join("")}
      ${
        confirmed.length > 0
          ? `<h3>Key findings</h3><ol class="key">${confirmed
              .map(
                (finding) =>
                  `<li><strong>${link(finding, finding.title)}</strong> <span class="muted">${finding.code}, ${SEVERITY[finding.severity].label.toLowerCase()}</span>${finding.impact ? `<br />${escapeHtml(finding.impact)}` : ""}</li>`,
              )
              .join("")}</ol>`
          : ""
      }`,
    },
    {
      id: "results",
      title: "Results",
      body: `<div class="fields">
        <table><caption>Assessment</caption>${rows([
          ["Target", escapeHtml(data.meta.target)],
          ["Date", escapeHtml(data.meta.date)],
          ["Prepared by", escapeHtml(data.meta.author)],
          ["Record", `<code>${escapeHtml(data.meta.owner)}</code>`],
        ])}</table>
        <table><caption>Findings by status</caption>${(["confirmed", "candidate", "discarded", "imported"] as const)
          .map((status) => `<tr><td>${STATUS[status].label}</td><td>${data.summary.by_status[status]}</td></tr>`)
          .join("")}</table>
      </div>
      <table class="breakdown"><caption>Findings by severity</caption>${SEVERITIES.map((severity) => {
        const count = reported.filter((finding) => finding.severity === severity).length
        return `<tr><td>${SEVERITY[severity].label}</td><td>${count}</td><td>${`<span class="mark" style="background:${SEVERITY[severity].color}"></span>`.repeat(count)}</td></tr>`
      }).join("")}</table>
      <h3>List of findings</h3>
      ${
        reported.length === 0
          ? none
          : `<table class="list"><thead><tr><th>ID</th><th>Finding</th><th>Severity</th><th>CVSS</th><th>Status</th></tr></thead><tbody>${reported
              .map(
                (finding) =>
                  `<tr><td>${finding.code}</td><td>${link(finding, finding.title)}</td><td class="nowrap">${severityMark(finding.severity)}</td><td>${finding.cvssScore?.toFixed(1) ?? ""}</td><td>${STATUS[finding.status].label}</td></tr>`,
              )
              .join("")}</tbody></table>`
      }
      ${
        fixes.length > 0
          ? `<h3>Recommendations, in order of priority</h3><table class="list"><thead><tr><th>ID</th><th>What to do</th></tr></thead><tbody>${fixes
              .map((finding) => `<tr><td>${link(finding, finding.code)}</td><td>${escapeHtml(finding.remediation!)}</td></tr>`)
              .join("")}</tbody></table>`
          : ""
      }`,
    },
    {
      id: "findings",
      title: "Findings in detail",
      body: reported.map(findingPage).join("") || none,
    },
    ...(discarded.length > 0
      ? [
          {
            id: "ruled-out",
            title: "Tested and ruled out",
            body: `<p>These hypotheses were tested and did not hold. They are listed so nobody has to test them again.</p>
            <table class="list"><thead><tr><th>ID</th><th>Hypothesis</th><th>Why it was ruled out</th></tr></thead><tbody>${discarded
              .map(
                (finding) =>
                  `<tr id="${finding.code}"><td>${finding.code}</td><td>${escapeHtml(finding.title)}</td><td>${escapeHtml(finding.rationale)}</td></tr>`,
              )
              .join("")}</tbody></table>`,
          },
        ]
      : []),
    ...(data.limitations.length > 0
      ? [
          {
            id: "limitations",
            title: "Scope and limitations",
            body: `<ul>${data.limitations.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>`,
          },
        ]
      : []),
  ].map((chapter, index) => ({ ...chapter, number: String(index + 1) }))

  const appendices = [
    {
      id: "ratings",
      title: "Ratings used in this report",
      body: `<table class="list"><thead><tr><th>Severity</th><th>CVSS</th><th>Meaning</th></tr></thead><tbody>${SEVERITIES.map(
        (severity) =>
          `<tr><td class="nowrap">${severityMark(severity)}</td><td class="nowrap">${SEVERITY[severity].score}</td><td>${SEVERITY[severity].meaning}</td></tr>`,
      ).join("")}</tbody></table>
      <table class="list"><thead><tr><th>Status</th><th>Meaning</th></tr></thead><tbody>${Object.values(STATUS)
        .map((status) => `<tr><td>${status.label}</td><td>${status.meaning}</td></tr>`)
        .join("")}</tbody></table>`,
    },
    {
      id: "evidence",
      title: "Evidence index",
      body: `<table class="counts"><tbody><tr><td>Real captures</td><td>${data.summary.evidence.real_captures}</td></tr><tr><td>Rendered evidence representations</td><td>${data.summary.evidence.rendered_representations}</td></tr></tbody></table>
      ${
        evidenceIndex.length > 0
          ? `<p>The SHA-256 hash identifies the original record in the evidence archive. In this document, credentials are redacted and connection headers are left out. The original keeps both.</p>
          <table class="list"><thead><tr><th>Finding</th><th>Record</th><th>SHA-256</th></tr></thead><tbody>${evidenceIndex
            .map(
              (item) =>
                `<tr><td>${item.code}</td><td>${escapeHtml(item.label)}</td><td><code class="hash">${escapeHtml(item.sha256 ?? "Not recorded")}</code></td></tr>`,
            )
            .join("")}</tbody></table>`
          : ""
      }`,
    },
    ...(data.appendixCaptures.length > 0
      ? [
          {
            id: "captures",
            title: "Surface captures",
            body: data.appendixCaptures.map((visual, index) => captureFigure(visual, `Figure C.${index + 1}`)).join(""),
          },
        ]
      : []),
    ...(data.notes.length > 0
      ? [
          {
            id: "log",
            title: "Assessment log",
            body: `<table class="list"><thead><tr><th>#</th><th>Recorded</th><th>Note</th></tr></thead><tbody>${data.notes
              .map(
                (note) =>
                  `<tr><td>${note.seq}</td><td class="nowrap">${escapeHtml(note.created.slice(0, 16).replace("T", " "))}</td><td class="prose">${escapeHtml(note.text)}</td></tr>`,
              )
              .join("")}</tbody></table>`,
          },
        ]
      : []),
  ].map((appendix, index) => ({ ...appendix, number: String.fromCharCode(65 + index) }))

  const sections = [...chapters, ...appendices]

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${escapeHtml(data.meta.title)}</title>
<style>
  :root { --ink:#17181a; --muted:#63666b; --rule:#c9cbce; --soft:#f6f6f4; --red:#b4232d; }
  * { box-sizing: border-box; }
  body { margin:0; background:#dfe0e1; color:var(--ink); font:10pt/1.5 "Helvetica Neue", Helvetica, Arial, sans-serif; -webkit-print-color-adjust:exact; print-color-adjust:exact; }
  .sheet { position:relative; width:210mm; min-height:297mm; margin:8mm auto; padding:22mm 22mm 24mm 28mm; background:#fff; }
  a { color:inherit; text-decoration:none; }
  a:hover { text-decoration:underline; }
  p { margin:0 0 3mm; max-width:150mm; }
  .prose { white-space:pre-wrap; overflow-wrap:anywhere; }
  .muted { color:var(--muted); }
  .nowrap { white-space:nowrap; }
  code, pre { font-family:Consolas, Menlo, "DejaVu Sans Mono", monospace; }
  code { font-size:.95em; overflow-wrap:anywhere; }

  .cover { display:flex; flex-direction:column; }
  .wordmark { width:52mm; }
  .cover h1 { margin:62mm 0 0; font-size:34pt; line-height:1.08; letter-spacing:-.02em; overflow-wrap:anywhere; }
  .cover .kind { margin:4mm 0 0; font-size:15pt; color:var(--red); }
  .cover table { align-self:flex-start; width:auto; margin-top:auto; }
  .cover th { padding-right:10mm; }
  .cover .notice { margin:10mm 0 0; font-size:8.5pt; color:var(--muted); }

  h2 { display:flex; gap:7mm; margin:0 0 8mm; padding-bottom:2.5mm; border-bottom:.35mm solid var(--ink); font-size:18pt; line-height:1.2; letter-spacing:-.01em; }
  h3 { margin:9mm 0 3mm; font-size:12.5pt; line-height:1.3; break-after:avoid; }
  h4 { margin:5mm 0 1mm; font-size:10pt; color:var(--red); break-after:avoid; }

  .contents ol { margin:0; padding:0; list-style:none; }
  .contents li a { display:grid; grid-template-columns:12mm 1fr auto; padding:1.3mm 0; font-weight:700; }
  .contents li li a { font-weight:400; grid-template-columns:16mm 1fr auto; padding-left:12mm; }
  .contents .appendix { margin-top:6mm; }

  table { width:100%; margin:0 0 5mm; border-collapse:collapse; font-size:9.5pt; }
  th, td { padding:1.25mm 4mm 1.25mm 0; text-align:left; vertical-align:top; }
  caption { padding-bottom:1.5mm; text-align:left; font-weight:700; color:var(--red); }
  .fields { display:grid; grid-template-columns:minmax(0, 1fr) minmax(0, 1.1fr); gap:0 8mm; align-items:start; }
  .fields th { width:24mm; }
  .fields code { font-size:8pt; }
  .list { margin-bottom:8mm; }
  .list thead th { border-bottom:.35mm solid var(--ink); }
  .list tbody td { border-bottom:.2mm solid var(--rule); }
  .list td:first-child { white-space:nowrap; }
  .list tr { break-inside:avoid; }
  .breakdown { width:auto; margin-top:5mm; }
  .breakdown td:first-child, .counts td:first-child { width:36mm; }
  .breakdown td:nth-child(2) { width:9mm; font-weight:700; }
  .counts { width:auto; }
  .counts td:first-child { width:70mm; }
  .validation th { width:24mm; }
  .hash { font-size:7.5pt; }
  .mark { display:inline-block; width:2.6mm; height:2.6mm; margin-right:1.6mm; }

  .key { margin:0; padding-left:5mm; }
  .key li { margin-bottom:3.5mm; padding-left:1.5mm; }
  ul { margin:0; padding-left:5mm; }
  li { max-width:150mm; margin-bottom:1.8mm; }
  .contents li { max-width:none; margin:0; }

  .finding + .finding { margin-top:16mm; padding-top:12mm; border-top:.35mm solid var(--ink); }
  .finding h3 { margin:0 0 5mm; font-size:16pt; line-height:1.22; letter-spacing:-.01em; }
  .finding .fields { padding-bottom:0; border-bottom:.2mm solid var(--rule); }

  figure { margin:0 0 5mm; }
  pre { margin:0; padding:3mm 4mm; background:var(--soft); font-size:8pt; line-height:1.42; white-space:pre-wrap; overflow-wrap:anywhere; }
  .exchange { display:grid; grid-template-columns:minmax(0, 5fr) minmax(0, 6fr); gap:1mm; }
  figure img { display:block; max-width:100%; max-height:200mm; border:.2mm solid var(--rule); }
  figcaption { margin-top:1.5mm; font-size:8.5pt; color:var(--muted); }

  @media screen and (max-width:820px) {
    .sheet { width:auto; min-height:0; margin:0 0 8px; padding:32px 20px; }
    .cover h1 { margin-top:80px; font-size:26pt; }
    .cover table { margin-top:80px; }
    .fields { grid-template-columns:1fr; }
    .hash { word-break:break-all; }
    .exchange { grid-template-columns:1fr; }
  }

  @page {
    size:A4;
    margin:18mm 22mm 20mm 28mm;
    @bottom-left { content:${cssString(data.meta.title)}; font:8pt Helvetica, Arial, sans-serif; color:#63666b; }
    @bottom-right { content:"Page " counter(page) " of " counter(pages); font:8pt Helvetica, Arial, sans-serif; color:#63666b; }
  }
  @page :first { @bottom-left { content:none; } @bottom-right { content:none; } }
  @media print {
    body { background:none; }
    .sheet { width:auto; min-height:0; margin:0; padding:0; break-before:page; }
    .cover { height:258mm; break-before:auto; }
    .finding + .finding { margin:0; padding:0; border:0; break-before:page; }
    figure { break-inside:avoid; }
  }
</style>
</head>
<body>
<header class="sheet cover">
  ${WORDMARK}
  <h1>${escapeHtml(data.meta.title)}</h1>
  <p class="kind">Security assessment report</p>
  <table>${rows([
    ["Target", escapeHtml(data.meta.target)],
    ["Date", escapeHtml(data.meta.date)],
    ["Prepared by", escapeHtml(data.meta.author)],
  ])}</table>
  <p class="notice">This document describes security weaknesses and how to reproduce them. Share it only with the people who need it to fix them. It reflects the state of the target on the date above.</p>
</header>
<nav class="sheet contents">
  <h2>Contents</h2>
  <ol>${chapters
    .map(
      (chapter) =>
        `<li><a href="#${chapter.id}"><span>${chapter.number}</span><span>${chapter.title}</span></a>${
          chapter.id === "findings" && reported.length > 0
            ? `<ol>${reported.map((finding) => `<li><a href="#${finding.code}"><span>${finding.code}</span><span>${escapeHtml(finding.title)}</span><span>${SEVERITY[finding.severity].label}</span></a></li>`).join("")}</ol>`
            : ""
        }</li>`,
    )
    .join("")}</ol>
  <ol class="appendix">${appendices
    .map((appendix) => `<li><a href="#${appendix.id}"><span>${appendix.number}</span><span>${appendix.title}</span></a></li>`)
    .join("")}</ol>
</nav>
${sections
  .map(
    (section) =>
      `<section class="sheet" id="${section.id}"><h2><span>${section.number}</span><span>${section.title}</span></h2>${section.body}</section>`,
  )
  .join("\n")}
</body>
</html>`
}
