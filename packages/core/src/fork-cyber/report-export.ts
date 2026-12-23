export * as ForkCyberReportExport from "./report-export.js"

type Row = Record<string, unknown>

function rows(value: unknown): Row[] {
  return Array.isArray(value)
    ? value.filter((item): item is Row => typeof item === "object" && item !== null && !Array.isArray(item))
    : []
}

function number(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) ? value : 0
}

function text(value: unknown): string {
  return typeof value === "string" ? value : ""
}

function table(header: string[], body: string[][]) {
  if (body.length === 0) return "_None recorded._"
  return [
    `| ${header.join(" | ")} |`,
    `| ${header.map(() => "---").join(" | ")} |`,
    ...body.map((row) => `| ${row.map((cell) => cell.replaceAll("|", "\\|")).join(" | ")} |`),
  ].join("\n")
}

const statusOrder = ["confirmed", "candidate", "discarded", "imported"] as const
const statusLabels: Record<(typeof statusOrder)[number], string> = {
  confirmed: "Confirmed",
  candidate: "Candidate",
  discarded: "Discarded",
  imported: "Imported",
}

// The report projection already owns counts and limitations. This formatter only changes the shape.
export function markdown(report: Row) {
  const tasks = rows(report.tasks).map((row) => [text(row.status), String(number(row.count))])
  const summary = report.summary && typeof report.summary === "object" ? (report.summary as Row) : undefined
  const summaryStatus =
    summary?.by_status && typeof summary.by_status === "object" ? (summary.by_status as Record<string, unknown>) : undefined
  const storedStatus = new Map(rows(report.findings).map((row) => [text(row.status), number(row.count)]))
  const findings = statusOrder.map((status) => [
    statusLabels[status],
    String(summaryStatus ? number(summaryStatus[status]) : (storedStatus.get(status) ?? 0)),
  ])
  const severity = rows(report.findings_by_severity).map((row) => [text(row.severity), String(number(row.count))])
  const evidence =
    summary?.evidence && typeof summary.evidence === "object" ? (summary.evidence as Row) : undefined
  const coverage = report.coverage && typeof report.coverage === "object" ? (report.coverage as Row) : {}
  const coverageItems = rows(coverage.items).map((row) => [
    text(row.asset),
    text(row.phase),
    text(row.status),
    text(row.outcome),
    String(number(row.completed_executions)),
    String(number(row.evidence_count)),
  ])
  const validation = report.validation_coverage && typeof report.validation_coverage === "object"
    ? (report.validation_coverage as Row)
    : {}
  const obligation = report.obligation_coverage && typeof report.obligation_coverage === "object"
    ? (report.obligation_coverage as Row)
    : {}
  const obligationCoverage = obligation.coverage && typeof obligation.coverage === "object"
    ? (obligation.coverage as Row)
    : {}
  const surfaceCells = rows(obligationCoverage.cells).map((row) => [
    text(row.locator),
    text(row.class),
    String(number(row.applicable)),
    String(number(row.tested)),
    String(number(row.supported)),
    String(number(row.refuted)),
    String(number(row.observed)),
    String(number(row.inconclusive)),
    String(number(row.unknown)),
    String(number(row.blocked)),
    String(number(row.not_started)),
    String(number(row.applicable) - number(row.tested)),
  ])
  const unknownRows = obligation.unknowns && typeof obligation.unknowns === "object"
    ? rows((obligation.unknowns as Row).items)
    : []
  const unknowns = unknownRows.map((row) => [
    text(row.asset),
    text(row.class),
    text(row.reason),
    text(row.blocker),
    text(row.next_action),
  ])
  const limitations = Array.isArray(report.limitations)
    ? report.limitations.filter((item): item is string => typeof item === "string")
    : []

  return [
    "# OpenCyber assessment report",
    "",
    "This projection derives from recorded executions, tasks and evidence. It is not a claim of complete coverage.",
    "",
    "## Findings by status",
    "",
    table(["Status", "Count"], findings),
    "",
    "## Findings by severity",
    "",
    table(["Severity", "Count"], severity),
    "",
    ...(evidence
      ? [
          "## Evidence by provenance",
          "",
          table(
            ["Evidence type", "Count"],
            [
              ["Real captures", String(number(evidence.real_captures))],
              ["Rendered evidence representations", String(number(evidence.rendered_representations))],
            ],
          ),
          "",
        ]
      : []),
    "## Tasks by status",
    "",
    table(["Status", "Count"], tasks),
    "",
    "## Validation coverage",
    "",
    `- Total validation tasks: ${number(validation.total_tasks)}`,
    `- Completed: ${number(validation.completed_tasks)}`,
    `- Supported: ${number(validation.supported_tasks)}`,
    `- Tasks with confirmation evidence: ${number(validation.tasks_with_confirmation_evidence)}`,
    `- Confirmation evidence records: ${number(validation.confirmation_evidence_count)}`,
    "",
    "## Planned coverage",
    "",
    table(["Asset", "Phase", "Status", "Outcome", "Executions", "Evidence"], coverageItems),
    "",
    "## Obligation coverage",
    "",
    table(
      [
        "Asset",
        "Class",
        "Applicable",
        "Tested",
        "Supported",
        "Refuted",
        "Observed",
        "Inconclusive",
        "Unknown",
        "Blocked",
        "Not started",
        "Gap",
      ],
      surfaceCells,
    ),
    "",
    "## Unknown coverage",
    "",
    table(["Asset", "Class", "Reason", "Blocker", "Next action"], unknowns),
    "",
    "## Limitations",
    "",
    ...(limitations.length ? limitations.map((item) => `- ${item}`) : ["_None recorded._"]),
    "",
  ].join("\n")
}
