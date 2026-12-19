import { expect, test } from "bun:test"
import { Schema } from "effect"
import { compileFunction } from "node:vm"

// Exercise the exact report script shipped to github-script. Only the remote API is substituted.
const workflow = Schema.decodeUnknownSync(
  Schema.Struct({
    jobs: Schema.Struct({
      sync: Schema.Struct({
        outputs: Schema.Struct({
          conflict: Schema.String,
          conflict_ref: Schema.String,
          conflict_files: Schema.String,
        }),
        steps: Schema.Array(
          Schema.Struct({
            name: Schema.optional(Schema.String),
            uses: Schema.optional(Schema.String),
          }),
        ),
      }),
      report: Schema.Struct({
        needs: Schema.String,
        permissions: Schema.Record(Schema.String, Schema.String),
        steps: Schema.Array(
          Schema.Struct({
            name: Schema.optional(Schema.String),
            uses: Schema.optional(Schema.String),
            env: Schema.Record(Schema.String, Schema.String),
            with: Schema.Struct({ script: Schema.String }),
          }),
        ),
      }),
    }),
  }),
)(
  Bun.YAML.parse(
    await Bun.file(new URL("../../../.github/workflows/fork-sync.yml", import.meta.url)).text(),
  ),
)

const report = workflow.jobs.report.steps[0]
const execute = compileFunction(`return (async () => {${report.with.script}})()`, [
  "github",
  "context",
  "core",
  "process",
])

const context = {
  serverUrl: "https://github.com",
  repo: { owner: "nilparra-dev", repo: "opencyber" },
  runId: 123456,
}
const runUrl = "https://github.com/nilparra-dev/opencyber/actions/runs/123456"

type Issue = { number: number; state: string; labels: string[]; body?: string; title?: string }

function harness(issues: Issue[] = [], denied = false) {
  const events: string[] = []
  const lists: Record<string, unknown>[] = []
  const creates: Record<string, unknown>[] = []
  const updates: Record<string, unknown>[] = []
  const summary = {
    parts: [] as string[],
    writes: 0,
    addHeading(text: string, level: number) {
      this.parts.push(`h${level}: ${text}`)
      return this
    },
    addRaw(raw: string) {
      this.parts.push(raw)
      return this
    },
    async write() {
      this.writes++
      events.push("summary")
      return this
    },
  }
  const github = {
    paginate: async (method: (input: unknown) => Promise<{ data: unknown }>, params: unknown) =>
      (await method(params)).data,
    rest: {
      issues: {
        listForRepo: async (params: { state?: string; labels?: string }) => {
          lists.push(params as Record<string, unknown>)
          events.push("list")
          return {
            data: issues.filter(
              (issue) => issue.state === params.state && (!params.labels || issue.labels.includes(params.labels)),
            ),
          }
        },
        create: async (params: { title: string; body: string; labels: string[] }) => {
          creates.push(params as unknown as Record<string, unknown>)
          events.push("create")
          if (denied) throw new Error("Resource not accessible by integration")
          const issue = { number: issues.length + 1, state: "open", ...params }
          issues.push(issue)
          return { data: issue }
        },
        update: async (params: { issue_number: number; body?: string; state?: string }) => {
          updates.push(params as Record<string, unknown>)
          events.push("update")
          if (denied) throw new Error("Resource not accessible by integration")
          const issue = issues.find((entry) => entry.number === params.issue_number)
          if (issue) Object.assign(issue, params)
          return { data: issue }
        },
      },
    },
  }
  return { github, issues, summary, lists, creates, updates, events }
}

function reportEnv(overrides: Record<string, string> = {}) {
  return {
    env: {
      CONFLICT: "true",
      CONFLICT_REF: "refs/tags/v2.6.2",
      CONFLICT_FILES: "bun.lock\npackages/core/package.json",
      BASE: "custom",
      UPSTREAM_TAG: "v2.6.2",
      ...overrides,
    },
  }
}

test("opens one labeled issue and records the conflict in the job summary", async () => {
  const run = harness()
  await execute(run.github, context, { summary: run.summary }, reportEnv())

  expect(run.lists[0]).toMatchObject({ state: "open", labels: "fork-sync-conflict" })
  expect(run.creates).toHaveLength(1)
  expect(run.creates[0]).toMatchObject({
    title: "Upstream sync conflict",
    labels: ["fork-sync-conflict"],
  })
  const body = String(run.creates[0]?.body)
  expect(body).toContain("refs/tags/v2.6.2")
  expect(body).toContain("- `bun.lock`")
  expect(body).toContain("- `packages/core/package.json`")
  expect(body).toContain(runUrl)
  expect(run.summary.parts.join("\n")).toContain("- `packages/core/package.json`")
  expect(run.summary.parts.join("\n")).toContain(runUrl)
  expect(run.updates).toHaveLength(0)
})

test("reuses the single open issue on a later run instead of opening another", async () => {
  const run = harness()
  await execute(run.github, context, { summary: run.summary }, reportEnv())
  await execute(run.github, context, { summary: run.summary }, reportEnv({ UPSTREAM_TAG: "v2.6.3" }))

  expect(run.creates).toHaveLength(1)
  expect(run.updates).toHaveLength(1)
  expect(run.updates[0]).toMatchObject({ issue_number: 1 })
  expect(String(run.updates[0]?.body)).toContain("v2.6.3")
  expect(run.issues).toHaveLength(1)
})

test("keeps the summary report when the Issues write is denied", async () => {
  const run = harness([], true)
  await expect(execute(run.github, context, { summary: run.summary }, reportEnv())).rejects.toThrow(
    "Resource not accessible by integration",
  )

  expect(run.summary.parts.join("\n")).toContain("- `bun.lock`")
  expect(run.summary.parts.join("\n")).toContain(runUrl)
  expect(run.summary.writes).toBe(1)
  expect(run.events.indexOf("summary")).toBeLessThan(run.events.indexOf("create"))
})

test("closes the open conflict issue after a later conflict-free sync", async () => {
  const run = harness([{ number: 42, state: "open", labels: ["fork-sync-conflict"] }])
  await execute(run.github, context, { summary: run.summary }, reportEnv({ CONFLICT: "false" }))

  expect(run.updates).toEqual([expect.objectContaining({ issue_number: 42, state: "closed" })])
  expect(run.creates).toHaveLength(0)
  expect(run.issues[0]?.state).toBe("closed")
  expect(run.summary.parts.join("\n")).toContain("#42")
})

test("does nothing when a conflict-free run has no open issue", async () => {
  const run = harness()
  await execute(run.github, context, { summary: run.summary }, reportEnv({ CONFLICT: "false" }))

  expect(run.updates).toHaveLength(0)
  expect(run.creates).toHaveLength(0)
  expect(run.summary.writes).toBe(0)
})

test("isolates the report job from checkout and grants it only issues write", () => {
  expect(workflow.jobs.report.needs).toBe("sync")
  expect(workflow.jobs.report.permissions).toEqual({ issues: "write" })
  expect(report.uses?.startsWith("actions/github-script@")).toBe(true)
  expect(workflow.jobs.report.steps.every((step) => !step.uses?.startsWith("actions/checkout@"))).toBe(true)
  expect(workflow.jobs.sync.steps.some((step) => step.name === "Report conflict")).toBe(false)
  expect(workflow.jobs.sync.outputs.conflict_ref).toContain("steps.merge.outputs.conflict_ref")
  expect(workflow.jobs.sync.outputs.conflict_files).toContain("steps.merge.outputs.conflict_files")
})
