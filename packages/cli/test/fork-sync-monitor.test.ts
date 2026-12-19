import { expect, test } from "bun:test"
import { Schema } from "effect"
import { compileFunction } from "node:vm"

const workflow = Schema.decodeUnknownSync(
  Schema.Struct({
    jobs: Schema.Struct({
      watch: Schema.Struct({
        permissions: Schema.Record(Schema.String, Schema.String),
        steps: Schema.Array(
          Schema.Struct({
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
    await Bun.file(new URL("../../../.github/workflows/fork-watch.yml", import.meta.url)).text(),
  ),
)

const watch = workflow.jobs.watch
const step = watch.steps[0]
const execute = compileFunction(`return (async () => {${step.with.script}})()`, [
  "github",
  "context",
  "core",
  "process",
])

const context = { repo: { owner: "nilparra-dev", repo: "opencyber" }, runId: 555, serverUrl: "https://github.com" }
const env = {
  REQUIRED_CHECKS: "typecheck,test,ledger",
  UPSTREAM_REPO: "anomalyco/opencode",
  UPSTREAM_TAG_PATTERN: "^v2\\.[0-9]+\\.[0-9]+$",
  FORK_BRANCH: "custom",
  SYNC_BRANCH: "sync-upstream",
}
const iso = (hoursAgo: number) => new Date(Date.now() - hoursAgo * 60 * 60 * 1000).toISOString()
const published = (tag: string, extra: Record<string, unknown> = {}) => ({
  tag_name: tag,
  draft: false,
  prerelease: false,
  published_at: iso(24),
  ...extra,
})
const forkRelease = (base: string, n: number, publishedAt = iso(24)) => ({
  tag_name: `${base}-cyber.${n}`,
  draft: false,
  prerelease: false,
  published_at: publishedAt,
})
const check = (name: string, status: string, conclusion: string | null = null, id = 1) => ({
  id,
  name,
  status,
  conclusion,
})

type MonitorIssue = { number: number; state: string; title?: string; body?: string; labels?: string[] }

function harness(state: {
  workflowState?: string
  lastSync?: Record<string, unknown> | null
  failedJobs?: Record<string, unknown>[]
  lastReleaseRun?: Record<string, unknown> | null
  conflictIssues?: Record<string, unknown>[]
  pulls?: Record<string, unknown>[]
  pull?: Record<string, unknown>
  checks?: Record<string, unknown>[]
  upstream?: Record<string, unknown>[]
  fork?: Record<string, unknown>[]
  compare?: Record<string, string>
  monitorIssues?: MonitorIssue[]
}) {
  const conflicts = state.conflictIssues ?? []
  const monitorIssues = state.monitorIssues ?? []
  const created: Record<string, unknown>[] = []
  const updated: Record<string, unknown>[] = []
  const events: string[] = []
  const summary = {
    parts: [] as string[],
    addHeading(text: string) {
      this.parts.push(text)
      return this
    },
    addRaw(text: string) {
      this.parts.push(text)
      return this
    },
    async write() {
      return this
    },
  }
  const listReleases = () => {
    throw new Error("paginate must supply releases")
  }
  const listPulls = () => {
    throw new Error("paginate must supply pulls")
  }
  const listJobs = () => {
    throw new Error("paginate must supply jobs")
  }
  const listChecks = () => {
    throw new Error("paginate must supply checks")
  }
  const listIssues = () => {
    throw new Error("paginate must supply issues")
  }
  const github = {
    rest: {
      actions: {
        getWorkflow: async () => ({ data: { state: state.workflowState ?? "active" } }),
        listWorkflowRuns: async (params: { workflow_id: string }) => ({
          data: {
            workflow_runs:
              params.workflow_id === "fork-sync.yml"
                ? state.lastSync
                  ? [state.lastSync]
                  : []
                : state.lastReleaseRun
                  ? [state.lastReleaseRun]
                  : [],
          },
        }),
        listJobsForWorkflowRun: listJobs,
      },
      repos: { listReleases },
      pulls: {
        list: listPulls,
        get: async ({ pull_number }: { pull_number: number }) => ({
          data:
            state.pull ?? {
              number: pull_number,
              node_id: "PR",
              state: "open",
              body: "",
              mergeable: true,
              mergeable_state: "clean",
              auto_merge: { merge_method: "merge" },
              head: { sha: "head-sha" },
            },
        }),
      },
      checks: { listForRef: listChecks },
      issues: {
        listForRepo: listIssues,
        create: async (params: Record<string, unknown>) => {
          events.push("create")
          created.push(params)
          const issue = {
            number: monitorIssues.length + 1,
            state: "open",
            title: String(params.title),
            body: String(params.body),
            labels: (params.labels as string[]) ?? [],
          }
          monitorIssues.push(issue)
          return { data: issue }
        },
        update: async (params: Record<string, unknown>) => {
          events.push("update")
          updated.push(params)
          const issue = monitorIssues.find((entry) => entry.number === params.issue_number)
          if (issue) Object.assign(issue, params)
          return { data: issue }
        },
      },
    },
    paginate: async (method: unknown, params: Record<string, unknown>) => {
      if (method === listReleases) {
        return params.owner === "anomalyco" ? state.upstream ?? [] : state.fork ?? []
      }
      if (method === listJobs) return state.failedJobs ?? []
      if (method === listPulls) return state.pulls ?? []
      if (method === listChecks) return state.checks ?? []
      if (method === listIssues) {
        if (params.labels === "fork-sync-conflict") return conflicts
        if (params.labels === "fork-watch") return monitorIssues.filter((issue) => issue.state === "open")
      }
      throw new Error("unexpected pagination target")
    },
    request: async (_route: string, params: Record<string, unknown>) => {
      const status = state.compare?.[String(params.basehead)]
      if (!status) throw new Error(`unexpected compare ${params.basehead}`)
      return { data: { status } }
    },
  }
  return { github, core: { summary }, created, updated, events, summary, monitorIssues }
}

function healthy(overrides: Parameters<typeof harness>[0] = {}) {
  return harness({
    workflowState: "active",
    lastSync: {
      id: 900,
      status: "completed",
      conclusion: "success",
      created_at: iso(1),
      html_url: "https://github.com/nilparra-dev/opencyber/actions/runs/900",
    },
    lastReleaseRun: {
      status: "completed",
      conclusion: "success",
      created_at: iso(1),
      html_url: "https://github.com/nilparra-dev/opencyber/actions/runs/901",
    },
    conflictIssues: [],
    pulls: [],
    checks: [],
    upstream: [published("v2.4.2")],
    fork: [forkRelease("v2.4.2", 31)],
    compare: { "custom...anomalyco:opencode:v2.4.2": "behind" },
    monitorIssues: [],
    ...overrides,
  })
}

const pinnedBody = (tag = "v2.4.3", sha = "0123456789abcdef0123456789abcdef01234567") =>
  `Automated sync.\n\n<!-- fork-sync-pin: ${tag} ${sha} -->`
const openPr = (extra: Record<string, unknown> = {}) => ({
  number: 77,
  node_id: "PR_node",
  state: "open",
  body: pinnedBody(),
  mergeable: true,
  mergeable_state: "clean",
  auto_merge: { merge_method: "merge" },
  head: { sha: "head-sha" },
  ...extra,
})
const queueCompare = {
  "custom...anomalyco:opencode:v2.4.3": "diverged",
  "custom...anomalyco:opencode:v2.4.2": "behind",
}

test("reports healthy with no open alerts and no issue writes", async () => {
  const run = healthy()
  await execute(run.github, context, run.core, { env })

  expect(run.summary.parts.join("\n")).toContain("Upstream sync watch: ok")
  expect(run.created).toHaveLength(0)
  expect(run.updated).toHaveLength(0)
})

test("alerts when fork-sync is disabled or has not run for three hours", async () => {
  const disabled = healthy({ workflowState: "disabled_manually" })
  await execute(disabled.github, context, disabled.core, { env })
  expect(disabled.created).toHaveLength(1)
  expect(disabled.created[0]).toMatchObject({ title: "Upstream sync watch", labels: ["fork-watch"] })
  expect(String(disabled.created[0]?.body)).toContain("- **disabled**: fork-sync is disabled_manually")

  const stalled = healthy({
    lastSync: {
      id: 900,
      status: "completed",
      conclusion: "success",
      created_at: iso(4),
      html_url: "https://github.com/nilparra-dev/opencyber/actions/runs/900",
    },
  })
  await execute(stalled.github, context, stalled.core, { env })
  expect(String(stalled.created[0]?.body)).toContain("- **stalled**:")
  expect(String(stalled.created[0]?.body)).toContain("more than 3 hours ago")
})

test("distinguishes waiting CI from conflicts", async () => {
  const waiting = healthy({
    pulls: [{ number: 77 }],
    pull: openPr(),
    checks: [
      check("typecheck", "completed", "success", 1),
      check("test", "in_progress", null, 2),
      check("ledger", "queued", null, 3),
    ],
    upstream: [published("v2.4.2"), published("v2.4.3", { published_at: iso(1) })],
    compare: queueCompare,
  })
  await execute(waiting.github, context, waiting.core, { env })
  expect(String(waiting.created[0]?.body)).toContain("- **ci**: sync PR #77 waiting for CI")
  expect(String(waiting.created[0]?.body)).toContain("test=in_progress")
  expect(String(waiting.created[0]?.body)).not.toContain("**release-pending**")

  const conflict = healthy({ conflictIssues: [{ number: 55, state: "open" }] })
  await execute(conflict.github, context, conflict.core, { env })
  expect(String(conflict.created[0]?.body)).toContain("- **conflict**: open conflict issue(s): #55")

  const dirty = healthy({ pulls: [{ number: 77 }], pull: openPr({ mergeable: false }), checks: [check("typecheck", "completed", "success", 1), check("test", "completed", "success", 2), check("ledger", "completed", "success", 3)] })
  await execute(dirty.github, context, dirty.core, { env })
  expect(String(dirty.created[0]?.body)).toContain("- **conflict**: sync PR #77 has merge conflicts")
})

test("distinguishes token or permission failures from CI failures", async () => {
  const permissions = healthy({
    lastSync: {
      id: 900,
      status: "completed",
      conclusion: "failure",
      created_at: iso(1),
      html_url: "https://github.com/nilparra-dev/opencyber/actions/runs/900",
    },
    failedJobs: [
      {
        name: "sync",
        conclusion: "failure",
        steps: [
          { name: "Select upstream sync target", conclusion: "success" },
          { name: "Disable upstream workflows", conclusion: "failure" },
        ],
      },
    ],
  })
  await execute(permissions.github, context, permissions.core, { env })
  const permissionsBody = String(permissions.created[0]?.body)
  expect(permissionsBody).toContain("- **permissions**:")
  expect(permissionsBody).toContain("Disable upstream workflows")
  expect(permissionsBody).not.toContain("**sync-failed**")

  const ciFailure = healthy({
    lastSync: {
      id: 900,
      status: "completed",
      conclusion: "failure",
      created_at: iso(1),
      html_url: "https://github.com/nilparra-dev/opencyber/actions/runs/900",
    },
    failedJobs: [
      {
        name: "recheck",
        conclusion: "failure",
        steps: [{ name: "Review the open sync PR checks and auto-merge", conclusion: "failure" }],
      },
    ],
    pulls: [{ number: 77 }],
    pull: openPr(),
    checks: [
      check("typecheck", "completed", "success", 1),
      check("test", "completed", "failure", 2),
      check("ledger", "completed", "success", 3),
    ],
    upstream: [published("v2.4.2"), published("v2.4.3", { published_at: iso(1) })],
    compare: queueCompare,
  })
  await execute(ciFailure.github, context, ciFailure.core, { env })
  const ciBody = String(ciFailure.created[0]?.body)
  expect(ciBody).toContain("- **ci**: sync PR #77 CI failed: test=failure")
  expect(ciBody).not.toContain("**permissions**")
})

test("alerts publication failures and releases pending over six hours", async () => {
  const missingRelease = healthy({
    upstream: [published("v2.4.2"), published("v2.4.3", { published_at: iso(1) })],
    fork: [forkRelease("v2.4.2", 31)],
    compare: { "custom...anomalyco:opencode:v2.4.3": "behind" },
    lastReleaseRun: {
      status: "completed",
      conclusion: "failure",
      created_at: iso(1),
      html_url: "https://github.com/nilparra-dev/opencyber/actions/runs/901",
    },
  })
  await execute(missingRelease.github, context, missingRelease.core, { env })
  const missingBody = String(missingRelease.created[0]?.body)
  expect(missingBody).toContain("contains v2.4.3 but no v2.4.3-cyber.N fork release is published")
  expect(missingBody).toContain("last fork-release run")
  expect(missingBody).toContain("finished failure")

  const pending = healthy({
    upstream: [published("v2.4.2"), published("v2.4.3", { published_at: iso(7) })],
    compare: queueCompare,
  })
  await execute(pending.github, context, pending.core, { env })
  const pendingBody = String(pending.created[0]?.body)
  expect(pendingBody).toContain("- **release-pending**: v2.4.3")
  expect(pendingBody).toContain("more than 6 hours ago")
})

test("updates one alert issue on repeat runs and closes it when healthy", async () => {
  const run = healthy({ workflowState: "disabled_manually" })
  await execute(run.github, context, run.core, { env })
  await execute(run.github, context, run.core, { env })
  expect(run.created).toHaveLength(1)
  expect(run.updated).toHaveLength(1)
  expect(run.updated[0]).toMatchObject({ issue_number: 1 })
  expect(run.monitorIssues).toHaveLength(1)

  run.monitorIssues[0].state = "open"
  const healthyRun = harness({
    workflowState: "active",
    lastSync: {
      id: 900,
      status: "completed",
      conclusion: "success",
      created_at: iso(1),
      html_url: "https://github.com/nilparra-dev/opencyber/actions/runs/900",
    },
    lastReleaseRun: {
      status: "completed",
      conclusion: "success",
      created_at: iso(1),
      html_url: "https://github.com/nilparra-dev/opencyber/actions/runs/901",
    },
    conflictIssues: [],
    pulls: [],
    checks: [],
    upstream: [published("v2.4.2")],
    fork: [forkRelease("v2.4.2", 31)],
    compare: { "custom...anomalyco:opencode:v2.4.2": "behind" },
    monitorIssues: run.monitorIssues,
  })
  await execute(healthyRun.github, context, healthyRun.core, { env })
  expect(healthyRun.created).toHaveLength(0)
  expect(healthyRun.updated).toHaveLength(1)
  expect(healthyRun.updated[0]).toMatchObject({ issue_number: 1, state: "closed" })
})

test("runs without a checkout with only the required permissions", () => {
  expect(step.uses?.startsWith("actions/github-script@")).toBe(true)
  expect(watch.steps.every((entry) => !entry.uses?.startsWith("actions/checkout@"))).toBe(true)
  expect(watch.permissions).toEqual({
    actions: "read",
    checks: "read",
    contents: "read",
    issues: "write",
    "pull-requests": "read",
  })
  expect(step.env.REQUIRED_CHECKS).toBe("typecheck,test,ledger")
  expect(step.with.script).toContain("3 * HOUR")
  expect(step.with.script).toContain("6 * HOUR")
  expect(step.with.script).toContain('const label = "fork-watch"')
})
