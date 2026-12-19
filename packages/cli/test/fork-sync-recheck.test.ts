import { expect, test } from "bun:test"
import { Schema } from "effect"
import { compileFunction } from "node:vm"

const workflow = Schema.decodeUnknownSync(
  Schema.Struct({
    jobs: Schema.Struct({
      recheck: Schema.Struct({
        needs: Schema.String,
        if: Schema.String,
        permissions: Schema.Record(Schema.String, Schema.String),
        steps: Schema.Array(
          Schema.Struct({
            uses: Schema.optional(Schema.String),
            env: Schema.Record(Schema.String, Schema.String),
            with: Schema.Struct({ script: Schema.String }),
          }),
        ),
      }),
      publish: Schema.Struct({
        if: Schema.String,
        steps: Schema.Array(
          Schema.Struct({
            name: Schema.optional(Schema.String),
            uses: Schema.optional(Schema.String),
            env: Schema.optional(Schema.Record(Schema.String, Schema.String)),
            run: Schema.optional(Schema.String),
            with: Schema.optional(Schema.Record(Schema.String, Schema.Unknown)),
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

const recheck = workflow.jobs.recheck
const step = recheck.steps[0]
const execute = compileFunction(`return (async () => {${step.with.script}})()`, [
  "github",
  "context",
  "core",
  "process",
])

const context = { repo: { owner: "nilparra-dev", repo: "opencyber" } }
const env = {
  PR_NUMBER: "77",
  UPSTREAM_TAG: "v2.4.3",
  UPSTREAM_COMMIT: "0123456789abcdef0123456789abcdef01234567",
  REQUIRED_CHECKS: "typecheck,test,ledger",
}
const pinnedBody = "Automated sync.\n\n<!-- fork-sync-pin: v2.4.3 0123456789abcdef0123456789abcdef01234567 -->"
const check = (name: string, status: string, conclusion: string | null = null, id = 1) => ({
  id,
  name,
  status,
  conclusion,
})

function harness(state: { state?: string; body?: string; autoMerge?: { merge_method: string } | null; checks?: Record<string, unknown>[] }) {
  const pr = {
    number: 77,
    node_id: "PR_node",
    state: state.state ?? "open",
    body: state.body ?? pinnedBody,
    head: { sha: "head-sha" },
  }
  let autoMerge = state.autoMerge === undefined ? { merge_method: "merge" } : state.autoMerge
  const calls = { graphql: [] as string[], failures: [] as string[], notices: [] as string[], checks: [] as Record<string, unknown>[] }
  const summary = {
    parts: [] as string[],
    writes: 0,
    addHeading(text: string) {
      this.parts.push(text)
      return this
    },
    addRaw(text: string) {
      this.parts.push(text)
      return this
    },
    async write() {
      this.writes++
      return this
    },
  }
  const github = {
    rest: {
      pulls: {
        get: async () => ({ data: { ...pr, auto_merge: autoMerge } }),
      },
      checks: {
        listForRef: () => {
          throw new Error("paginate must supply checks")
        },
      },
    },
    paginate: async (_method: unknown, params: Record<string, unknown>) => {
      calls.checks.push(params)
      return state.checks ?? []
    },
    graphql: async (query: string) => {
      const kind = query.includes("disablePullRequestAutoMerge") ? "disable" : "enable"
      calls.graphql.push(kind)
      autoMerge = kind === "disable" ? null : { merge_method: "merge" }
      return {}
    },
  }
  const core = {
    summary,
    notice: (message: string) => calls.notices.push(message),
    setFailed: (message: string) => calls.failures.push(message),
  }
  return { github, core, calls, summary }
}

const passingChecks = [
  check("typecheck", "completed", "success", 1),
  check("test", "completed", "success", 2),
  check("ledger", "completed", "success", 3),
]

test("reviews an already armed PR without changing its auto-merge and passes when CI is green", async () => {
  const run = harness({ checks: passingChecks })
  await execute(run.github, context, run.core, { env })

  expect(run.calls.graphql).toEqual([])
  expect(run.calls.failures).toEqual([])
  expect(run.calls.checks).toEqual([
    { owner: "nilparra-dev", repo: "opencyber", ref: "head-sha", per_page: 100 },
  ])
  expect(run.calls.notices[0]).toContain("CI passed")
  expect(run.summary.parts.join("\n")).toContain("v2.4.3")
})

test("enables merge-commit auto-merge once and a retry does not duplicate it", async () => {
  const run = harness({ autoMerge: null, checks: passingChecks })
  await execute(run.github, context, run.core, { env })
  expect(run.calls.graphql).toEqual(["enable"])
  expect(run.summary.parts.join("\n")).toContain("Enabled merge-commit auto-merge")

  await execute(run.github, context, run.core, { env })
  expect(run.calls.graphql).toEqual(["enable"])
})

test("switches a wrong auto-merge method to a merge commit", async () => {
  const run = harness({ autoMerge: { merge_method: "squash" }, checks: passingChecks })
  await execute(run.github, context, run.core, { env })

  expect(run.calls.graphql).toEqual(["disable", "enable"])
  expect(run.calls.failures).toEqual([])
})

test("waits while required CI is pending or missing", async () => {
  const run = harness({
    checks: [
      check("typecheck", "completed", "success", 1),
      check("test", "in_progress", null, 2),
      check("ledger", "queued", null, 3),
    ],
  })
  await execute(run.github, context, run.core, { env })

  expect(run.calls.failures).toEqual([])
  expect(run.calls.notices[0]).toContain("waiting for CI")
  expect(run.calls.notices[0]).toContain("test=in_progress")
  expect(run.calls.notices[0]).toContain("ledger=queued")

  const missing = harness({ checks: [check("typecheck", "completed", "success", 1)] })
  await execute(missing.github, context, missing.core, { env })
  expect(missing.calls.failures).toEqual([])
  expect(missing.calls.notices[0]).toContain("ledger=missing")
})

test("fails the run when required CI fails, without pushing or creating another PR", async () => {
  const run = harness({
    checks: [
      check("typecheck", "completed", "success", 1),
      check("test", "completed", "failure", 2),
      check("ledger", "completed", "success", 3),
    ],
  })
  await execute(run.github, context, run.core, { env })

  expect(run.calls.graphql).toEqual([])
  expect(run.calls.failures).toEqual(["sync PR #77 CI failed: test=failure"])
})

test("uses the newest check run for a repeated required check", async () => {
  const run = harness({
    checks: [
      check("typecheck", "completed", "failure", 1),
      check("typecheck", "completed", "success", 2),
      check("test", "completed", "success", 3),
      check("ledger", "completed", "success", 4),
    ],
  })
  await execute(run.github, context, run.core, { env })

  expect(run.calls.failures).toEqual([])
  expect(run.calls.notices[0]).toContain("CI passed")
})

test("rejects a PR whose pin does not match the selected release", async () => {
  const run = harness({
    body: "<!-- fork-sync-pin: v2.4.2 0123456789abcdef0123456789abcdef01234567 -->",
    checks: passingChecks,
  })
  await expect(execute(run.github, context, run.core, { env })).rejects.toThrow("is not pinned to v2.4.3")
})

test("does nothing when the PR was closed or merged", async () => {
  const run = harness({ state: "closed", checks: passingChecks })
  await execute(run.github, context, run.core, { env })

  expect(run.calls.graphql).toEqual([])
  expect(run.calls.failures).toEqual([])
  expect(run.calls.checks).toEqual([])
})

test("pins and leases the sync branch and keeps the recheck job scoped to the open PR", () => {
  expect(recheck.needs).toBe("sync")
  expect(recheck.if).toContain("needs.sync.outputs.state == 'ready'")
  expect(recheck.if).toContain("needs.sync.outputs.new == 'false'")
  expect(recheck.if).toContain("needs.sync.outputs.open_pr != ''")
  expect(recheck.permissions).toEqual({ checks: "read", contents: "read", "pull-requests": "write" })
  expect(step.uses?.startsWith("actions/github-script@")).toBe(true)
  expect(step.env.REQUIRED_CHECKS).toBe("typecheck,test,ledger")

  const publish = workflow.jobs.publish.steps
    .map((entry) => entry.run ?? "")
    .join("\n")
  expect(workflow.jobs.publish.if).toContain("needs.sync.outputs.conflict == 'false'")
  expect(publish).toContain('--force-with-lease="refs/heads/$SYNC_BRANCH:$EXPECTED_SYNC_SHA"')
  expect(publish).not.toContain("git push --force origin")
  expect(publish).toContain('git merge-base --is-ancestor "$UPSTREAM_COMMIT" "$SYNC_BRANCH"')
  expect(publish).toContain("<!-- fork-sync-pin: $UPSTREAM_TAG $UPSTREAM_COMMIT -->")
  expect(publish).toContain("gh pr list --head \"$SYNC_BRANCH\" --base \"$FORK_BRANCH\" --state open")
  expect(publish).toContain('gh pr merge "$pr" --auto --merge')
})
