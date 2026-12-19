import { expect, test } from "bun:test"
import { Schema } from "effect"
import { compileFunction } from "node:vm"

// Exercise the exact release-selection script shipped to github-script.
const workflow = Schema.decodeUnknownSync(
  Schema.Struct({
    jobs: Schema.Struct({
      sync: Schema.Struct({
        outputs: Schema.Record(Schema.String, Schema.String),
        steps: Schema.Array(
          Schema.Struct({
            id: Schema.optional(Schema.String),
            name: Schema.optional(Schema.String),
            uses: Schema.optional(Schema.String),
            env: Schema.optional(Schema.Record(Schema.String, Schema.String)),
            with: Schema.optional(Schema.Record(Schema.String, Schema.Unknown)),
            run: Schema.optional(Schema.String),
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

const releaseStep = workflow.jobs.sync.steps.find((step) => step.id === "release")
if (!releaseStep) throw new Error("release step not found")
const releaseScript = releaseStep.with?.script
if (typeof releaseScript !== "string") throw new Error("release script not found")
const execute = compileFunction(`return (async () => {${releaseScript}})()`, [
  "github",
  "context",
  "core",
  "process",
])
const fetchStep = workflow.jobs.sync.steps.find((step) => step.name === "Fetch upstream")

const env = {
  UPSTREAM_REPO: "anomalyco/opencode",
  UPSTREAM_TAG_PATTERN: "^v2\\.[0-9]+\\.[0-9]+$",
  FORK_BRANCH: "custom",
  SYNC_BRANCH: "sync-upstream",
}
const context = { repo: { owner: "nilparra-dev", repo: "opencyber" } }
const published = (tag: string, extra: Record<string, unknown> = {}) => ({
  tag_name: tag,
  draft: false,
  prerelease: false,
  published_at: "2026-12-17T12:00:00Z",
  ...extra,
})
const forkRelease = (base: string, n: number) => ({
  tag_name: `${base}-cyber.${n}`,
  draft: false,
  prerelease: false,
})

function harness(state: {
  upstream?: Record<string, unknown>[]
  fork?: Record<string, unknown>[]
  pulls?: Record<string, unknown>[]
  compare?: Record<string, string>
  refs?: Record<string, { type: string; sha: string }>
  tagObjects?: Record<string, { type: string; sha: string }>
  upstreamError?: Error
  forkError?: Error
}) {
  const calls = { paginate: [] as Record<string, unknown>[], compares: [] as string[], refs: [] as string[], tags: [] as string[], commits: [] as string[] }
  const outputs: Record<string, string> = {}
  const notices: string[] = []
  const warnings: string[] = []
  const listReleases = () => {
    throw new Error("paginate must supply releases")
  }
  const listPulls = () => {
    throw new Error("paginate must supply pull requests")
  }
  const github = {
    rest: {
      repos: { listReleases },
      pulls: { list: listPulls },
      git: {
        getRef: async ({ ref }: { ref: string }) => {
          calls.refs.push(ref)
          const object = state.refs?.[ref]
          if (!object) throw new Error(`missing ref ${ref}`)
          return { data: { object } }
        },
        getTag: async ({ tag_sha }: { tag_sha: string }) => {
          calls.tags.push(tag_sha)
          const object = state.tagObjects?.[tag_sha]
          if (!object) throw new Error(`missing tag object ${tag_sha}`)
          return { data: { object } }
        },
        getCommit: async ({ commit_sha }: { commit_sha: string }) => {
          calls.commits.push(commit_sha)
          return { data: { sha: commit_sha } }
        },
      },
    },
    paginate: async (method: unknown, params: Record<string, unknown>) => {
      calls.paginate.push(params)
      if (method === listReleases) {
        if (params.owner === "anomalyco") {
          if (state.upstreamError) throw state.upstreamError
          return state.upstream ?? []
        }
        if (state.forkError) throw state.forkError
        return state.fork ?? []
      }
      if (method === listPulls) return state.pulls ?? []
      throw new Error("unexpected pagination target")
    },
    request: async (_route: string, params: Record<string, unknown>) => {
      const basehead = String(params.basehead)
      calls.compares.push(basehead)
      const status = state.compare?.[basehead]
      if (!status) throw new Error(`unexpected compare ${basehead}`)
      return { data: { status } }
    },
  }
  const core = {
    setOutput: (name: string, value: string) => {
      outputs[name] = value
    },
    notice: (message: string) => notices.push(message),
    warning: (message: string) => warnings.push(message),
  }
  return { github, core, calls, outputs, notices, warnings }
}

const compareWith = (tags: string[], contained: string[]) =>
  Object.fromEntries(tags.map((tag) => [`custom...anomalyco:opencode:${tag}`, contained.includes(tag) ? "behind" : "diverged"]))

const queueCompare = compareWith(["v2.4.2", "v2.4.3", "v2.4.4"], ["v2.4.2"])

test("syncs the next published release in version order across two hourly releases", async () => {
  const first = harness({
    upstream: [published("v2.4.4"), published("v2.4.2"), published("v2.4.3")],
    fork: [forkRelease("v2.4.2", 31)],
    compare: queueCompare,
    refs: { "tags/v2.4.3": { type: "commit", sha: "c-2-4-3" } },
  })
  await execute(first.github, context, first.core, { env })

  expect(first.calls.paginate).toEqual([
    { owner: "anomalyco", repo: "opencode", per_page: 100 },
    { owner: "nilparra-dev", repo: "opencyber", per_page: 100 },
    {
      owner: "nilparra-dev",
      repo: "opencyber",
      head: "nilparra-dev:sync-upstream",
      base: "custom",
      state: "open",
      per_page: 100,
    },
  ])
  expect(first.calls.refs).toEqual(["tags/v2.4.3"])
  expect(first.outputs).toEqual({
    floor: "v2.4.2",
    open_pr: "",
    state: "ready",
    tag: "v2.4.3",
    commit: "c-2-4-3",
  })

  const laterCompare = compareWith(["v2.4.2", "v2.4.3", "v2.4.4"], ["v2.4.2", "v2.4.3"])
  const second = harness({
    upstream: [published("v2.4.4"), published("v2.4.2"), published("v2.4.3")],
    fork: [forkRelease("v2.4.2", 31), forkRelease("v2.4.3", 1)],
    compare: laterCompare,
    refs: { "tags/v2.4.4": { type: "commit", sha: "c-2-4-4" } },
  })
  await execute(second.github, context, second.core, { env })

  expect(second.outputs).toEqual({
    floor: "v2.4.3",
    open_pr: "",
    state: "ready",
    tag: "v2.4.4",
    commit: "c-2-4-4",
  })
})

test("ignores draft, prerelease and unpublished tags ahead of the next release", async () => {
  const run = harness({
    upstream: [
      published("v2.4.2"),
      published("v2.4.3"),
      published("v2.4.5", { draft: true }),
      published("v2.4.6", { prerelease: true }),
      published("v3.0.0"),
    ],
    fork: [forkRelease("v2.4.2", 31)],
    compare: compareWith(["v2.4.2", "v2.4.3"], ["v2.4.2"]),
    refs: { "tags/v2.4.3": { type: "commit", sha: "c-2-4-3" } },
  })
  await execute(run.github, context, run.core, { env })

  expect(run.calls.refs).toEqual(["tags/v2.4.3"])
  expect(run.outputs.tag).toBe("v2.4.3")
})

test("waits after a sync merged into custom until its fork release is published", async () => {
  const integrated = harness({
    upstream: [published("v2.4.2"), published("v2.4.3"), published("v2.4.4")],
    fork: [forkRelease("v2.4.2", 31)],
    compare: compareWith(["v2.4.2", "v2.4.3", "v2.4.4"], ["v2.4.2", "v2.4.3"]),
  })
  await execute(integrated.github, context, integrated.core, { env })

  expect(integrated.outputs).toEqual({ floor: "v2.4.3", state: "waiting-publication" })
  expect(integrated.warnings[0]).toContain("v2.4.3")
  expect(integrated.calls.refs).toEqual([])

  const floorMissing = harness({
    upstream: [published("v2.4.2"), published("v2.4.3")],
    fork: [forkRelease("v2.4.1", 4)],
    compare: compareWith(["v2.4.2", "v2.4.3"], ["v2.4.2", "v2.4.3"]),
  })
  await execute(floorMissing.github, context, floorMissing.core, { env })

  expect(floorMissing.outputs).toEqual({ floor: "v2.4.3", state: "waiting-publication" })
  expect(floorMissing.warnings[0]).toContain("v2.4.3")
})

test("fails visibly if custom contains no published release or the API fails", async () => {
  const noFloor = harness({
    upstream: [published("v2.4.2")],
    fork: [],
    compare: compareWith(["v2.4.2"], []),
  })
  await expect(execute(noFloor.github, context, noFloor.core, { env })).rejects.toThrow(
    "contains no published stable upstream release",
  )

  const apiError = harness({ upstreamError: new Error("API rate limit exceeded") })
  await expect(execute(apiError.github, context, apiError.core, { env })).rejects.toThrow(
    "API rate limit exceeded",
  )
})

test("keeps an open sync PR pinned to its release and SHA while newer releases are published", async () => {
  const pinned = "<!-- fork-sync-pin: v2.4.3 0123456789abcdef0123456789abcdef01234567 -->"
  const run = harness({
    upstream: [published("v2.4.2"), published("v2.4.3"), published("v2.4.4")],
    fork: [forkRelease("v2.4.2", 31)],
    pulls: [
      {
        number: 77,
        body: `Automated sync.\n\n${pinned}`,
        head: { ref: "sync-upstream" },
        base: { ref: "custom" },
      },
    ],
    compare: queueCompare,
    refs: { "tags/v2.4.3": { type: "commit", sha: "0123456789abcdef0123456789abcdef01234567" } },
  })
  await execute(run.github, context, run.core, { env })

  expect(run.calls.refs).toEqual(["tags/v2.4.3"])
  expect(run.outputs).toEqual({
    floor: "v2.4.2",
    open_pr: "77",
    state: "ready",
    tag: "v2.4.3",
    commit: "0123456789abcdef0123456789abcdef01234567",
  })
})

test("rejects a PR whose pin does not match the tag commit or is unpublished", async () => {
  const badSha = harness({
    upstream: [published("v2.4.3")],
    fork: [forkRelease("v2.4.3", 1)],
    pulls: [
      {
        number: 77,
        body: "<!-- fork-sync-pin: v2.4.3 0123456789abcdef0123456789abcdef01234567 -->",
      },
    ],
    compare: compareWith(["v2.4.3"], ["v2.4.3"]),
    refs: { "tags/v2.4.3": { type: "commit", sha: "fedcba9876543210fedcba9876543210fedcba98" } },
  })
  await expect(execute(badSha.github, context, badSha.core, { env })).rejects.toThrow(
    "is pinned to v2.4.3",
  )

  const unpublished = harness({
    upstream: [published("v2.4.3")],
    fork: [forkRelease("v2.4.3", 1)],
    pulls: [
      {
        number: 78,
        body: "<!-- fork-sync-pin: v2.4.9 0123456789abcdef0123456789abcdef01234567 -->",
      },
    ],
    compare: compareWith(["v2.4.3"], ["v2.4.3"]),
  })
  await expect(execute(unpublished.github, context, unpublished.core, { env })).rejects.toThrow(
    "is pinned to unpublished upstream release v2.4.9",
  )
})

test("follows an annotated tag to the verified commit object", async () => {
  const run = harness({
    upstream: [published("v2.4.2"), published("v2.4.3")],
    fork: [forkRelease("v2.4.2", 31)],
    compare: compareWith(["v2.4.2", "v2.4.3"], ["v2.4.2"]),
    refs: { "tags/v2.4.3": { type: "tag", sha: "tag-object" } },
    tagObjects: { "tag-object": { type: "commit", sha: "commit-sha" } },
  })
  await execute(run.github, context, run.core, { env })

  expect(run.calls.tags).toEqual(["tag-object"])
  expect(run.calls.commits).toEqual(["commit-sha"])
  expect(run.outputs.commit).toBe("commit-sha")
})

test("runs selection without a checkout and verifies the fetched tag against the selected commit", () => {
  expect(releaseStep.uses?.startsWith("actions/github-script@")).toBe(true)
  expect(releaseScript).toContain("github.paginate(github.rest.repos.listReleases")
  expect(releaseScript).toContain("github.paginate(github.rest.pulls.list")
  expect(workflow.jobs.sync.outputs.commit).toContain("steps.release.outputs.commit")
  expect(workflow.jobs.sync.outputs.state).toContain("steps.release.outputs.state")
  expect(workflow.jobs.sync.outputs.new).toContain("steps.check.outputs.new")
  expect(workflow.jobs.sync.outputs.expected_sync).toContain("steps.merge.outputs.expected_sync")
  expect(fetchStep?.env?.UPSTREAM_COMMIT).toContain("steps.release.outputs.commit")
  expect(fetchStep?.run).toContain('git rev-parse "$UPSTREAM_TAG^{commit}"')
  expect(fetchStep?.run).toContain("expected $UPSTREAM_COMMIT")
})
