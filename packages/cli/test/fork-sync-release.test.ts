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

const env = { UPSTREAM_REPO: "anomalyco/opencode", UPSTREAM_TAG_PATTERN: "^v2\\.[0-9]+\\.[0-9]+$" }
const published = (tag: string, extra: Record<string, unknown> = {}) => ({
  tag_name: tag,
  draft: false,
  prerelease: false,
  published_at: "2026-12-17T12:00:00Z",
  ...extra,
})

function harness(state: {
  pages?: Record<string, unknown>[][]
  refs?: Record<string, { type: string; sha: string }>
  tagObjects?: Record<string, { type: string; sha: string }>
  listError?: Error
  mismatch?: boolean
}) {
  const calls = { paginate: [] as Record<string, unknown>[], refs: [] as string[], tags: [] as string[], commits: [] as string[] }
  const outputs: Record<string, string> = {}
  const notices: string[] = []
  const listReleases = () => {
    throw new Error("paginate must supply releases")
  }
  const github = {
    paginate: async (method: unknown, params: Record<string, unknown>) => {
      calls.paginate.push(params)
      if (method !== listReleases) throw new Error("unexpected pagination target")
      if (state.listError) throw state.listError
      return (state.pages ?? []).flat()
    },
    rest: {
      repos: { listReleases },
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
          return { data: { sha: state.mismatch ? "different-commit" : commit_sha } }
        },
      },
    },
  }
  const core = {
    setOutput: (name: string, value: string) => {
      outputs[name] = value
    },
    notice: (message: string) => notices.push(message),
  }
  return { github, core, calls, outputs, notices }
}

test("selects the highest published release numerically across hourly releases and pages", async () => {
  const run = harness({
    pages: [
      [published("v2.9.0"), published("v2.10.0")],
      [published("v2.2.7")],
    ],
    refs: { "tags/v2.10.0": { type: "commit", sha: "c-2-10-0" } },
  })
  await execute(run.github, { repo: { owner: "nilparra-dev", repo: "opencyber" } }, run.core, { env })

  expect(run.calls.paginate).toEqual([{ owner: "anomalyco", repo: "opencode", per_page: 100 }])
  expect(run.calls.refs).toEqual(["tags/v2.10.0"])
  expect(run.outputs).toEqual({ tag: "v2.10.0", commit: "c-2-10-0" })
  expect(run.notices[0]).toContain("v2.10.0")
})

test("ignores unpublished, draft and prerelease tags ahead of the latest release", async () => {
  const run = harness({
    pages: [
      [
        published("v2.6.4"),
        published("v2.7.0", { draft: true }),
        published("v2.8.0", { prerelease: true }),
        published("v3.0.0"),
      ],
    ],
    refs: {
      "tags/v2.6.4": { type: "commit", sha: "c-2-6-4" },
      "tags/v2.7.0": { type: "commit", sha: "c-2-7-0" },
      "tags/v2.8.0": { type: "commit", sha: "c-2-8-0" },
    },
  })
  await execute(run.github, { repo: { owner: "nilparra-dev", repo: "opencyber" } }, run.core, { env })

  expect(run.calls.refs).toEqual(["tags/v2.6.4"])
  expect(run.outputs).toEqual({ tag: "v2.6.4", commit: "c-2-6-4" })
})

test("follows an annotated tag to the verified commit object", async () => {
  const run = harness({
    pages: [[published("v2.6.4")]],
    refs: { "tags/v2.6.4": { type: "tag", sha: "tag-object" } },
    tagObjects: { "tag-object": { type: "commit", sha: "commit-sha" } },
  })
  await execute(run.github, { repo: { owner: "nilparra-dev", repo: "opencyber" } }, run.core, { env })

  expect(run.calls.tags).toEqual(["tag-object"])
  expect(run.calls.commits).toEqual(["commit-sha"])
  expect(run.outputs).toEqual({ tag: "v2.6.4", commit: "commit-sha" })
})

test("propagates an API error instead of silently selecting another release", async () => {
  const run = harness({ listError: new Error("API rate limit exceeded") })
  await expect(
    execute(run.github, { repo: { owner: "nilparra-dev", repo: "opencyber" } }, run.core, { env }),
  ).rejects.toThrow("API rate limit exceeded")
  expect(run.outputs).toEqual({})
})

test("fails when the selected tag is not a commit or its commit cannot be verified", async () => {
  const notCommit = harness({
    pages: [[published("v2.6.4")]],
    refs: { "tags/v2.6.4": { type: "blob", sha: "blob-sha" } },
  })
  await expect(
    execute(notCommit.github, { repo: { owner: "nilparra-dev", repo: "opencyber" } }, notCommit.core, { env }),
  ).rejects.toThrow("resolves to blob, not a commit")

  const mismatched = harness({
    pages: [[published("v2.6.4")]],
    refs: { "tags/v2.6.4": { type: "commit", sha: "commit-sha" } },
    mismatch: true,
  })
  await expect(
    execute(mismatched.github, { repo: { owner: "nilparra-dev", repo: "opencyber" } }, mismatched.core, { env }),
  ).rejects.toThrow("could not be verified")
})

test("runs selection without a checkout and verifies the fetched tag against the selected commit", () => {
  expect(releaseStep.uses?.startsWith("actions/github-script@")).toBe(true)
  expect(releaseScript).toContain("github.paginate(github.rest.repos.listReleases")
  expect(workflow.jobs.sync.outputs.commit).toContain("steps.release.outputs.commit")
  expect(fetchStep?.env?.UPSTREAM_COMMIT).toContain("steps.release.outputs.commit")
  expect(fetchStep?.run).toContain('git rev-parse "$UPSTREAM_TAG^{commit}"')
  expect(fetchStep?.run).toContain("expected $UPSTREAM_COMMIT")
})
