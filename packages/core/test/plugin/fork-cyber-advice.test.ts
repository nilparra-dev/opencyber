import { expect, test } from "bun:test"
import { Database } from "bun:sqlite"
import { Effect, Schema } from "effect"
import path from "node:path"
import { ForkCyberAdvice } from "@opencode/core/fork-cyber/advice"
import { ForkCyberAsg } from "@opencode/core/fork-cyber/asg"
import { ForkCyberAuthz } from "@opencode/core/fork-cyber/authz"
import { ForkCyberChains } from "@opencode/core/fork-cyber/chains"
import { ForkCyberCoverageGate } from "@opencode/core/fork-cyber/coverage-gate"
import { ForkCyberDecision } from "@opencode/core/fork-cyber/decision"
import { ForkCyberObligationsTools } from "@opencode/core/fork-cyber/tools/obligations"
import { ForkCyberAdviceTools } from "@opencode/core/fork-cyber/tools/advice"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { tmpdirScoped } from "../fixture/tmpdir"

type Store = Effect.Success<ReturnType<typeof ForkCyberStore.open>>

const owner = "owner"
const primary = { owner, session: owner, agent: "build" }

const items = "GET https://lab.test/items/{id}"
const orders = "GET https://lab.test/orders/{id}"
const created = "POST https://lab.test/items"
const admin = "GET https://lab.test/admin"
const open = "GET https://lab.test/public"

const route = (locator: string, auth: string): ForkCyberAsg.AssetDraft => ({
  kind: "route",
  locator,
  label: locator,
  provenance: "spec",
  confidence: "confirmed",
  attributes: { auth },
})

const input = (
  locator: string,
  location: ForkCyberAsg.InputLocation,
  name: string,
  ownership = "",
): ForkCyberAsg.InputDraft => ({
  asset: { kind: "route", locator },
  location,
  name,
  type: "string",
  constraints: {},
  required: location === "path",
  auth: "bearerAuth",
  ownership,
  sink: "",
  provenance: "spec",
  confidence: "confirmed",
})

const graph: ForkCyberAsg.Graph = {
  assets: [route(items, "bearerAuth"), route(orders, "bearerAuth"), route(created, "bearerAuth"), route(admin, "bearerAuth"), route(open, "anonymous")],
  inputs: [
    input(items, "path", "id", "candidate_object"),
    input(orders, "path", "id", "candidate_object"),
    input(created, "body", "customer_id", "candidate_object"),
    input(created, "body", "price"),
    input(admin, "query", "page"),
    input(open, "query", "q"),
  ],
  edges: [],
  gaps: [],
}

const authzSummary = (oracle: ForkCyberAuthz.Result): ForkCyberAuthz.Summary => ({
  format: "opencyber-authz-v1",
  class: "authz_object",
  method: "GET",
  target: "https://lab.test/items/1",
  control: "https://lab.test/items/1/secure",
  marker_sha256: "a".repeat(64),
  oracle,
  reason: "fixture oracle",
  observation: null,
  healthy_control: { passed: true, reason: "fixture control denied peer" },
  cases: [
    { role: "owner", target_status: 200, target_marker: true, control_status: 200, control_marker: true },
    {
      role: "peer",
      target_status: 200,
      target_marker: oracle === "supported",
      control_status: 403,
      control_marker: false,
    },
    { role: "anonymous", target_status: 401, target_marker: false, control_status: 401, control_marker: false },
  ],
  evidence: ["capture-owner", "capture-control", "capture-peer"],
  limitations: ["fixture"],
})

const laboratory = Effect.gen(function* () {
  const tmp = yield* tmpdirScoped()
  const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
  yield* store.asg.ingest({
    owner,
    execution: "fixture",
    source: "openapi",
    artifact: null,
    sha256: "0".repeat(64),
    bytes: 0,
    graph,
  })
  return { tmp, store }
})

const failure = <A>(effect: Effect.Effect<A, unknown>) =>
  Effect.map(Effect.flip(effect), (error) => String(error instanceof Error ? error.message : error))

const validation = (task: string, asset: string, impact = "A peer identity reads another identity's object"):
  { task: string; asset: string; method: "dynamic"; identity: string; expected: string; observed: string; impact: string; controls: string; reproduction: string; remediation: string } => ({
  task,
  asset,
  method: "dynamic",
  identity: "peer identity",
  expected: "The peer request is denied",
  observed: "The owner marker is returned to the peer",
  impact,
  controls: "The owner request succeeds and the anonymous request is denied",
  reproduction: "Repeat the recorded request as the peer identity",
  remediation: "Check object ownership before returning the object",
})

const task = Effect.fnUntraced(function* (store: Store, input: { key: string; asset: string; session?: string; second?: boolean }) {
  const actor = { owner, session: input.session ?? "validator", agent: "cyber-validate" }
  yield* store.coordination.run(actor, {
    action: "create",
    key: input.key,
    asset: input.asset,
    phase: "cyber-validate",
    procedure: "Reproduce the fixture claim with a healthy control",
    hypothesis: "A peer identity can read another identity's object",
  })
  yield* store.coordination.run(actor, { action: "claim", key: input.key, revision: 1 })
  yield* store.start({ ...actor, id: `${input.key}-execution`, tool: "read", input: {} })
  const output = (yield* store.finish(owner, `${input.key}-execution`, "completed", {
    note: "fixture validation",
  }))[0]!.id
  const evidence = [output]
  if (input.second) {
    const second = yield* store.artifact(
      owner,
      `${input.key}-execution`,
      "output",
      Buffer.from(JSON.stringify({ note: "second fixture validation output" })),
      "application/json",
    )
    evidence.push(second[0]!.id)
  }
  yield* store.coordination.run(actor, {
    action: "complete",
    key: input.key,
    revision: 2,
    outcome: "supported",
    rationale: "The peer read the owner marker and the healthy control denied it",
    evidence,
  })
  return { actor, output, evidence, validation: validation(input.key, input.asset) }
})

const candidate = (id: string, evidence: readonly string[]) => ({
  id,
  revision: 0,
  title: `Fixture ${id}`,
  status: "candidate" as const,
  rationale: "The fixture needs confirmation",
  evidence,
})

const review = Effect.fnUntraced(function* (
  store: Store,
  input: {
    finding: string
    revision: number
    validation: ReturnType<typeof validation>
    evidence: readonly string[]
    verdict: "support" | "refute" | "inconclusive"
    reviewer?: string
    control?: string
    control_evidence?: readonly string[]
  },
) {
  return yield* store.advice.review(
    owner,
    { session: input.reviewer ?? "critic", agent: "cyber-critic" },
    {
      finding: input.finding,
      revision: input.revision,
      validation: input.validation,
      evidence: input.evidence,
      verdict: input.verdict,
      reasons: "Fixture critic verdict",
      ...(input.control === undefined ? {} : { control: input.control }),
      ...(input.control_evidence === undefined ? {} : { control_evidence: input.control_evidence }),
    },
  )
})

const confirm = (store: Store, id: string, evidence: readonly string[], support: { task: string; asset: string }) =>
  store.finding(owner, {
    ...candidate(id, evidence),
    revision: 1,
    status: "confirmed",
    validation: validation(support.task, support.asset),
    rationale: "Confirmed by validation and an independent critic review",
  })

test("migration 15 opens an old database and applies the advice tables", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const file = path.join(tmp.path, "evidence.sqlite")
        yield* Effect.scoped(
          Effect.gen(function* () {
            const store = yield* ForkCyberStore.open(file)
            yield* store.append(owner, "existing advice evidence")
          }),
        )
        using database = new Database(file)
        for (const table of ["finding_chain_link", "finding_chain", "finding_variant", "finding_review", "finding_condition"])
          database.run(`DROP TABLE ${table}`)
        database.run("PRAGMA user_version = 15")
        const store = yield* ForkCyberStore.open(file)
        expect(database.query("PRAGMA user_version").get()).toEqual({ user_version: 19 })
        expect((yield* store.notes(owner))[0]?.content).toBe("existing advice evidence")
        for (const table of ["finding_review", "finding_condition", "finding_variant", "finding_chain", "finding_chain_link"])
          expect(
            database.query("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?").get(table),
          ).toBeTruthy()
        expect(yield* store.advice.chains(owner)).toMatchObject({ chains: [] })
      }),
    ),
  )
}, 15000)

test("the critic gate accepts only an independent support review for the exact subject", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { tmp, store } = yield* laboratory
        const prepared = yield* task(store, { key: "critic-task", asset: "fixture" })
        yield* store.finding(owner, candidate("critic-finding", prepared.evidence))
        const support = {
          finding: "critic-finding",
          revision: 1,
          validation: prepared.validation,
          evidence: prepared.evidence,
          verdict: "support" as const,
          control: "The healthy control denied the peer identity",
        }
        expect((yield* failure(review(store, { ...support, reviewer: "validator" })))).toContain("not independent")
        expect((yield* failure(review(store, { ...support, control: undefined })))).toContain("healthy control")
        yield* store.start({ id: "other-execution", owner: "other", session: "other", agent: "build", tool: "read", input: {} })
        const otherOutput = (yield* store.finish("other", "other-execution", "completed", { note: "other owner" }))[0]!.id
        expect(
          (yield* failure(review(store, { ...support, control_evidence: [otherOutput] }))),
        ).toContain("Control evidence")
        yield* review(store, { ...support, verdict: "refute", reviewer: "critic", control: undefined })
        expect((yield* failure(confirm(store, "critic-finding", prepared.evidence, { task: "critic-task", asset: "fixture" })))).toContain(
          "independent support review",
        )
        yield* review(store, {
          ...support,
          reviewer: "owner",
        })
        yield* confirm(store, "critic-finding", prepared.evidence, { task: "critic-task", asset: "fixture" })
        expect((yield* store.findings(owner))[0]).toMatchObject({ status: "confirmed", review: expect.any(String) })
        expect(JSON.parse(String((yield* store.findingsPage(owner)).items[0]!.review))).toMatchObject({
          verdict: "support",
          reviewer_session: "owner",
        })
        expect((yield* store.exportArchive(owner)).finding_reviews).toHaveLength(2)
        const report = yield* store.report(owner)
        expect(report.reviews).toMatchObject({
          confirmed: 1,
          independently_supported: 1,
          missing_count: 0,
          missing: [],
        })
        // The confirmation gate normally makes this unreachable. The aggregate must still disclose stored data
        // that contradicts it, and the coverage gate must fail instead of reporting a clean review count.
        using database = new Database(path.join(tmp.path, "evidence.sqlite"))
        database.run("DELETE FROM finding_review WHERE owner = 'owner'")
        const degraded = yield* store.report(owner)
        expect(degraded.reviews).toMatchObject({
          confirmed: 1,
          independently_supported: 0,
          missing_count: 1,
          missing: [{ finding: "critic-finding", revision: 2 }],
        })
        const coverage = yield* store.obligations.report(owner)
        expect(
          ForkCyberCoverageGate.evaluate({ ...coverage, reviews: degraded.reviews }).gates.find(
            (candidate) => candidate.id === "confirmed-reviews",
          ),
        ).toMatchObject({ status: "fail" })
      }),
    ),
  )
}, 25000)

test("a stale review subject cannot confirm after evidence changes", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store } = yield* laboratory
        const prepared = yield* task(store, { key: "stale-task", asset: "fixture", second: true })
        const [first, second] = prepared.evidence
        yield* store.finding(owner, candidate("stale-finding", prepared.evidence))
        yield* review(store, {
          finding: "stale-finding",
          revision: 1,
          validation: prepared.validation,
          evidence: [first!],
          verdict: "support",
          control: "The healthy control denied the peer identity",
        })
        expect((yield* failure(confirm(store, "stale-finding", prepared.evidence, { task: "stale-task", asset: "fixture" })))).toContain(
          "exact finding revision, validation and evidence",
        )
        yield* review(store, {
          finding: "stale-finding",
          revision: 1,
          validation: prepared.validation,
          evidence: prepared.evidence,
          verdict: "support",
          control: "The healthy control denied the peer identity",
        })
        yield* confirm(store, "stale-finding", prepared.evidence, { task: "stale-task", asset: "fixture" })
        expect((yield* store.findings(owner))[0]?.status).toBe("confirmed")
        expect(second).toBeString()
      }),
    ),
  )
}, 25000)

test("variant analysis links same-rule siblings and excludes other rules and classes", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store } = yield* laboratory
        yield* store.obligations.compile(owner)
        const list = yield* store.obligations.list(owner, { limit: 100 })
        const source = list.items.find((item) => item.asset_locator === items && item.class === "authz_object")!
        const validator = { owner, session: "validator", agent: "cyber-validate" }
        const detail = yield* store.obligations.get(owner, source.id)
        yield* ForkCyberObligationsTools.run(store, validator, {
          action: "claim",
          id: source.id,
          revision: detail.obligation.task.revision!,
        })
        yield* store.start({ ...validator, id: "variant-authz", tool: "cyber_authz", input: {} })
        const output = (yield* store.finish(owner, "variant-authz", "completed", authzSummary("supported")))[0]!.id
        yield* ForkCyberObligationsTools.run(store, validator, {
          action: "complete",
          id: source.id,
          revision: 2,
          outcome: "supported",
          rationale: "The peer read the owner marker and the healthy control denied it",
          evidence: [output],
        })
        yield* store.finding(owner, candidate("items-finding", [output]))
        const support = validation(`obligation:${source.id}`, items)
        yield* review(store, {
          finding: "items-finding",
          revision: 1,
          validation: support,
          evidence: [output],
          verdict: "support",
          control: "The healthy control denied the peer identity",
        })
        yield* store.finding(owner, {
          ...candidate("items-finding", [output]),
          revision: 1,
          status: "confirmed",
          validation: support,
          rationale: "Confirmed by validation and an independent critic review",
        })
        const result = yield* ForkCyberAdviceTools.variants(store, primary, { action: "siblings", finding: "items-finding" })
        expect(result.available).toBe(true)
        if (!result.available) throw new Error("expected variants")
        expect(result.source).toMatchObject({ obligation: source.id, rule_id: source.rule_id, class: "authz_object" })
        const linked = result.siblings.find((sibling) => sibling.asset_locator === orders)
        expect(linked).toMatchObject({ state: "planned", bucket: "not_started", linked: true })
        expect(result.siblings.some((sibling) => sibling.asset_locator === created)).toBe(false)
        expect(result.siblings.some((sibling) => sibling.asset_locator === admin)).toBe(false)
        expect(result.siblings.some((sibling) => sibling.asset === source.asset)).toBe(false)
        expect(result.counts).toEqual({ siblings: 1, linked: 1, existing: 0 })
        expect((yield* store.exportArchive(owner)).finding_variants).toMatchObject([
          { finding: "items-finding", obligation: linked!.obligation, rule_id: source.rule_id, class: "authz_object" },
        ])
        const again = yield* ForkCyberAdviceTools.variants(store, primary, { action: "siblings", finding: "items-finding" })
        expect(again.available && again.counts).toEqual({ siblings: 1, linked: 0, existing: 1 })
        const report = yield* store.report(owner)
        expect(report.finding_variants).toMatchObject([
          { owner, finding: "items-finding", obligation: linked!.obligation, rule_id: source.rule_id, class: "authz_object" },
        ])
        expect(report.limitations.join(" ")).toContain("chain links record provenance")
      }),
    ),
  )
}, 30000)

test("variant analysis returns unavailable without an obligation-backed validation task", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store } = yield* laboratory
        yield* store.obligations.compile(owner)
        const prepared = yield* task(store, { key: "manual-review", asset: "query.ts" })
        yield* store.finding(owner, candidate("manual-finding", prepared.evidence))
        yield* review(store, {
          finding: "manual-finding",
          revision: 1,
          validation: prepared.validation,
          evidence: prepared.evidence,
          verdict: "support",
          control: "The parameterized healthy control did not change the query",
        })
        yield* confirm(store, "manual-finding", prepared.evidence, { task: "manual-review", asset: "query.ts" })
        const result = yield* ForkCyberAdviceTools.variants(store, primary, { action: "siblings", finding: "manual-finding" })
        expect(result).toMatchObject({ available: false })
        expect(String("reason" in result && result.reason)).toContain("obligation-backed")
      }),
    ),
  )
}, 25000)

test("chains validate only matched conditions with endpoint evidence and never become findings", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store } = yield* laboratory
        const first = yield* task(store, { key: "chain-read", asset: "read.ts" })
        const second = yield* task(store, { key: "chain-credential", asset: "credentials.ts" })
        const third = yield* task(store, { key: "chain-unrelated", asset: "pricing.ts" })
        for (const [id, prepared] of [
          ["finding-read", first],
          ["finding-credential", second],
          ["finding-pricing", third],
        ] as const) {
          yield* store.finding(owner, candidate(id, prepared.evidence))
          yield* review(store, {
            finding: id,
            revision: 1,
            validation: prepared.validation,
            evidence: prepared.evidence,
            verdict: "support",
            control: "The healthy control denied the peer identity",
          })
          yield* confirm(store, id, prepared.evidence, { task: prepared.validation.task, asset: prepared.validation.asset })
        }
        yield* store.finding(owner, candidate("finding-candidate", first.evidence))
        const conditionsOnCandidate = yield* failure(
          ForkCyberAdviceTools.chain(store, primary, {
            action: "conditions",
            finding: "finding-candidate",
            preconditions: [],
            postconditions: ["object_read"],
          }),
        )
        expect(conditionsOnCandidate).toContain("confirmed finding")
        yield* ForkCyberAdviceTools.chain(store, primary, {
          action: "conditions",
          finding: "finding-read",
          preconditions: [],
          postconditions: ["object_write"],
        })
        yield* ForkCyberAdviceTools.chain(store, primary, {
          action: "conditions",
          finding: "finding-read",
          preconditions: [],
          postconditions: ["object_read"],
        })
        const page = yield* store.findingsPage(owner)
        const readFinding = page.items.find((finding) => finding.id === "finding-read")!
        expect(JSON.parse(String(readFinding.postconditions))).toEqual(["object_read"])
        expect(JSON.parse(String(readFinding.preconditions))).toEqual([])
        expect((yield* store.findings(owner)).find((finding) => finding.id === "finding-read")?.postconditions).toBe(
          JSON.stringify(["object_read"]),
        )
        yield* ForkCyberAdviceTools.chain(store, primary, {
          action: "conditions",
          finding: "finding-credential",
          preconditions: ["object_read"],
          postconditions: ["credentials"],
        })
        yield* ForkCyberAdviceTools.chain(store, primary, {
          action: "conditions",
          finding: "finding-pricing",
          preconditions: ["credentials"],
          postconditions: [],
        })
        const defined = yield* ForkCyberAdviceTools.chain(store, primary, {
          action: "define",
          title: "Read object to credentials",
          nodes: ["finding-read", "finding-credential"],
        })
        expect(defined).toMatchObject({ status: "described" })
        if (!("id" in defined)) throw new Error("expected a defined chain")
        const linked = yield* ForkCyberAdviceTools.chain(store, primary, {
          action: "link",
          chain: defined.id,
          from: "finding-read",
          to: "finding-credential",
          evidence: first.output,
          note: "The read output is the recorded pivot",
        })
        expect(linked).toMatchObject({
          status: "validated",
          nodes: [{ id: "finding-read" }, { id: "finding-credential" }],
          links: [{ matched: ["object_read"], evidence: first.output }],
        })
        if (!("nodes" in linked)) throw new Error("expected a chain")
        expect(linked.nodes[0]).toMatchObject({ postconditions: ["object_read"], preconditions: [] })
        const described = yield* ForkCyberAdviceTools.chain(store, primary, {
          action: "define",
          title: "Read object to credentials without evidence",
          nodes: ["finding-read", "finding-credential"],
        })
        if (!("id" in described)) throw new Error("expected a defined chain")
        const read = yield* ForkCyberAdviceTools.chain(store, primary, { action: "read", id: described.id })
        if (!("chains" in read)) throw new Error("expected chains")
        expect(read.chains[0]).toMatchObject({ status: "described" })
        expect(read.chains[0]!.status).not.toBe("confirmed")
        expect(String(read.chains[0]!.reason)).toContain("lack recorded evidence")
        const served = yield* ForkCyberAdviceTools.chain(store, primary, {
          action: "define",
          title: "Mismatched predicates",
          nodes: ["finding-read", "finding-pricing"],
        })
        if (!("id" in served)) throw new Error("expected a defined chain")
        const mismatch = yield* failure(
          ForkCyberAdviceTools.chain(store, primary, {
            action: "link",
            chain: served.id,
            from: "finding-read",
            to: "finding-pricing",
            evidence: first.output,
          }),
        )
        expect(mismatch).toContain("no matching postcondition")
        const unconfirmed = yield* failure(
          ForkCyberAdviceTools.chain(store, primary, {
            action: "define",
            title: "Unconfirmed node",
            nodes: ["finding-read", "finding-candidate"],
          }),
        )
        expect(unconfirmed).toContain("confirmed finding")
        const unrelated = yield* failure(
          ForkCyberAdviceTools.chain(store, primary, {
            action: "link",
            chain: served.id,
            from: "finding-read",
            to: "finding-pricing",
            evidence: third.output,
          }),
        )
        expect(unrelated).toContain("no matching postcondition")
        const evidenceCheck = yield* ForkCyberAdviceTools.chain(store, primary, {
          action: "define",
          title: "Evidence must belong to an endpoint",
          nodes: ["finding-read", "finding-credential"],
        })
        if (!("id" in evidenceCheck)) throw new Error("expected a defined chain")
        expect(
          yield* failure(
            ForkCyberAdviceTools.chain(store, primary, {
              action: "link",
              chain: evidenceCheck.id,
              from: "finding-read",
              to: "finding-credential",
              evidence: third.output,
            }),
          ),
        ).toContain("Link evidence")
        expect(Schema.is(ForkCyberChains.Predicate)("object_read")).toBe(true)
        expect(Schema.is(ForkCyberChains.Predicate)("root")).toBe(false)
        expect(
          Schema.is(ForkCyberAdviceTools.Chain)({
            action: "conditions",
            finding: "finding-read",
            preconditions: ["root"],
            postconditions: [],
          }),
        ).toBe(false)
        expect((yield* store.findings(owner)).filter((finding) => finding.status === "confirmed")).toHaveLength(3)
        expect((yield* store.findings(owner)).some((finding) => finding.id === defined.id)).toBe(false)
        const late = yield* ForkCyberAdviceTools.chain(store, primary, {
          action: "define",
          title: "Credentials to pricing",
          nodes: ["finding-credential", "finding-pricing"],
        })
        if (!("id" in late)) throw new Error("expected a defined chain")
        const lateLinked = yield* ForkCyberAdviceTools.chain(store, primary, {
          action: "link",
          chain: late.id,
          from: "finding-credential",
          to: "finding-pricing",
          evidence: second.output,
        })
        expect(lateLinked).toMatchObject({ status: "validated", links: [{ matched: ["credentials"] }] })
        yield* store.finding(owner, {
          ...candidate("finding-pricing", third.evidence),
          revision: 2,
          title: "Discarded after review",
          status: "discarded",
          rationale: "A later review withdrew the confirmed pricing claim",
        })
        const degraded = yield* ForkCyberAdviceTools.chain(store, primary, { action: "read", id: late.id })
        if (!("chains" in degraded)) throw new Error("expected chains")
        expect(degraded.chains[0]).toMatchObject({ status: "described" })
        expect(String(degraded.chains[0]!.reason)).toContain("not confirmed")
        expect((yield* store.findings(owner)).filter((finding) => finding.status === "confirmed")).toHaveLength(2)
        const report = yield* store.report(owner)
        expect(report.finding_conditions).toHaveLength(4)
        expect(report.finding_conditions).toEqual(
          expect.arrayContaining([
            expect.objectContaining({ owner, finding: "finding-credential", kind: "precondition", predicate: "object_read" }),
            expect.objectContaining({ owner, finding: "finding-credential", kind: "postcondition", predicate: "credentials" }),
            expect.objectContaining({ owner, finding: "finding-read", kind: "postcondition", predicate: "object_read" }),
            expect.objectContaining({ owner, finding: "finding-pricing", kind: "precondition", predicate: "credentials" }),
          ]),
        )
        expect(report.finding_chains.map((chain) => chain.title)).toEqual(
          expect.arrayContaining(["Read object to credentials", "Credentials to pricing"]),
        )
        expect(report.finding_chain_links).toEqual(
          expect.arrayContaining([
            expect.objectContaining({ owner, chain: defined.id, from_finding: "finding-read", to_finding: "finding-credential", evidence: first.output }),
            expect.objectContaining({ owner, chain: late.id, from_finding: "finding-credential", to_finding: "finding-pricing", evidence: second.output }),
          ]),
        )
        expect(report.limitations.join(" ")).toContain("chain links record provenance")
      }),
    ),
  )
}, 40000)

test("retired advice tools have no native decision declarations and keep subject stability", () => {
  for (const tool of ["cyber_variants", "cyber_chain"])
    expect(ForkCyberDecision.declaration(tool)).toBeUndefined()
  expect(ForkCyberAdvice.subject({ finding: "a", revision: 1, validation: { b: 2, a: 1 }, evidence: ["y", "x", "x"] })).toBe(
    ForkCyberAdvice.subject({ finding: "a", revision: 1, validation: { a: 1, b: 2 }, evidence: ["x", "y"] }),
  )
})

test("findings candidate reviews accept support, reject refute, refuse self-review and invalidate on concurrent edits", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const file = path.join(tmp.path, "evidence.sqlite")
        const store = yield* ForkCyberStore.open(file)
        const actor = { owner, session: "owner", agent: "build" }
        yield* store.start({ ...actor, id: "review-run", tool: "http_request", input: {} })
        const output = (yield* store.finish(owner, "review-run", "completed", { status: 200 }))[0]!.id
        yield* store.start({ ...actor, id: "review-run-2", tool: "http_request", input: {} })
        const second = (yield* store.finish(owner, "review-run-2", "completed", { status: 403 }))[0]!.id
        const validation = {
          executions: ["review-run"],
          result: "supported" as const,
          asset: "fixture",
          method: "dynamic" as const,
          identity: "peer identity",
          expected: "denied",
          observed: "owner item returned",
          impact: "peer reads another account object",
          controls: "healthy control denied access",
          reproduction: "repeat recorded request",
          remediation: "check ownership",
        }
        const failure = <A, E>(effect: Effect.Effect<A, E>) =>
          Effect.map(Effect.flip(effect), (error) => String(error instanceof Error ? error.message : error))
        const prepare = (id: string, evidence: readonly string[] = [output]) =>
          Effect.gen(function* () {
            yield* store.finding(owner, {
              id,
              revision: 0,
              title: `Candidate ${id}`,
              status: "candidate",
              rationale: "Candidate for independent review",
              evidence,
            })
            yield* store.validateFinding(owner, { finding: id, revision: 1, validation })
          })

        // Missing validation cannot be reviewed; support without a healthy control is refused.
        yield* store.finding(owner, {
          id: "no-validation",
          revision: 0,
          title: "Unvalidated candidate",
          status: "candidate",
          rationale: "No validation record yet",
          evidence: [output],
        })
        expect(
          yield* failure(
            store.reviewFinding(
              owner,
              { session: "critic", agent: "cyber-critic" },
              {
                finding: "no-validation",
                revision: 1,
                verdict: "support",
                reasons: "Should require validation",
                control: "Control denied",
              },
            ),
          ),
        ).toContain("requires a recorded validation")
        yield* prepare("control-required")
        expect(
          yield* failure(
            store.reviewFinding(
              owner,
              { session: "critic", agent: "cyber-critic" },
              {
                finding: "control-required",
                revision: 1,
                verdict: "support",
                reasons: "Support without a control must fail",
              },
            ),
          ),
        ).toContain("healthy control")

        // Acceptance through findings.review; the validation author cannot review its own validation.
        yield* prepare("accepted")
        expect(
          yield* failure(
            store.reviewFinding(
              owner,
              { session: "owner", agent: "build" },
              {
                finding: "accepted",
                revision: 1,
                verdict: "support",
                reasons: "Self review",
                control: "Healthy control denied access",
              },
            ),
          ),
        ).toContain("not independent")
        const accepted = yield* store.reviewFinding(
          owner,
          { session: "critic", agent: "cyber-critic" },
          {
            finding: "accepted",
            revision: 1,
            verdict: "support",
            reasons: "Reproduced the fixture read and checked the control",
            control: "Healthy control denied access",
          },
        )
        expect(accepted).toMatchObject({ finding: "accepted", verdict: "support", reviewer_session: "critic" })
        yield* store.finding(owner, {
          id: "accepted",
          revision: 1,
          title: "Candidate accepted",
          status: "confirmed",
          rationale: "Confirmed through independent findings review",
          evidence: [output],
        })
        expect((yield* store.report(owner)).reviews).toMatchObject({
          confirmed: 1,
          independently_supported: 1,
          missing_count: 0,
        })

        // A refute verdict is recorded but does not satisfy confirmation.
        yield* prepare("refuted")
        const refuted = yield* store.reviewFinding(
          owner,
          { session: "critic", agent: "cyber-critic" },
          {
            finding: "refuted",
            revision: 1,
            verdict: "refute",
            reasons: "The healthy control behaved the same way",
            control: "Control also returned the item",
          },
        )
        expect(refuted.verdict).toBe("refute")
        expect(
          yield* failure(
            store.finding(owner, {
              id: "refuted",
              revision: 1,
              title: "Candidate refuted",
              status: "confirmed",
              rationale: "Should not confirm after refute",
              evidence: [output],
            }),
          ),
        ).toContain("independent support review")

        // Updating the candidate revision or evidence invalidates the prior review and validation.
        yield* prepare("edited")
        yield* store.reviewFinding(
          owner,
          { session: "critic", agent: "cyber-critic" },
          {
            finding: "edited",
            revision: 1,
            verdict: "support",
            reasons: "Original evidence and validation",
            control: "Healthy control denied access",
          },
        )
        yield* store.finding(owner, {
          id: "edited",
          revision: 1,
          title: "Candidate edited",
          status: "candidate",
          rationale: "Evidence changed concurrently",
          evidence: [second],
        })
        expect((yield* store.findings(owner)).find((finding) => finding.id === "edited")?.review).toBeNull()
        expect((yield* store.exportArchive(owner)).finding_reviews.some((row) => row.finding === "edited")).toBe(false)
        expect(
          yield* failure(
            store.reviewFinding(
              owner,
              { session: "critic", agent: "cyber-critic" },
              {
                finding: "edited",
                revision: 1,
                verdict: "support",
                reasons: "Stale revision",
                control: "Healthy control denied access",
              },
            ),
          ),
        ).toContain("stale")
        expect(
          yield* failure(
            store.finding(owner, {
              id: "edited",
              revision: 2,
              title: "Candidate edited",
              status: "confirmed",
              rationale: "Old review/validation must be invalid",
              evidence: [second],
            }),
          ),
        ).toContain("validation record")

        // A concurrent writer advances the candidate while another store still holds the old revision.
        yield* prepare("concurrent")
        yield* store.reviewFinding(
          owner,
          { session: "critic", agent: "cyber-critic" },
          {
            finding: "concurrent",
            revision: 1,
            verdict: "support",
            reasons: "Reviewed current revision",
            control: "Healthy control denied access",
          },
        )
        const other = yield* ForkCyberStore.open(file)
        yield* other.finding(owner, {
          id: "concurrent",
          revision: 1,
          title: "Candidate concurrently edited",
          status: "candidate",
          rationale: "Concurrent writer changed evidence",
          evidence: [second],
        })
        expect(
          yield* failure(
            store.finding(owner, {
              id: "concurrent",
              revision: 1,
              title: "Candidate concurrently edited",
              status: "confirmed",
              rationale: "Stale concurrent confirm",
              evidence: [output],
              validation,
            }),
          ),
        ).toContain("Finding changed concurrently")
      }),
    ),
  )
}, 25000)

