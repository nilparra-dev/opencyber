import { expect, test } from "bun:test"
import { Effect, Option, Schema } from "effect"
import { ForkCyberDecision } from "@opencode/core/fork-cyber/decision"
import { chmod, mkdtemp, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import path from "node:path"
import { ForkCyberFuzz } from "@opencode/core/fork-cyber/fuzz"
import { ForkCyberFuzzProfiles } from "@opencode/core/fork-cyber/fuzz-profiles"
import { ForkCyberKali } from "@opencode/core/fork-cyber/kali"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { ForkCyberFuzzTools } from "@opencode/core/fork-cyber/tools/fuzz"
import { ForkCyberObligationsTools } from "@opencode/core/fork-cyber/tools/obligations"
import { tmpdirScoped } from "../fixture/tmpdir"

const owner = "owner"
const manifest = {
  engagement: "fuzz-lab",
  authorized_by: "operator",
  authorization_ref: "fixture",
  scope: { domains: ["127.0.0.1"], cidrs: [], excluded: [] },
  rules_of_engagement: {
    no_dos: true,
    max_rps: 1000,
    window: "test",
    contact: "operator",
    network: {
      connections_per_second: 10,
      packets_per_second: 100,
      bytes_per_job: 1048576,
      bytes_total: 10485760,
      duration_ms: 60000,
    },
  },
}
const config = {
  image: "sha256:" + "a".repeat(64),
  network: { kind: "scoped" as const, name: "audit-lab" },
  timeout_ms: 60000,
}
const assessment = { owner, session: owner, agent: "build", manifest }
const resolve = () => Effect.succeed({ owner, session: owner, agent: "build", manifest, permission: () => Effect.void })

const schema = JSON.stringify({
  openapi: "3.0.0",
  info: { title: "fuzz-lab", version: "1" },
  paths: {
    "/items/{id}": {
      get: {
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "integer" } }],
        responses: { "200": { description: "ok" }, "500": { description: "error" } },
      },
    },
  },
})

const junit = [
  '<?xml version="1.0" encoding="utf-8"?>',
  "<testsuites>",
  '  <testsuite name="schemathesis" tests="2" failures="1" errors="0" skipped="0">',
  '    <testcase name="GET /items/1" classname="schemathesis" time="0.01">',
  "      <failure>1. Test Case ID: 1234",
  "",
  "- Undefined status code",
  "",
  "[500] Internal Server Error:",
  "",
  '    {"error":"boom"}',
  "",
  "Reproduce with:",
  "",
  "    curl -X GET http://127.0.0.1:8080/items/1</failure>",
  "    </testcase>",
  '    <testcase name="GET /health" classname="schemathesis" time="0.01"/>',
  "  </testsuite>",
  "</testsuites>",
].join("\n")

const nuclei = JSON.stringify({
  "template-id": "opencyber-lab-marker",
  info: { name: "OpenCyber laboratory marker", severity: "info", tags: ["opencyber", "lab"] },
  type: "http",
  host: "127.0.0.1:8080",
  "matched-at": "http://127.0.0.1:8080/marker?token=SECRET",
  url: "http://127.0.0.1:8080/marker?token=SECRET",
  "matcher-name": "word",
  request: "GET /marker?token=SECRET HTTP/1.1\nHost: 127.0.0.1",
  response: "HTTP/1.1 200 OK\n\nOPENCYBER-FUZZ-MARKER",
  timestamp: "2026-11-30T00:00:00Z",
})

const zap = JSON.stringify({
  "@version": "2.15.0",
  site: [
    {
      "@name": "http://127.0.0.1:8080",
      alerts: [
        {
          pluginid: "10038",
          alert: "Content Security Policy Header Not Set",
          riskdesc: "Low (Medium)",
          confidence: "Medium",
          instances: [
            {
              uri: "http://127.0.0.1:8080/app?token=SECRET",
              method: "GET",
              "request-header": "GET /app?token=SECRET HTTP/1.1",
              "response-header": "HTTP/1.1 200 OK",
              "response-body": "<html>",
            },
          ],
        },
      ],
    },
  ],
})

const burp = [
  '<?xml version="1.0"?>',
  '<issues burpVersion="2025.1">',
  "  <issue>",
  "    <serialNumber>1</serialNumber>",
  "    <type>2097920</type>",
  "    <name>Cross-site scripting (reflected)</name>",
  "    <host>http://127.0.0.1:8080</host>",
  "    <path>/search</path>",
  "    <location>/search</location>",
  "    <severity>High</severity>",
  "    <confidence>Certain</confidence>",
  "    <requestresponse>",
  '      <request base64="true">R0VUIC9zZWFyY2g/cT08c2NyaXB0PiBIVFRQLzEuMQ0KSG9zdDogMTI3LjAuMC4xOjgwODA=</request>',
  '      <response base64="true">SFRUUC8xLjEgMjAwIE9LDQoNCjxodG1sPjxib2R5PnJlc3VsdHM8L2JvZHk+PC9odG1sPg==</response>',
  "    </requestresponse>",
  "  </issue>",
  "</issues>",
].join("\n")

const restler = JSON.stringify({
  bugs: [
    {
      check: "500 response",
      method: "GET",
      url: "http://127.0.0.1:8080/items/1?token=SECRET",
      status: 500,
      severity: "High",
      request: { method: "GET", url: "http://127.0.0.1:8080/items/1?token=SECRET" },
      response: { status: 500, body: "boom" },
    },
  ],
})

const body = (bytes: string) => Buffer.from(bytes)
const engineReport = (
  engine: string,
  version: string,
  argv: readonly string[],
  exitCode: number,
  templateSet: string | null = null,
  declaredVersion = version,
) =>
  JSON.stringify({
    engine,
    declared_version: declaredVersion,
    version,
    template_set: templateSet,
    argv,
    exit_code: exitCode,
    started_at: 1,
    finished_at: 2,
  })

const scripted = (files: readonly { name: string; bytes: string }[], stdout = "engine output") => ({
  exit_code: 0,
  stdout,
  stderr: "",
  files,
})

const laboratory = Effect.gen(function* () {
  const tmp = yield* tmpdirScoped()
  const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
  return { tmp, store }
})

const seedArtifact = (store: Effect.Success<ReturnType<typeof ForkCyberStore.open>>, text: string) =>
  Effect.gen(function* () {
    const id = "seed-" + crypto.randomUUID()
    yield* store.start({
      id,
      owner,
      session: owner,
      agent: "build",
      tool: "http_request",
      input: {},
    })
    const artifact = yield* store.artifact(owner, id, "input", body(text), "application/json")
    yield* store.finish(owner, id, "completed", {})
    return artifact[0]!.id
  })

const fake = (
  store: Effect.Success<ReturnType<typeof ForkCyberStore.open>>,
  script: ReturnType<typeof scripted>,
  verify?: (argv: readonly string[]) => void,
) =>
  ForkCyberKali.manager(store, "test-profile", config, {
    backend: "fake",
    fake: {
      handler: ({ input }) =>
        Effect.sync(() => {
          if (verify) verify(input.argv)
          return script
        }),
    },
  })

const profile = "api-readonly"
const target = "http://127.0.0.1:8080"

test("the tool schema and decision table keep the model to a profile id", () => {
  expect(
    Schema.is(ForkCyberFuzzTools.Action)({
      action: "profile",
      profile: "api-readonly",
      target: "http://127.0.0.1:8080",
      artifact: "artifact",
    }),
  ).toBe(true)
  const decoded = Schema.decodeUnknownOption(ForkCyberFuzzTools.Action)({
    action: "profile",
    profile: "api-readonly",
    target: "http://127.0.0.1:8080",
    artifact: "artifact",
    argv: ["nuclei"],
  } as never)
  expect(Option.isSome(decoded)).toBe(true)
  expect(Option.isSome(decoded) && "argv" in decoded.value).toBe(false)
  expect(
    Schema.is(ForkCyberFuzzTools.Action)({
      action: "sequence",
      profile: "api-readonly",
      observation: "artifact",
      confirmation: { url: "http://127.0.0.1:8080/observed", marker: "marker" },
    }),
  ).toBe(false)
  expect(ForkCyberDecision.declaration("cyber_fuzz")).toEqual({ profile: "R1", import: "R0", sequence: "R1" })
  expect(
    ForkCyberDecision.decide({
      mode: "assessment",
      agent: "cyber-validate",
      tool: "cyber_fuzz",
      input: { action: "profile", profile: "api-readonly", target: "http://127.0.0.1:8080" },
    }),
  ).toEqual({ decision: "allow", reason: "allowed", risk: "R1" })
  expect(ForkCyberDecision.available("assessment", "cyber-code-review", "cyber_fuzz")).toBe(false)
  expect(ForkCyberDecision.available("assessment", "cyber-recon", "cyber_fuzz")).toBe(true)
})

test("fixed argv snapshots never accept model argv", () => {
  const api = ForkCyberFuzzProfiles.builtin[0]!
  const web = ForkCyberFuzzProfiles.builtin[1]!
  const apiCommand = ForkCyberFuzz.commandFor(api, target)
  expect(apiCommand.engine).toEqual([
    "/opt/opencyber/venv/bin/schemathesis",
    "run",
    "/work/schema.json",
    "--base-url",
    target,
    "--checks",
    "all",
    "--hypothesis-max-examples",
    "10",
    "--hypothesis-seed",
    "0",
    "--workers",
    "1",
    "--max-failures",
    "10",
    "--rate-limit",
    "5/s",
    "--request-timeout",
    "5000",
    "--method",
    "^(GET)$",
    "--junit-xml",
    "/work/schemathesis.xml",
    "--no-color",
  ])
  expect(apiCommand.wrapper.slice(0, 4)).toEqual(["python3", "-I", "-c", ForkCyberFuzz.RUNNER])
  expect(JSON.parse(apiCommand.wrapper[4]!)).toEqual({
    engine: "schemathesis",
    version: "3.39.16",
    template_set: null,
    template_manifest: null,
    output_file: null,
    versions_file: "/opt/opencyber/fuzz-versions.txt",
    argv: apiCommand.engine,
    allowed_exit_codes: [0, 1],
  })
  const webCommand = ForkCyberFuzz.commandFor(web, target)
  expect(webCommand.engine).toEqual([
    "nuclei",
    "-target",
    target,
    "-t",
    "/opt/opencyber/nuclei-templates/templates",
    "-jsonl",
    "-o",
    "/work/nuclei.jsonl",
    "-rl",
    "5",
    "-timeout",
    "30",
    "-retries",
    "0",
    "-ni",
    "-duc",
    "-nc",
  ])
  expect(webCommand.outputs).toEqual(["nuclei.jsonl", "fuzz-engine.json"])
  expect(webCommand.wrapper[4]).not.toContain("--base-url")
})

test("parser fixtures carry observations and hashes without bodies or query strings", () => {
  const schemathesis = ForkCyberFuzz.parseSchemathesis(junit)
  expect(schemathesis.observations).toHaveLength(1)
  expect(schemathesis.observations[0]).toMatchObject({
    source: "schemathesis",
    method: "GET",
    path: "/items/1",
    check: "Undefined status code",
    status: 500,
  })
  expect(schemathesis.observations[0]!.request_sha256).toHaveLength(64)
  expect(schemathesis.observations[0]!.response_sha256).toHaveLength(64)
  expect(schemathesis.parse_errors).toEqual([])

  const nucleiParsed = ForkCyberFuzz.parseNuclei(nuclei, "opencyber-readonly-v1")
  expect(nucleiParsed.observations[0]).toMatchObject({
    source: "nuclei",
    template: "opencyber-lab-marker",
    severity: "info",
    matched_at: "http://127.0.0.1:8080/marker",
    template_set: "opencyber-readonly-v1",
  })
  expect(JSON.stringify(nucleiParsed)).not.toContain("SECRET")
  expect(nucleiParsed.observations[0]!.request_sha256).toHaveLength(64)

  const zapParsed = ForkCyberFuzz.parseZap(zap)
  expect(zapParsed.observations[0]).toMatchObject({
    source: "zap",
    method: "GET",
    path: "/app",
    check: "Content Security Policy Header Not Set",
    severity: "Low (Medium)",
  })
  expect(JSON.stringify(zapParsed)).not.toContain("SECRET")
  expect(zapParsed.observations[0]!.request_sha256).toHaveLength(64)

  const burpParsed = ForkCyberFuzz.parseBurp(burp)
  expect(burpParsed.observations[0]).toMatchObject({
    source: "burp",
    method: "GET",
    path: "/search",
    check: "Cross-site scripting (reflected)",
    severity: "High",
  })
  expect(burpParsed.observations[0]!.request_sha256).toHaveLength(64)
  expect(burpParsed.observations[0]!.response_sha256).toHaveLength(64)

  const restlerParsed = ForkCyberFuzz.parseRestler(restler)
  expect(restlerParsed.observations[0]).toMatchObject({
    source: "restler",
    method: "GET",
    path: "/items/1",
    check: "500 response",
    status: 500,
    severity: "High",
  })
  expect(JSON.stringify(restlerParsed)).not.toContain("SECRET")
})

test("malformed fixtures become explicit errors, never silence", () => {
  expect(() => ForkCyberFuzz.parseSchemathesis("<testsuites></testsuites>")).toThrow("no testsuite")
  const nucleiParsed = ForkCyberFuzz.parseNuclei('{"template-id":"x"}\nnot-json')
  expect(nucleiParsed.parse_errors.length).toBe(2)
  expect(() => ForkCyberFuzz.parseZap("{")).toThrow()
  expect(() => ForkCyberFuzz.parseBurp("<notissues/>")).toThrow("no issues")
  expect(() => ForkCyberFuzz.parseRestler("{}")).toThrow("no bugs")
})

test("a profile run uses the fixed command and returns reproduced evidence", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store } = yield* laboratory
        const artifact = yield* seedArtifact(store, schema)
        const api = ForkCyberFuzzProfiles.builtin[0]!
        const command = ForkCyberFuzz.commandFor(api, target)
        const engine = fake(
          store,
          scripted([
            { name: "schemathesis.xml", bytes: junit },
            {
              name: "fuzz-engine.json",
              bytes: engineReport("schemathesis", "3.39.16", command.engine, 1),
            },
          ]),
          (argv) => {
            expect(argv.slice(0, 4)).toEqual(["python3", "-I", "-c", ForkCyberFuzz.RUNNER])
            expect(JSON.parse(argv[4]!)).toMatchObject({ argv: command.engine })
          },
        )
        const result = yield* ForkCyberFuzz.profile(
          store,
          assessment,
          { profile, target, artifact },
          { profiles: ForkCyberFuzzProfiles.builtin, config, manager: engine },
        )
        expect(result).toMatchObject({
          format: "opencyber-fuzz-v1",
          action: "profile",
          engine: "schemathesis",
          version: "3.39.16",
          profile_sha256: api.sha256,
          oracle: "reproduced",
        })
        expect(result.observations[0]).toMatchObject({
          method: "GET",
          path: "/items/1",
          check: "Undefined status code",
          status: 500,
        })
        expect(result.observations[0]!.evidence).toBe(result.reports?.result ?? null)
        expect(result.evidence).toHaveLength(1)
        expect(result.engine_execution).toBeDefined()
        expect(result.execution).not.toBe(result.engine_execution)
        const evidence = yield* store.readArtifact(owner, result.evidence[0]!)
        const text = evidence.bytes.toString("utf8")
        expect(text).not.toContain("boom")
        expect(text).not.toContain("curl")
        expect(text).toContain('"oracle":"reproduced"')
        expect((yield* store.executionsPage(owner, { tool: "cyber_fuzz" })).items).toHaveLength(1)
        expect((yield* store.executionsPage(owner, { tool: "kali_run" })).items).toHaveLength(1)
      }),
    ),
  )
}, 30000)

test("engine version, template set and argv drift are refused at execution time", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store } = yield* laboratory
        const artifact = yield* seedArtifact(store, schema)
        const api = ForkCyberFuzzProfiles.builtin[0]!
        const apiCommand = ForkCyberFuzz.commandFor(api, target)
        const version = fake(
          store,
          scripted([
            { name: "schemathesis.xml", bytes: junit },
            {
              name: "fuzz-engine.json",
              bytes: engineReport("schemathesis", "9.9.9", apiCommand.engine, 1, null, "3.39.16"),
            },
          ]),
        )
        const versionError = yield* ForkCyberFuzz.profile(
          store,
          assessment,
          { profile, target, artifact },
          { profiles: ForkCyberFuzzProfiles.builtin, config, manager: version },
        ).pipe(Effect.flip)
        expect(String(versionError)).toContain("profile requires " + ForkCyberFuzzProfiles.SCHEMATHESIS_VERSION)

        const argv = fake(
          store,
          scripted([
            { name: "schemathesis.xml", bytes: junit },
            {
              name: "fuzz-engine.json",
              bytes: engineReport("schemathesis", "3.39.16", [...apiCommand.engine, "--extra"], 1),
            },
          ]),
        )
        const argvError = yield* ForkCyberFuzz.profile(
          store,
          assessment,
          { profile, target, artifact },
          { profiles: ForkCyberFuzzProfiles.builtin, config, manager: argv },
        ).pipe(Effect.flip)
        expect(String(argvError)).toContain("fixed profile command")

        const web = ForkCyberFuzzProfiles.builtin[1]!
        const webCommand = ForkCyberFuzz.commandFor(web, target)
        const template = fake(
          store,
          scripted([
            { name: "nuclei.jsonl", bytes: "" },
            {
              name: "fuzz-engine.json",
              bytes: engineReport("nuclei", "3.11.1", webCommand.engine, 0, "unreviewed"),
            },
          ]),
        )
        const templateError = yield* ForkCyberFuzz.profile(
          store,
          assessment,
          { profile: "web-readonly", target },
          { profiles: ForkCyberFuzzProfiles.builtin, config, manager: template },
        ).pipe(Effect.flip)
        expect(String(templateError)).toContain("template set")
      }),
    ),
  )
}, 30000)

test("unknown profiles, out-of-scope targets and artifact limits send no traffic", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store } = yield* laboratory
        const artifact = yield* seedArtifact(store, schema)
        let calls = 0
        const engine = ForkCyberKali.manager(store, "test-profile", config, {
          backend: "fake",
          fake: {
            handler: () =>
              Effect.sync(() => {
                calls += 1
                return scripted([])
              }),
          },
        })
        const options = { profiles: ForkCyberFuzzProfiles.builtin, config, manager: engine }
        const unknown = yield* ForkCyberFuzz.profile(
          store,
          assessment,
          { profile: "missing", target, artifact },
          options,
        ).pipe(Effect.flip)
        expect(String(unknown)).toContain("Unknown fuzz profile")
        const scope = yield* ForkCyberFuzz.profile(
          store,
          assessment,
          { profile, target: "http://192.0.2.10:8080", artifact },
          options,
        ).pipe(Effect.flip)
        expect(String(scope)).toContain("outside the recorded scope")
        const oversized = yield* Effect.gen(function* () {
          yield* store.start({ id: "large", owner, session: owner, agent: "build", tool: "http_request", input: {} })
          const created = yield* store.artifact(
            owner,
            "large",
            "input",
            Buffer.alloc(2 * 1024 * 1024 + 1),
            "application/json",
          )
          yield* store.finish(owner, "large", "completed", {})
          return created[0]!.id
        })
        const size = yield* ForkCyberFuzz.profile(
          store,
          assessment,
          { profile, target, artifact: oversized },
          options,
        ).pipe(Effect.flip)
        expect(String(size)).toContain("2 MiB")
        const other = yield* Effect.gen(function* () {
          yield* store.start({
            id: "other",
            owner: "other",
            session: "other",
            agent: "build",
            tool: "http_request",
            input: {},
          })
          const created = yield* store.artifact("other", "other", "input", Buffer.from("{}"), "application/json")
          yield* store.finish("other", "other", "completed", {})
          return created[0]!.id
        })
        const ownership = yield* ForkCyberFuzz.profile(
          store,
          assessment,
          { profile, target, artifact: other },
          options,
        ).pipe(Effect.flip)
        expect(String(ownership)).toContain("Artifact not found in this engagement")
        expect(calls).toBe(0)
        expect((yield* store.executionsPage(owner, { tool: "cyber_fuzz" })).items).toHaveLength(0)
        expect((yield* store.executionsPage(owner, { tool: "kali_run" })).items).toHaveLength(0)
      }),
    ),
  )
}, 30000)

test("a worker needs a claim, and an obligation is linked through the normal claim path", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store } = yield* laboratory
        const artifact = yield* seedArtifact(store, schema)
        const api = ForkCyberFuzzProfiles.builtin[0]!
        const command = ForkCyberFuzz.commandFor(api, target)
        const engine = fake(
          store,
          scripted([
            { name: "schemathesis.xml", bytes: junit },
            { name: "fuzz-engine.json", bytes: engineReport("schemathesis", "3.39.16", command.engine, 1) },
          ]),
        )
        const validator = { owner, session: "validator", agent: "cyber-validate" }
        const denied = yield* ForkCyberFuzz.profile(
          store,
          { ...validator, manifest },
          { profile, target, artifact },
          {
            profiles: ForkCyberFuzzProfiles.builtin,
            config,
            manager: engine,
          },
        ).pipe(Effect.flip)
        expect(String(denied)).toContain("Claim a cyber_tasks task")
        yield* store.asg.ingest({
          owner,
          execution: "asg",
          source: "openapi",
          artifact: null,
          sha256: "0".repeat(64),
          bytes: 0,
          graph: {
            assets: [
              {
                kind: "route",
                locator: "POST https://lab.test/items",
                label: "items",
                provenance: "spec",
                confidence: "confirmed",
                attributes: { auth: "bearerAuth" },
              },
            ],
            inputs: [
              {
                asset: { kind: "route", locator: "POST https://lab.test/items" },
                location: "body",
                name: "customer_id",
                type: "string",
                constraints: {},
                required: true,
                auth: "bearerAuth",
                ownership: "candidate_object",
                sink: "",
                provenance: "spec",
                confidence: "confirmed",
              },
            ],
            edges: [],
            gaps: [],
          },
        })
        yield* store.obligations.compile(owner)
        const obligations = yield* store.obligations.list(owner, { limit: 100 })
        const obligation = obligations.items.find((item) => item.class === "mass_assignment")!
        const detail = yield* store.obligations.get(owner, obligation.id)
        yield* ForkCyberObligationsTools.run(store, validator, {
          action: "claim",
          id: obligation.id,
          revision: detail.obligation.task.revision!,
        })
        const result = yield* ForkCyberFuzz.profile(
          store,
          { ...validator, manifest },
          { profile, target, artifact, obligation: obligation.id },
          { profiles: ForkCyberFuzzProfiles.builtin, config, manager: engine },
        )
        expect(result.obligation).toBe(obligation.id)
        const linked = yield* store.coordination.get(owner, store.obligations.taskKey(obligation.id))
        expect(linked.executions.map((execution) => execution.id)).toContain(result.execution)
        expect(linked.executions.map((execution) => execution.id)).toContain(result.engine_execution!)
        const before = yield* store.obligations.get(owner, obligation.id)
        expect(before.obligation.task.status).toBe("active")
        yield* ForkCyberObligationsTools.run(store, validator, {
          action: "complete",
          id: obligation.id,
          revision: before.obligation.task.revision!,
          outcome: "inconclusive",
          rationale: "Recorded fuzz observation is linked; validation remains pending.",
          evidence: [...result.completion_evidence],
        })
        const after = yield* store.obligations.get(owner, obligation.id)
        expect(after.obligation.task.status).toBe("completed")
      }),
    ),
  )
}, 30000)

test("imports are offline and never carry an oracle", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store } = yield* laboratory
        const artifact = yield* seedArtifact(store, zap)
        const result = yield* ForkCyberFuzz.importReport(
          store,
          { owner, session: owner, agent: "build" },
          {
            source: "zap",
            artifact,
          },
        )
        expect(result).toMatchObject({
          action: "import",
          engine: "zap",
          oracle: "not_available",
          target: null,
          version: null,
        })
        expect(result.observations).toHaveLength(1)
        expect(result.observations[0]!.evidence).toBe(artifact)
        expect((yield* store.executionsPage(owner, { tool: "cyber_fuzz" })).items).toHaveLength(1)
      }),
    ),
  )
}, 30000)

test("an existing hook execution is reused, so one action creates one cyber_fuzz execution", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const { store } = yield* laboratory
        const artifact = yield* seedArtifact(store, zap)
        yield* store.start({
          id: "hook-execution",
          owner,
          session: owner,
          agent: "build",
          tool: "cyber_fuzz",
          input: { action: "import" },
        })
        const result = yield* ForkCyberFuzz.importReport(
          store,
          { owner, session: owner, agent: "build" },
          { source: "zap", artifact },
          { execution: "hook-execution" },
        )
        expect(result.execution).toBe("hook-execution")
        const running = yield* store.executionsPage(owner, { tool: "cyber_fuzz" })
        expect(running.items.find((item) => item.id === "hook-execution")?.status).toBe("running")
        const artifacts = yield* store.artifacts(owner, "hook-execution")
        expect(artifacts.some((item) => item.id === result.evidence[0])).toBe(true)
        yield* store.finish(owner, "hook-execution", "completed", {})
      }),
    ),
  )
}, 30000)

test("the two-step lab returns supported, refuted and inconclusive with both evidence ids", async () => {
  const hits: string[] = []
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const url = new URL(request.url)
      hits.push(url.pathname)
      if (url.pathname === "/observed") return new Response("OPENCYBER-FUZZ-MARKER", { status: 200 })
      if (url.pathname === "/healthy") return new Response("healthy", { status: 200 })
      if (url.pathname === "/error") return new Response("OPENCYBER-FUZZ-MARKER", { status: 500 })
      return new Response("missing", { status: 404 })
    },
  })
  try {
    await Effect.runPromise(
      Effect.scoped(
        Effect.gen(function* () {
          const { store } = yield* laboratory
          const artifact = yield* seedArtifact(store, schema)
          const base = server.url.href.replace(/\/$/, "")
          const api = ForkCyberFuzzProfiles.builtin[0]!
          const command = ForkCyberFuzz.commandFor(api, base)
          const engine = fake(
            store,
            scripted([
              { name: "schemathesis.xml", bytes: junit },
              { name: "fuzz-engine.json", bytes: engineReport("schemathesis", "3.39.16", command.engine, 1) },
            ]),
          )
          const recorded = yield* ForkCyberFuzz.profile(
            store,
            assessment,
            { profile, target: base, artifact },
            { profiles: ForkCyberFuzzProfiles.builtin, config, manager: engine },
          )
          const observation = recorded.evidence[0]!
          const supported = yield* ForkCyberFuzz.sequence(store, resolve, {
            action: "sequence",
            observation,
            confirmation: { url: base + "/observed", marker: "OPENCYBER-FUZZ-MARKER" },
          })
          expect(supported).toMatchObject({ action: "sequence", oracle: "supported" })
          expect(supported.evidence).toHaveLength(2)
          expect(supported.sequence).toMatchObject({
            observation_evidence: observation,
            confirmation_status: 200,
            confirmation_marker: true,
          })
          expect(supported.sequence!.confirmation_evidence).toBe(supported.evidence[1]!)

          const refuted = yield* ForkCyberFuzz.sequence(store, resolve, {
            action: "sequence",
            observation,
            confirmation: { url: base + "/healthy", marker: "OPENCYBER-FUZZ-MARKER" },
          })
          expect(refuted.oracle).toBe("refuted")
          expect(refuted.evidence).toHaveLength(2)

          const inconclusive = yield* ForkCyberFuzz.sequence(store, resolve, {
            action: "sequence",
            observation,
            confirmation: { url: base + "/error", marker: "OPENCYBER-FUZZ-MARKER" },
          })
          expect(inconclusive.oracle).toBe("inconclusive")
          expect(inconclusive.evidence).toHaveLength(2)

          const imported = yield* ForkCyberFuzz.importReport(
            store,
            { owner, session: owner, agent: "build" },
            {
              source: "zap",
              artifact: yield* seedArtifact(store, zap),
            },
          )
          const importedSequence = yield* ForkCyberFuzz.sequence(store, resolve, {
            action: "sequence",
            observation: imported.evidence[0]!,
            confirmation: { url: base + "/observed", marker: "OPENCYBER-FUZZ-MARKER" },
          })
          expect(importedSequence.oracle).toBe("inconclusive")
          expect(hits).toContain("/observed")
          expect(hits).toContain("/healthy")
          expect(hits).toContain("/error")
        }),
      ),
    )
  } finally {
    server.stop(true)
  }
}, 30000)

const image = process.env.OPENCYBER_TEST_KALI_IMAGE
const gated = image !== undefined && process.env.OPENCYBER_TEST_FUZZ === "1" ? test : test.skip

gated(
  "the built image contains the pinned fuzz engines and a valid template set",
  () => {
    const result = Bun.spawnSync({
      cmd: [
        "docker",
        "run",
        "--rm",
        "--pull",
        "never",
        "--network",
        "none",
        "--entrypoint",
        "/bin/sh",
        image!,
        "-c",
        "command -v nuclei; command -v ffuf; command -v katana; test -x /opt/opencyber/venv/bin/schemathesis; cat /opt/opencyber/fuzz-versions.txt; HOME=/work nuclei -validate -duc -nc -t /opt/opencyber/nuclei-templates/templates",
      ],
      stdout: "pipe",
      stderr: "pipe",
      timeout: 120000,
    })
    expect(result.exitCode).toBe(0)
    const output = result.stdout.toString()
    expect(output).toContain("nuclei")
    expect(output).toContain("ffuf")
    expect(output).toContain("katana")
    expect(output).toContain("schemathesis " + ForkCyberFuzzProfiles.SCHEMATHESIS_VERSION)
  },
  130000,
)

gated(
  "the built image runs Schemathesis and Nuclei against a local lab",
  async () => {
    const root = await mkdtemp(path.join(tmpdir(), "opencyber-fuzz-"))
    const schemaPath = path.join(root, "schema.json")
    await Bun.write(schemaPath, schema)
    await chmod(root, 0o777)
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(request) {
        const url = new URL(request.url)
        if (url.pathname === "/openapi.json")
          return new Response(schema, { headers: { "content-type": "application/json" } })
        if (url.pathname === "/marker") return new Response("OPENCYBER-FUZZ-MARKER", { status: 200 })
        if (url.pathname.startsWith("/items/")) return new Response("boom", { status: 500 })
        return new Response("ok", { status: 200 })
      },
    })
    try {
      const base = server.url.href.replace(/\/$/, "")
      const runContainer = async (cmd: string[]) => {
        const child = Bun.spawn({ cmd, stdout: "pipe", stderr: "pipe" })
        const output = Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text()])
        const exitCode = await Promise.race([
          child.exited,
          Bun.sleep(150000).then(() => {
            child.kill()
            return -1
          }),
        ])
        const [stdout, stderr] = await output
        return { exitCode, stdout, stderr }
      }
      const schemathesis = await runContainer([
        "docker",
        "run",
        "--rm",
        "--pull",
        "never",
        "--user",
        `${process.getuid?.() ?? 1000}:${process.getgid?.() ?? 1000}`,
        "--network",
        "host",
        "-v",
        root + ":/work",
        "-e",
        "HOME=/work",
        image!,
        "/opt/opencyber/venv/bin/schemathesis",
        "run",
        "/work/schema.json",
        "--base-url",
        base,
        "--checks",
        "all",
        "--hypothesis-max-examples",
        "3",
        "--hypothesis-seed",
        "0",
        "--workers",
        "1",
        "--max-failures",
        "10",
        "--rate-limit",
        "5/s",
        "--request-timeout",
        "5000",
        "--method",
        "GET",
        "--junit-xml",
        "/work/schemathesis.xml",
        "--no-color",
      ])
      expect([0, 1]).toContain(schemathesis.exitCode)
      const parsed = ForkCyberFuzz.parseSchemathesis(await Bun.file(path.join(root, "schemathesis.xml")).text())
      expect(parsed.observations.length).toBeGreaterThan(0)
      expect(parsed.observations[0]!.method).toBe("GET")
      expect(parsed.observations[0]!.path).not.toBeNull()

      const nucleiRun = await runContainer([
        "docker",
        "run",
        "--rm",
        "--pull",
        "never",
        "--user",
        `${process.getuid?.() ?? 1000}:${process.getgid?.() ?? 1000}`,
        "--network",
        "host",
        "-v",
        root + ":/work",
        "-e",
        "HOME=/work",
        image!,
        "nuclei",
        "-target",
        base + "/marker",
        "-t",
        "/opt/opencyber/nuclei-templates/templates",
        "-jsonl",
        "-o",
        "/work/nuclei.jsonl",
        "-rl",
        "5",
        "-timeout",
        "5",
        "-retries",
        "0",
        "-ni",
        "-duc",
        "-nc",
      ])
      expect(nucleiRun.exitCode).toBe(0)
      const nodes = ForkCyberFuzz.parseNuclei(
        await Bun.file(path.join(root, "nuclei.jsonl")).text(),
        ForkCyberFuzzProfiles.TEMPLATE_SET,
      )
      expect(nodes.observations.some((item) => item.template === "opencyber-lab-marker")).toBe(true)
    } finally {
      server.stop(true)
      // Files created by the container's UID 1000 may not be removable by the runner until the tree is writable.
      if (process.platform !== "win32") await Bun.spawn(["chmod", "-R", "777", root]).exited
      await rm(root, { recursive: true, force: true })
    }
  },
  320000,
)
