import { Database } from "bun:sqlite"
import { Effect, Schema } from "effect"
import { mkdir, mkdtemp } from "node:fs/promises"
import { tmpdir } from "node:os"
import path from "node:path"
import { cyberProfile } from "../src/fork-cyber-profile"

// Deterministic CLI integration smoke. The local protocol fixture supplies tool calls, not model evaluations.
const binary = process.argv[2]
if (!binary) throw new Error("Expected a CLI binary")
const root = await mkdtemp(path.join(tmpdir(), "opencyber-delivery-"))
await mkdir(path.join(root, "tmp"), { recursive: true })
const project = path.join(root, "project")
await mkdir(project, { recursive: true })
const model = "fixture/fixture"
const steps = ["engagement", "http_request", "findings"]
let step = 0
const Output = Schema.Struct({ id: Schema.String })
const Finding = Schema.Struct({ status: Schema.String, revision: Schema.Number })

await Effect.runPromise(
  Effect.scoped(
    Effect.gen(function* () {
      const target = yield* Effect.acquireRelease(
        Effect.sync(() =>
          Bun.serve({
            hostname: "127.0.0.1",
            port: 0,
            fetch() {
              return new Response("delivery smoke target")
            },
          }),
        ),
        (server) => Effect.promise(() => server.stop(true)),
      )
      yield* Effect.promise(() =>
        Bun.write(
          path.join(project, ".opencode", "cyber", "scope.jsonc"),
          JSON.stringify({
            engagement: "delivery-lab",
            authorized_by: "operator",
            authorization_ref: "fixture",
            scope: { domains: ["127.0.0.1"], cidrs: [], excluded: [] },
            rules_of_engagement: { no_dos: true, max_rps: 100, window: "test", contact: "operator" },
          }),
        ),
      )
      const llm = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        async fetch(request) {
          const body = Schema.decodeUnknownSync(
            Schema.Struct({ messages: Schema.Array(Schema.Struct({ role: Schema.String, content: Schema.Unknown })) }),
          )(await request.json())
          using archive = new Database(path.join(root, "data", "opencode", "opencyber", "evidence.sqlite"), {
            readonly: true,
          })
          const index = step
          const tool = steps[index]
          if (tool === undefined) {
            step++
            const chunks = [
              {
                id: `fixture_${step}`,
                choices: [
                  {
                    index: 0,
                    delta: { role: "assistant", content: "Delivery workflow completed with recorded evidence." },
                    finish_reason: "stop",
                  },
                ],
              },
              { choices: [{ index: 0, delta: {}, finish_reason: "stop" }] },
              { choices: [], usage: { prompt_tokens: 10, completion_tokens: 10, total_tokens: 20 } },
            ]
            if (!body.messages.length || step > steps.length + 1)
              throw new Error("CLI protocol fixture exceeded its bounded sequence")
            return new Response(
              chunks.map((chunk) => `data: ${JSON.stringify(chunk)}\n\n`).join("") + "data: [DONE]\n\n",
              { headers: { "content-type": "text/event-stream" } },
            )
          }
          if (
            index >= 2 &&
            !archive.query("SELECT id FROM execution WHERE tool = 'http_request' AND status = 'completed'").get()
          )
            throw new Error(`HTTP execution did not complete: ${JSON.stringify(body.messages.at(-1))}`)
          const output =
            index >= 2
              ? Schema.decodeUnknownSync(Output)(
                  archive
                    .query(
                      "SELECT a.id FROM artifact a JOIN execution e ON e.id = a.execution AND e.owner = a.owner WHERE a.kind = 'output' AND e.tool = 'http_request' AND e.status = 'completed' ORDER BY e.started_at DESC, a.id DESC LIMIT 1",
                    )
                    .get(),
                )
              : undefined
          const input =
            index === 0
              ? {}
              : index === 1
                ? { url: target.url.href }
                : {
                    write: {
                      id: "reachable-service",
                      revision: 0,
                      title: "Fixture clean-install request",
                      status: "candidate",
                      rationale: "The native HTTP tool completed a request without a container runtime; impact remains pending",
                      evidence: [output!.id],
                    },
                  }
          step++
          const delta = {
            role: "assistant",
            tool_calls: [
              {
                index: 0,
                id: `call_${step}`,
                type: "function",
                function: { name: tool, arguments: JSON.stringify(input) },
              },
            ],
          }
          const chunks = [
            { id: `fixture_${step}`, choices: [{ index: 0, delta, finish_reason: null }] },
            { choices: [{ index: 0, delta: {}, finish_reason: "tool_calls" }] },
            { choices: [], usage: { prompt_tokens: 10, completion_tokens: 10, total_tokens: 20 } },
          ]
          if (!body.messages.length || step > steps.length + 1)
            throw new Error("CLI protocol fixture exceeded its bounded sequence")
          return new Response(
            chunks.map((chunk) => `data: ${JSON.stringify(chunk)}\n\n`).join("") + "data: [DONE]\n\n",
            { headers: { "content-type": "text/event-stream" } },
          )
        },
      })
      yield* Effect.addFinalizer(() => Effect.promise(() => llm.stop(true)))
      yield* Effect.promise(() =>
        Bun.write(
          path.join(root, "config", "opencode", "opencode.json"),
          JSON.stringify({
            update: "disable",
            share: "disabled",
            model,
            providers: {
              fixture: {
                package: "@opencode/ai/providers/openai-compatible",
                settings: { baseURL: `${llm.url}v1`, apiKey: "fixture-only" },
                models: {
                  fixture: {
                    name: "Local protocol fixture",
                    capabilities: { tools: true, input: ["text"], output: ["text"] },
                    limit: { context: 100000, output: 1000 },
                  },
                },
              },
            },
            agents: {
              build: {
                steps: 12,
                permissions: [
                  { action: "*", resource: "*", effect: "deny" },
                  ...steps.map((action) => ({ action, resource: "*", effect: "allow" })),
                ],
              },
            },
          }),
        ),
      )
      yield* Effect.promise(() => Bun.write(path.join(root, "models.json"), "{}"))
      const child = Bun.spawn(
        [
          path.resolve(binary),
          "run",
          "--standalone",
          "--format",
          "json",
          "--model",
          model,
          "--title",
          "Local delivery smoke",
          "Run the fixture workflow.",
        ],
        {
          cwd: project,
          env: {
            // fork: the fixture records a project scope; free mode keeps it unrestricted for the synthetic workflow.
            ...cyberProfile(root, process.env, "free"),
            // CLI Location selection reads PWD; spawn's cwd does not update it.
            PWD: project,
            OPENCODE_TEST_HOME: root,
            OPENCODE_DISABLE_AUTOUPDATE: "1",
            OPENCODE_MODELS_PATH: path.join(root, "models.json"),
          },
          stdout: "pipe",
          stderr: "pipe",
        },
      )
      yield* Effect.addFinalizer(() => Effect.sync(() => child.kill()))
      const [code, stdout, stderr] = yield* Effect.promise(() =>
        Promise.all([child.exited, new Response(child.stdout).text(), new Response(child.stderr).text()]),
      ).pipe(Effect.timeout(120000))
      yield* Effect.promise(() => Bun.write(path.join(root, "stdout.jsonl"), stdout))
      yield* Effect.promise(() => Bun.write(path.join(root, "stderr.txt"), stderr))
      if (code !== 0) {
        console.error(stdout, stderr)
        throw new Error(`CLI exited ${code}; inspect ${root}`)
      }
      using archive = new Database(path.join(root, "data", "opencode", "opencyber", "evidence.sqlite"), {
        readonly: true,
      })
      const execution = Schema.decodeUnknownSync(Schema.Struct({ status: Schema.String }))(
        archive.query("SELECT status FROM execution WHERE tool = 'http_request' ORDER BY started_at DESC LIMIT 1").get(),
      )
      const finding = Schema.decodeUnknownSync(Finding)(
        archive.query("SELECT status, revision FROM finding WHERE id = 'reachable-service'").get(),
      )
      if (
        execution.status !== "completed" ||
        finding.status !== "candidate" ||
        finding.revision !== 1 ||
        step !== steps.length + 1
      )
        throw new Error(`Delivery acceptance failed; inspect ${root}`)
      console.log(`CLI execution workflow passed; artifacts retained at ${root}`)
    }),
  ),
)
