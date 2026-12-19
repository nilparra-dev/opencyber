import { ai } from "@opencode/ai/effect"
import { amazonBedrock } from "@opencode/ai/providers/amazon-bedrock"
import { anthropic } from "@opencode/ai/providers/anthropic"
import { deepseek } from "@opencode/ai/providers/deepseek"
import { google } from "@opencode/ai/providers/google"
import { mistral } from "@opencode/ai/providers/mistral"
import { openai } from "@opencode/ai/providers/openai"
import { openaiCompatible } from "@opencode/ai/providers/openai-compatible"
import { openaiCompatibleResponses } from "@opencode/ai/providers/openai-compatible-responses"
import { xai } from "@opencode/ai/providers/xai"
import { compileRequest } from "@opencode/ai/testing"
import { ForkCyberHttp } from "@opencode/core/fork-cyber/http"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { definition } from "@opencode/core/tool/runtime"
import { expect, test } from "bun:test"
import { Effect, Schema } from "effect"
import path from "node:path"
import { tmpdirScoped } from "../fixture/tmpdir"

test("HTTP tool schemas describe large body limits without expanding the provider grammar", () => {
  const schema = definition({
    name: "http_request",
    description: "Scoped HTTP request",
    input: ForkCyberHttp.Request,
    execute: () => Effect.succeed({ content: "unused" }),
  }).inputSchema

  const text = JSON.stringify(schema)
  expect(text).not.toMatch(/"maxLength":(?:1048576|1398104)\b/)
  expect(text).toContain("1 MiB")
  expect(text).toContain("base64")
})

const models = [
  { name: "OpenAI Chat", model: openai({ apiKey: false }).model("gpt-test", { api: "chat-completions" }) },
  { name: "OpenAI Responses", model: openai({ apiKey: false }).model("gpt-test", { api: "responses" }) },
  { name: "Anthropic", model: anthropic({ apiKey: false }).model("claude-test") },
  { name: "Gemini", model: google({ apiKey: false }).model("gemini-test") },
  { name: "Bedrock", model: amazonBedrock({ region: "us-east-1", apiKey: "fixture", auth: "bearer" }).model("anthropic.claude-test") },
  { name: "Mistral", model: mistral({ apiKey: false }).model("mistral-test") },
  { name: "DeepSeek Chat", model: deepseek({ apiKey: false }).model("deepseek-test") },
  {
    name: "OpenAI-compatible Chat",
    model: openaiCompatible({ baseURL: "https://provider.test/v1", apiKey: false }).model("kimi-test"),
  },
  {
    name: "OpenAI-compatible Responses",
    model: openaiCompatibleResponses({ baseURL: "https://provider.test/v1", apiKey: false }).model("qwen-test"),
  },
  { name: "xAI Responses", model: xai({ apiKey: false }).model("grok-test", { api: "responses" }) },
  { name: "xAI Chat", model: xai({ apiKey: false }).model("grok-test", { api: "chat-completions" }) },
]

test.each(models)(
  "HTTP body schema compiles for $name without large grammar bounds",
  async (entry) => {
    await Effect.runPromise(
      Effect.gen(function* () {
        const prepared = yield* compileRequest(
          ai.request({
            model: entry.model,
            prompt: "hola",
            tools: [
              definition({
                name: "http_request",
                description: "Scoped HTTP request",
                input: ForkCyberHttp.Request,
                execute: () => Effect.succeed({ content: "unused" }),
              }),
            ],
          }),
        )
        const body = JSON.stringify(prepared.body)
        expect(body).toContain("http_request")
        expect(body).toContain("base64")
        expect(body).toContain("1 MiB")
        expect(body).not.toMatch(/"maxLength":(?:1048576|1398104)\b/)
      }),
    )
  },
)

test("HTTP body length validation still rejects oversized text and base64", () => {
  const valid = Schema.is(ForkCyberHttp.Request)
  const request = { url: "http://127.0.0.1/", method: "POST" }

  expect(valid(request)).toBe(true)
  expect(valid({ ...request, body: "x".repeat(1048576) })).toBe(true)
  expect(valid({ ...request, body: "x".repeat(1048577) })).toBe(false)
  expect(valid({ ...request, body: { base64: "A".repeat(1398100) + "AA==" } })).toBe(true)
  expect(valid({ ...request, body: { base64: "A".repeat(1398108) } })).toBe(false)
  expect(valid({ ...request, body: { base64: "invalid base64" } })).toBe(false)
})

test("HTTP execution retains the byte limit for UTF-8 and decoded base64", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "http.sqlite"))
        const assessment = {
          owner: "owner",
          session: "session",
          agent: "build",
          manifest: {
            engagement: "body-limits",
            authorized_by: "operator",
            authorization_ref: "fixture",
            scope: { domains: ["127.0.0.1"], cidrs: [], excluded: [] },
            rules_of_engagement: { no_dos: true, max_rps: 100, window: "test", contact: "operator" },
          },
        }
        yield* Effect.forEach(["é".repeat(524289), { base64: Buffer.alloc(1048577).toString("base64") }], (body) =>
          Effect.gen(function* () {
            const input = { url: "http://127.0.0.1:1/", method: "POST", body } satisfies ForkCyberHttp.Request
            expect(Schema.is(ForkCyberHttp.Request)(input)).toBe(true)
            const error = yield* ForkCyberHttp.run(store, () => Effect.succeed(assessment), input).pipe(Effect.flip)
            expect(error.message).toContain("Request body exceeds 1 MiB")
          }),
        )
        expect((yield* store.executions("owner")).map((execution) => execution.status)).toEqual(["error", "error"])
      }),
    ),
  )
})
