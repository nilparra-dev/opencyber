import { describe, expect, test } from "bun:test"
import { Effect } from "effect"
import path from "node:path"
import { ForkCyberFuzzProfiles } from "@opencode/core/fork-cyber/fuzz-profiles"
import { tmpdirScoped } from "../fixture/tmpdir"

const builtinHashes = {
  "api-readonly": "9eafb61b2f16df34bc9b6bc7735d98b063f5a3117e434293b50f42d00ead2699",
  "web-readonly": "ae33c0da55e8f10f187a8bc6d20d17cac22bfb5b31146e465d0bca7526d48a43",
} as const

const profile = (overrides: Record<string, unknown> = {}) => ({
  id: "operator-readonly",
  version: 1,
  engine: "schemathesis",
  engine_version: ForkCyberFuzzProfiles.SCHEMATHESIS_VERSION,
  mode: "read_only",
  methods: ["GET"],
  limits: { max_examples: 5, max_requests: 20, max_rps: 2, timeout_ms: 30000 },
  ...overrides,
})

const seal = (value: Record<string, unknown>) => ({ ...value, sha256: ForkCyberFuzzProfiles.hash(value) })

const file = (profiles: readonly unknown[], version = 1) =>
  JSON.stringify({ format: "opencyber-fuzz-profiles-v1", version, profiles }, null, 2)

const write = async (text: string) => {
  const tmp = await Effect.runPromise(Effect.scoped(tmpdirScoped()))
  const target = path.join(tmp.path, "opencyber-fuzz.jsonc")
  await Bun.write(target, text)
  return { tmp, target }
}

describe("fuzz profiles", () => {
  test("the reviewed built-ins are frozen, hashed and selectable", () => {
    expect(ForkCyberFuzzProfiles.builtin.map((item) => item.id)).toEqual(["api-readonly", "web-readonly"])
    for (const item of ForkCyberFuzzProfiles.builtin) {
      expect(item.sha256).toBe(builtinHashes[item.id as keyof typeof builtinHashes])
      expect(item.mode).toBe("read_only")
      expect(item.methods.every((method) => ["GET", "HEAD", "OPTIONS"].includes(method))).toBe(true)
      expect(ForkCyberFuzzProfiles.validate(item)).toEqual([])
    }
    expect(ForkCyberFuzzProfiles.select(ForkCyberFuzzProfiles.builtin, "missing")).toBeUndefined()
    expect(ForkCyberFuzzProfiles.select(ForkCyberFuzzProfiles.builtin, "api-readonly")?.engine).toBe("schemathesis")
  })

  test("a missing operator file uses the built-ins", async () => {
    const tmp = await Effect.runPromise(Effect.scoped(tmpdirScoped()))
    const loaded = await Effect.runPromise(
      ForkCyberFuzzProfiles.load(path.join(tmp.path, "opencyber-fuzz.jsonc")),
    )
    expect(loaded.source).toBe("builtin")
    expect(loaded.profiles.map((item) => item.id)).toEqual(["api-readonly", "web-readonly"])
  })

  test("an operator file can add and replace profiles with the same schema", async () => {
    const custom = seal(profile())
    const replacement = seal({ ...ForkCyberFuzzProfiles.builtin[1], version: 2, template_set: ForkCyberFuzzProfiles.TEMPLATE_SET })
    const { target } = await write(file([custom, replacement]))
    const loaded = await Effect.runPromise(ForkCyberFuzzProfiles.load(target))
    expect(loaded.source).toBe("file")
    expect(loaded.profiles.find((item) => item.id === "operator-readonly")?.engine).toBe("schemathesis")
    expect(loaded.profiles.find((item) => item.id === "web-readonly")?.version).toBe(2)
  })

  test("unknown fields refuse argv, flags, image and template overrides", async () => {
    for (const field of ["argv", "args", "command", "flags", "image", "templates", "template"]) {
      const { target } = await write(file([seal({ ...profile(), [field]: "forbidden" })]))
      const error = await Effect.runPromise(ForkCyberFuzzProfiles.load(target).pipe(Effect.flip))
      expect(String(error)).toContain(field)
    }
  })

  test("state-changing mode and non-read methods are refused", async () => {
    const mode = await write(file([seal({ ...profile(), mode: "state_changing" })]))
    const modeError = await Effect.runPromise(ForkCyberFuzzProfiles.load(mode.target).pipe(Effect.flip))
    expect(String(modeError)).toContain("mode")
    const method = await write(file([seal({ ...profile(), methods: ["POST"] })]))
    const methodError = await Effect.runPromise(ForkCyberFuzzProfiles.load(method.target).pipe(Effect.flip))
    expect(String(methodError)).toContain("methods")
  })

  test("hash drift, unknown versions, template drift and rollback are refused", async () => {
    const drift = await write(file([{ ...profile(), sha256: "0".repeat(64) }]))
    const driftError = await Effect.runPromise(ForkCyberFuzzProfiles.load(drift.target).pipe(Effect.flip))
    expect(String(driftError)).toContain("sha256")

    const version = await write(file([seal({ ...profile(), engine_version: "9.9.9" })]))
    const versionError = await Effect.runPromise(ForkCyberFuzzProfiles.load(version.target).pipe(Effect.flip))
    expect(String(versionError)).toContain("engine_version must be " + ForkCyberFuzzProfiles.SCHEMATHESIS_VERSION)

    const nuclei = await write(
      file([
        seal({
          ...profile({ engine: "nuclei", engine_version: ForkCyberFuzzProfiles.NUCLEI_VERSION }),
          limits: { max_requests: 20, max_rps: 2, timeout_ms: 30000 },
          template_set: "unreviewed",
        }),
      ]),
    )
    const nucleiError = await Effect.runPromise(ForkCyberFuzzProfiles.load(nuclei.target).pipe(Effect.flip))
    expect(String(nucleiError)).toContain("template_set must be " + ForkCyberFuzzProfiles.TEMPLATE_SET)
  })

  test("a profile file with duplicate ids is refused", async () => {
    const duplicate = seal(profile())
    const { target } = await write(file([duplicate, duplicate]))
    const error = await Effect.runPromise(ForkCyberFuzzProfiles.load(target).pipe(Effect.flip))
    expect(String(error)).toContain("duplicate profile id")
  })

  test("the image recipe installs and validates the fuzz tools and templates", async () => {
    const recipe = await Bun.file(path.resolve(import.meta.dir, "../../../../fork-kali/Dockerfile")).text()
    expect(recipe).toContain('LABEL org.opencyber.kali.version="9"')
    expect(recipe).toContain('LABEL org.opencontainers.image.version="9"')
    expect(recipe).toContain("nuclei")
    expect(recipe).toContain("ffuf")
    expect(recipe).toContain("katana")
    expect(recipe).toContain("schemathesis==" + ForkCyberFuzzProfiles.SCHEMATHESIS_VERSION)
    expect(recipe).toContain("COPY nuclei-templates /opt/opencyber/nuclei-templates")
    expect(recipe).toContain("/opt/opencyber/fuzz-versions.txt")
    expect(recipe).toContain("nuclei -validate")
  })

  test("the curated template set is offline and read-only", async () => {
    const root = path.resolve(import.meta.dir, "../../../../fork-kali/nuclei-templates")
    const manifest = JSON.parse(await Bun.file(path.join(root, "manifest.json")).text()) as {
      id: string
      templates: string[]
    }
    expect(manifest.id).toBe(ForkCyberFuzzProfiles.TEMPLATE_SET)
    expect(manifest.templates.length).toBeGreaterThan(0)
    for (const name of manifest.templates) {
      const text = await Bun.file(path.join(root, name)).text()
      expect(text).toContain("method: GET")
      expect(text).not.toMatch(/payloads:|interactsh|fuzzing:|headless:|method:\s*(POST|PUT|PATCH|DELETE)/i)
    }
  })
})
