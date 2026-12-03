import { expect, test } from "bun:test"
import path from "node:path"
import { Effect } from "effect"
import { ForkCyberRuntimeProbe } from "../../core/src/fork-cyber/runtime-probe"
import { detectBackend, setup } from "../src/fork-cyber-runtime/setup"
import { tmpdir } from "./fixture/tmpdir"

const digest = "sha256:" + "a".repeat(64)
const imageId = "sha256:" + "b".repeat(64)
const reference = "registry.example.test/opencyber/toolbox@" + digest

test("setup prefers WSL2 on Windows", () => {
  expect(detectBackend("win32")).toBe("wsl")
})

test("setup reads the published manifest and installs the recorded image", async () => {
  await using temporary = await tmpdir()
  const calls: string[][] = []
  const docker: ForkCyberRuntimeProbe.Docker = (args) =>
    Effect.sync(() => {
      calls.push([...args])
      if (args[0] === "pull") return { code: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) }
      if (args[0] === "image" && args[1] === "inspect")
        return {
          code: 0,
          stdout: Buffer.from(JSON.stringify([{ Id: imageId, RepoDigests: [reference] }])),
          stderr: Buffer.alloc(0),
        }
      return { code: 1, stdout: Buffer.alloc(0), stderr: Buffer.from("unexpected") }
    })
  const result = await Effect.runPromise(
    setup({
      directory: temporary.path,
      backend: "docker",
      manifest: {
        format: "opencyber-runtime-rootfs-v1",
        rootfs: { url: "https://example.test/rootfs.tar.gz", sha256: "c".repeat(64) },
        image: { reference },
      },
      docker,
      verify: () => Effect.void,
    }),
  )
  expect(result).toMatchObject({ changed: true, backend: "docker", reference, digest, image_id: imageId })
  expect(calls).toEqual([
    ["pull", reference],
    ["image", "inspect", reference],
  ])
  expect(await Bun.file(path.join(temporary.path, "opencyber-runtime.jsonc")).exists()).toBe(true)
})
