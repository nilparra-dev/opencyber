import { TextareaRenderable } from "@opentui/core"
import { test } from "bun:test"
import type { RuntimeSource, RuntimeStatus } from "../src/context/runtime-status"
import { takeDraft } from "../src/component/prompt/draft-stash"
import { createAppFixture } from "./fixture/app"
import { tmpdir } from "./fixture/fixture"

test("the runtime notice and dialog use the provider across the dialog portal", async () => {
  // Other app tests can leave a home draft in the process-wide stash.
  takeDraft(undefined)
  await using state = await tmpdir()
  const ready: RuntimeStatus = {
    state: "ready",
    backend: "wsl",
    image: "sha256:" + "b".repeat(64),
    managed: true,
    path: state.path + "/opencyber-runtime.jsonc",
    message: "Managed runtime configured",
  }
  const source: RuntimeSource = {
    status: async () => ({
      state: "missing",
      backend: null,
      image: null,
      managed: false,
      path: state.path + "/opencyber-runtime.jsonc",
      message: "No assessment runtime is configured.",
    }),
    setup: async (onProgress) => {
      onProgress({ phase: "download", message: "Downloading the assessment runtime…", percent: 42 })
      return ready
    },
    doctor: async () => Array.from({ length: 40 }, (_, index) => `doctor line ${index}`).join("\n"),
  }
  await using setup = await createAppFixture({
    state: state.path,
    config: { animations: false },
    runtime: source,
  })

  await setup.waitForFrame(() => setup.renderer.currentFocusedRenderable instanceof TextareaRenderable)
  setup.mockInput.pressKey("F5")
  await setup.waitForFrame((frame) => frame.includes("to install the assessment runtime"))

  await setup.mockInput.typeText("/runtime")
  await setup.waitForFrame((frame) => frame.includes("Assessment runtime"))
  setup.mockInput.pressEnter()
  await setup.waitForFrame((frame) => frame.includes("The assessment runtime is not installed."))

  setup.mockInput.pressEnter()
  await setup.waitForFrame((frame) => frame.includes("Managed runtime") && frame.includes("wsl"))

  setup.mockInput.pressEnter()
  await setup.waitForFrame((frame) => frame.includes("doctor line 0") && frame.includes("↑/↓ scroll"))
})
