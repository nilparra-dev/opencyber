import { TextareaRenderable } from "@opentui/core"
import { expect, test } from "bun:test"
import { takeDraft } from "../src/component/prompt/draft-stash"
import { createAppFixture } from "./fixture/app"
import { tmpdir } from "./fixture/fixture"

test("home has no runtime install notice and /runtime is not a command", async () => {
  // Other app tests can leave a home draft in the process-wide stash.
  takeDraft(undefined)
  await using state = await tmpdir()
  await using setup = await createAppFixture({
    state: state.path,
    config: { animations: false, keybinds: { "prompt.clear": "f5" } },
  })

  await setup.waitForFrame(() => setup.renderer.currentFocusedRenderable instanceof TextareaRenderable)
  setup.mockInput.pressKey("F5")
  const home = await setup.waitForFrame(
    (frame) => setup.renderer.currentFocusedEditor?.plainText === "" && frame.includes("commands"),
  )
  expect(home).not.toContain("assessment runtime")
  expect(home).not.toContain("/runtime")
  expect(home).not.toContain("Docker Desktop")

  await setup.mockInput.typeText("/runtime")
  await setup.waitForVisualIdle({ quietFrames: 3 })
  const frame = setup.captureCharFrame()
  expect(frame).not.toContain("Assessment runtime")
  expect(frame).not.toContain("The assessment runtime is not installed")
  expect(frame).not.toContain("Set up")
})
