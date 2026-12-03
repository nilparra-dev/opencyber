import { expect, test } from "bun:test"
import { useRuntimeStatus } from "../../src/context/runtime-status"

test("runtime status is optional for hosts that render Home without the provider", () => {
  expect(useRuntimeStatus()).toBeUndefined()
})
