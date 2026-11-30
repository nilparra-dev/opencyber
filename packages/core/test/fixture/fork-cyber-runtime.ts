import { test } from "bun:test"
import { image, scoped } from "./fork-cyber-runtime-shared.js"

// Re-export the engine-neutral fixture and add the Bun test gates. The shared module itself stays free of `bun:test`
// so the compiled services smoke can import the lab fixture.
export * from "./fork-cyber-runtime-shared.js"

export const real = image ? test : test.skip
export const scopedTest = image && scoped ? test : test.skip
