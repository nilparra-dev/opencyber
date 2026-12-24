import os from "node:os"
import { configure, relocate } from "./fork-app-state"
import { prepare } from "./fork-cyber-mode"
import { OPENCODE_CHANNEL } from "./version"

// fork: set the independent app name and roots before @opencode/util/global evaluates (F-004/F-040).
const home = process.env.OPENCODE_TEST_HOME ?? os.homedir()
configure(process.env, OPENCODE_CHANNEL, home)
relocate(process.env, OPENCODE_CHANNEL, home)

// fork: select the process policy before anything reads it (ADR-01), and strip mode flags so the
// command parser never sees a flag it does not declare.
const args = prepareArgs()
process.argv.splice(2, process.argv.length - 2, ...args)

function prepareArgs() {
  try {
    return prepare({ argv: process.argv.slice(2), env: process.env, channel: OPENCODE_CHANNEL })
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`)
    return process.exit(1)
  }
}
