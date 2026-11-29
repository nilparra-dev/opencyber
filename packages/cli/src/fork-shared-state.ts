import os from "node:os"
import { configure } from "./fork-app-state"
import { prepare } from "./fork-cyber-mode"
import { OPENCODE_CHANNEL } from "./version"

// fork: opencyber keeps its own database, TUI state and configuration instead of sharing the official
// opencode install's (F-004). Keep the built-in OpenCode provider so the Go models remain available.
configure(process.env, OPENCODE_CHANNEL, process.env.OPENCODE_TEST_HOME ?? os.homedir())

// fork: select the process policy before anything reads it (ADR-01), and strip `--dev` so the
// command parser never sees a flag it does not declare.
const args = prepare({ argv: process.argv.slice(2), env: process.env, channel: OPENCODE_CHANNEL })
process.argv.splice(2, process.argv.length - 2, ...args)
