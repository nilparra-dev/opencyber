import http from "node:http"
import https from "node:https"
import net from "node:net"
import tls from "node:tls"

// Preload for the offline writeup export fixture. Any attempt to use network primitives or spawn a browser fails
// and marks the process exit status so a swallowed failure cannot pass as an offline export.
const violations: string[] = []

function refuse(name: string): never {
  const message = `network disabled during offline export: ${name}`
  violations.push(message)
  throw new Error(message)
}

function refuseAsync(name: string) {
  const message = `network disabled during offline export: ${name}`
  violations.push(message)
  return Promise.reject(new Error(message))
}

Object.assign(globalThis, {
  fetch: (input: string | URL | Request) => refuseAsync(`fetch ${String(input)}`),
})

const bun = Bun as unknown as Record<string, unknown>
bun.connect = (options: unknown) => refuse(`Bun.connect ${JSON.stringify(options)}`)
bun.spawn = (command: unknown) => refuse(`Bun.spawn ${JSON.stringify(command)}`)
bun.spawnSync = (command: unknown) => refuse(`Bun.spawnSync ${JSON.stringify(command)}`)

Object.assign(net, {
  connect: (options: unknown) => refuse(`net.connect ${JSON.stringify(options)}`),
  createConnection: (options: unknown) => refuse(`net.createConnection ${JSON.stringify(options)}`),
})
Object.assign(http, {
  request: (url: unknown) => refuse(`http.request ${String(url)}`),
  get: (url: unknown) => refuse(`http.get ${String(url)}`),
})
Object.assign(https, {
  request: (url: unknown) => refuse(`https.request ${String(url)}`),
  get: (url: unknown) => refuse(`https.get ${String(url)}`),
})
Object.assign(tls, {
  connect: (options: unknown) => refuse(`tls.connect ${JSON.stringify(options)}`),
})

process.on("exit", () => {
  if (violations.length === 0) return
  process.exitCode = 99
  console.error(violations.join("\n"))
})
