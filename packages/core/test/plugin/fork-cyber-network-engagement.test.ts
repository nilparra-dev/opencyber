import { expect, test } from "bun:test"
import { Effect, Exit } from "effect"
import path from "node:path"
import { ForkCyberRuntimeEngine } from "@opencode/core/fork-cyber/runtime/engine"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import * as RuntimeFixture from "../fixture/fork-cyber-runtime"
import { tmpdirScoped } from "../fixture/tmpdir"

// The per-engagement network and its callback sidecar are Docker-only. The existing Docker test image and the shared
// runtime fixture gate this suite; it is skipped when OPENCYBER_TEST_KALI_IMAGE is absent or the Podman lane is chosen.
const dockerTest = RuntimeFixture.image && RuntimeFixture.engine === "docker" ? test : test.skip
const docker = RuntimeFixture.cli
const image = RuntimeFixture.image

const budget = {
  connections_per_second: 100,
  packets_per_second: 10000,
  bytes_per_job: 1024 * 1024,
  bytes_total: 20 * 1024 * 1024,
  duration_ms: 30000,
}
const assessment = (owner: string) => ({
  owner,
  session: "engagement-network-lab",
  agent: "build",
  manifest: {
    engagement: "engagement-network-lab",
    authorized_by: "operator",
    authorization_ref: "local-fixture",
    scope: { domains: ["target"], cidrs: [], excluded: [] },
    rules_of_engagement: {
      no_dos: true,
      max_rps: 1,
      window: "fixture",
      contact: "operator",
      network: budget,
    },
  },
})

const TARGET = `import http.server,os,urllib.parse,urllib.request
MARKER=os.environ['MARKER']
class H(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  u=urllib.parse.urlparse(self.path)
  if u.path=='/marker':
   body=MARKER.encode()
  elif u.path=='/ssrf':
   target=urllib.parse.parse_qs(u.query)['url'][0]
   try: urllib.request.urlopen(target,timeout=3).read()
   except Exception: pass
   body=b'requested'
  elif u.path=='/no-ssrf':
   body=b'ignored'
  else:
   body=b'unknown'
  self.send_response(200)
  self.send_header('content-length',str(len(body)))
  self.end_headers()
  self.wfile.write(body)
 def log_message(self,*args): pass
http.server.HTTPServer(('0.0.0.0',8080),H).serve_forever()
`

const MARKER_PROBE = `import urllib.request
print(urllib.request.urlopen('http://target:8080/marker',timeout=5).read().decode())
`

const CALLBACK_PROBE = `import os,sys,urllib.parse,urllib.request
url=os.environ['OPENCODE_CALLBACK_URL']
route=sys.argv[1]
target='http://target:8080'+route+'?url='+urllib.parse.quote(url,safe='')
print(urllib.request.urlopen(target,timeout=5).read().decode())
`

const startTarget = (network: string, marker: string) =>
  docker([
    "run",
    "-d",
    "--rm",
    "--network",
    network,
    "--network-alias",
    "target",
    "--env",
    `MARKER=${marker}`,
    "--entrypoint",
    "python3",
    image!,
    "-u",
    "-c",
    TARGET,
  ])

const ready = (target: string) =>
  Effect.gen(function* () {
    for (const _ of Array.from({ length: 50 })) {
      const check = yield* docker([
        "exec",
        target,
        "python3",
        "-c",
        "import socket;s=socket.socket();s.settimeout(.1);raise SystemExit(0 if s.connect_ex(('127.0.0.1',8080))==0 else 1)",
      ]).pipe(Effect.exit)
      if (Exit.isSuccess(check)) return
      yield* Effect.sleep(100)
    }
    return yield* Effect.fail(new Error("The target fixture did not start"))
  })

const containerAddress = (target: string) =>
  docker(["inspect", target, "--format", "{{json .NetworkSettings.Networks}}"]).pipe(
    Effect.map((stdout) => {
      const networks = JSON.parse(stdout) as Record<string, { IPAddress?: string }>
      const address = Object.values(networks).find((entry) => entry.IPAddress)?.IPAddress
      if (!address) throw new Error("The target has no address")
      return address
    }),
  )

const networkLabels = (name: string) =>
  docker(["network", "inspect", "--format", "{{json .Labels}}", name]).pipe(
    Effect.map((stdout) => (JSON.parse(stdout) ?? {}) as Record<string, string>),
  )

dockerTest(
  "each owner gets a distinct labelled engagement network; a target is reachable and the network is removed last",
  async () => {
    await Effect.runPromise(
      Effect.scoped(
        Effect.gen(function* () {
          const tmp = yield* tmpdirScoped()
          const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
          const manager = RuntimeFixture.manager(store, tmp.path, { network: { kind: "engagement" } })
          const owner = `network-eng-${crypto.randomUUID()}`
          const other = `network-eng-other-${crypto.randomUUID()}`
          const targets: string[] = []
          yield* Effect.addFinalizer(() =>
            Effect.forEach(targets, (id) => docker(["rm", "-f", id]).pipe(Effect.ignore), { discard: true }).pipe(
              Effect.andThen(
                Effect.all([manager.stop(owner), manager.stop(other)], { discard: true }).pipe(Effect.ignore),
              ),
              Effect.orDie,
            ),
          )

          const first = yield* manager.network(owner)
          expect(first).toEqual({ name: ForkCyberRuntimeEngine.networkName(tmp.path, owner), created: true })
          expect(yield* manager.network(owner)).toEqual({ ...first, created: false })
          const second = yield* manager.network(other)
          expect(second.name).not.toBe(first.name)
          expect(second.created).toBe(true)

          const firstLabels = yield* networkLabels(first.name)
          expect(firstLabels[ForkCyberRuntimeEngine.networkModeLabel]).toBe("engagement")
          expect(firstLabels[ForkCyberRuntimeEngine.label]).toBe(ForkCyberRuntimeEngine.identity(tmp.path, owner))
          const secondLabels = yield* networkLabels(second.name)
          expect(secondLabels[ForkCyberRuntimeEngine.label]).toBe(ForkCyberRuntimeEngine.identity(tmp.path, other))

          const target = yield* startTarget(first.name, "first")
          targets.push(target)
          yield* ready(target)
          const otherTarget = yield* startTarget(second.name, "second")
          targets.push(otherTarget)
          yield* ready(otherTarget)

          const firstJob = yield* manager.run(assessment(owner), { argv: ["python3", "-c", MARKER_PROBE] })
          expect(firstJob.exit_code).toBe(0)
          expect((yield* store.readArtifact(owner, firstJob.stdout)).bytes.toString()).toContain("first")
          const secondJob = yield* manager.run(assessment(other), { argv: ["python3", "-c", MARKER_PROBE] })
          expect(secondJob.exit_code).toBe(0)
          expect((yield* store.readArtifact(other, secondJob.stdout)).bytes.toString()).toContain("second")

          // A foreign target keeps the network alive; OpenCyber does not delete an endpoint it does not own.
          const retained = yield* manager.stop(owner)
          expect(retained.network).toEqual({ name: first.name, removed: false })
          expect(yield* networkLabels(first.name)).toMatchObject({ [ForkCyberRuntimeEngine.networkModeLabel]: "engagement" })

          yield* docker(["rm", "-f", target])
          targets.splice(targets.indexOf(target), 1)
          yield* docker(["rm", "-f", otherTarget])
          targets.splice(targets.indexOf(otherTarget), 1)
          expect((yield* manager.stop(owner)).network).toEqual({ name: first.name, removed: true })
          expect((yield* manager.stop(other)).network).toEqual({ name: second.name, removed: true })
          expect(Exit.isFailure(yield* docker(["network", "inspect", first.name]).pipe(Effect.exit))).toBe(true)
          expect(Exit.isFailure(yield* docker(["network", "inspect", second.name]).pipe(Effect.exit))).toBe(true)

          // A same-named network that OpenCyber did not create is refused, never adopted.
          yield* docker(["network", "create", first.name])
          const refused = yield* manager.network(owner).pipe(Effect.flip)
          expect(refused.message).toContain("not created by OpenCyber")
          yield* docker(["network", "rm", first.name])
          expect((yield* manager.stop(owner)).network).toEqual({ name: first.name, removed: false })
        }),
      ),
    )
  },
  180000,
)

dockerTest(
  "a target on the engagement network reaches the runtime callback; a control route records no hit",
  async () => {
    await Effect.runPromise(
      Effect.scoped(
        Effect.gen(function* () {
          const tmp = yield* tmpdirScoped()
          const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
          const manager = RuntimeFixture.manager(store, tmp.path, { network: { kind: "engagement" } })
          const owner = `callback-${crypto.randomUUID()}`
          let target: string | undefined
          yield* Effect.addFinalizer(() =>
            (target === undefined ? Effect.void : docker(["rm", "-f", target]).pipe(Effect.ignore)).pipe(
              Effect.andThen(manager.stop(owner).pipe(Effect.ignore)),
              Effect.orDie,
            ),
          )

          const network = yield* manager.network(owner)
          target = yield* startTarget(network.name, "callback-target")
          yield* ready(target)
          const address = yield* containerAddress(target)

          const reproduced = yield* manager.run(assessment(owner), {
            argv: ["python3", "-c", CALLBACK_PROBE, "/ssrf"],
            callback: true,
          })
          expect(reproduced.exit_code).toBe(0)
          expect(reproduced.callback?.hits).toBe(1)
          expect(reproduced.callback?.sources).toEqual([address])
          expect(reproduced.callback?.url).toMatch(/^http:\/\/opencyber-callback:8080\/[a-f0-9-]{36}$/)
          expect(
            (yield* store.artifacts(owner, reproduced.execution)).some((artifact) => artifact.kind === "kali.callback"),
          ).toBe(true)

          const control = yield* manager.run(assessment(owner), {
            argv: ["python3", "-c", CALLBACK_PROBE, "/no-ssrf"],
            callback: true,
          })
          expect(control.exit_code).toBe(0)
          expect(control.callback).toMatchObject({ hits: 0, sources: [] })
          expect(control.callback?.url).not.toBe(reproduced.callback?.url)

          yield* docker(["rm", "-f", target])
          target = undefined
          expect((yield* manager.stop(owner)).network).toEqual({ name: network.name, removed: true })
        }),
      ),
    )
  },
  180000,
)
