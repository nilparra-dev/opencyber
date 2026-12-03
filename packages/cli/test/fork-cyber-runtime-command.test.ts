import { NodeServices } from "@effect/platform-node"
import { expect, test } from "bun:test"
import { Console, Effect, Option, Stdio } from "effect"
import { Commands } from "../src/commands/commands"
import { Runtime } from "../src/framework/runtime"

// Registration and parsing only: the handler bodies call Docker and cosign and are exercised by the Core tests.
test("runtime install parses a digest-pinned image, an optional network and JSON output", async () => {
  const calls = await run([
    "runtime",
    "install",
    "--image",
    "registry.example.test/opencyber/toolbox@sha256:" + "a".repeat(64),
    "--network",
    "audit-lab",
    "--json",
  ])
  expect(calls).toEqual([
    {
      command: "runtime install",
      input: {
        image: "registry.example.test/opencyber/toolbox@sha256:" + "a".repeat(64),
        backend: "docker",
        network: Option.some("audit-lab"),
        wslDistro: Option.none(),
        wslUser: Option.none(),
        wslRootfs: Option.none(),
        wslSha256: Option.none(),
        wslSignature: Option.none(),
        wslCertificate: Option.none(),
        limaVm: Option.none(),
        limaTemplate: Option.none(),
        limaTemplateSha256: Option.none(),
        limaTemplateSignature: Option.none(),
        limaTemplateCertificate: Option.none(),
        remoteHost: Option.none(),
        remoteUser: Option.none(),
        remotePort: Option.none(),
        remoteIdentity: Option.none(),
        remoteKnownHosts: Option.none(),
        json: true,
      },
    },
  ])
})

test("runtime setup parses an optional backend and manifest", async () => {
  const calls = await run([
    "runtime",
    "setup",
    "--backend",
    "wsl",
    "--manifest",
    "https://example.test/opencyber-runtime-rootfs.json",
    "--json",
  ])
  expect(calls).toEqual([
    {
      command: "runtime setup",
      input: {
        backend: Option.some("wsl"),
        manifest: Option.some("https://example.test/opencyber-runtime-rootfs.json"),
        json: true,
      },
    },
  ])
})

test("runtime install accepts an explicit Podman backend", async () => {
  const calls = await run([
    "runtime",
    "install",
    "--image",
    "registry.example.test/opencyber/toolbox@sha256:" + "a".repeat(64),
    "--backend",
    "podman",
  ])
  expect(calls).toEqual([
    {
      command: "runtime install",
      input: {
        image: "registry.example.test/opencyber/toolbox@sha256:" + "a".repeat(64),
        backend: "podman",
        network: Option.none(),
        wslDistro: Option.none(),
        wslUser: Option.none(),
        wslRootfs: Option.none(),
        wslSha256: Option.none(),
        wslSignature: Option.none(),
        wslCertificate: Option.none(),
        limaVm: Option.none(),
        limaTemplate: Option.none(),
        limaTemplateSha256: Option.none(),
        limaTemplateSignature: Option.none(),
        limaTemplateCertificate: Option.none(),
        remoteHost: Option.none(),
        remoteUser: Option.none(),
        remotePort: Option.none(),
        remoteIdentity: Option.none(),
        remoteKnownHosts: Option.none(),
        json: false,
      },
    },
  ])
})

test("runtime install parses a WSL2 backend, distro, user, rootfs digest and signature flags", async () => {
  const calls = await run([
    "runtime",
    "install",
    "--image",
    "registry.example.test/opencyber/toolbox@sha256:" + "a".repeat(64),
    "--backend",
    "wsl",
    "--wsl-distro",
    "opencyber-runtime",
    "--wsl-user",
    "opencyber",
    "--wsl-rootfs",
    "C:\\runtime\\rootfs.tar.gz",
    "--wsl-sha256",
    "c".repeat(64),
    "--wsl-signature",
    "C:\\runtime\\rootfs.sig",
    "--wsl-certificate",
    "C:\\runtime\\rootfs.pem",
  ])
  expect(calls).toEqual([
    {
      command: "runtime install",
      input: {
        image: "registry.example.test/opencyber/toolbox@sha256:" + "a".repeat(64),
        backend: "wsl",
        network: Option.none(),
        wslDistro: Option.some("opencyber-runtime"),
        wslUser: Option.some("opencyber"),
        wslRootfs: Option.some("C:\\runtime\\rootfs.tar.gz"),
        wslSha256: Option.some("c".repeat(64)),
        wslSignature: Option.some("C:\\runtime\\rootfs.sig"),
        wslCertificate: Option.some("C:\\runtime\\rootfs.pem"),
        limaVm: Option.none(),
        limaTemplate: Option.none(),
        limaTemplateSha256: Option.none(),
        limaTemplateSignature: Option.none(),
        limaTemplateCertificate: Option.none(),
        remoteHost: Option.none(),
        remoteUser: Option.none(),
        remotePort: Option.none(),
        remoteIdentity: Option.none(),
        remoteKnownHosts: Option.none(),
        json: false,
      },
    },
  ])
})

test("runtime install parses a Lima backend, VM, template digest and signature flags", async () => {
  const calls = await run([
    "runtime",
    "install",
    "--image",
    "registry.example.test/opencyber/toolbox@sha256:" + "a".repeat(64),
    "--backend",
    "lima",
    "--lima-vm",
    "lab-lima",
    "--lima-template",
    "/Users/operator/toolbox.yaml",
    "--lima-template-sha256",
    "d".repeat(64),
    "--lima-template-signature",
    "/Users/operator/toolbox.yaml.sig",
    "--lima-template-certificate",
    "/Users/operator/toolbox.yaml.pem",
  ])
  expect(calls).toEqual([
    {
      command: "runtime install",
      input: {
        image: "registry.example.test/opencyber/toolbox@sha256:" + "a".repeat(64),
        backend: "lima",
        network: Option.none(),
        wslDistro: Option.none(),
        wslUser: Option.none(),
        wslRootfs: Option.none(),
        wslSha256: Option.none(),
        wslSignature: Option.none(),
        wslCertificate: Option.none(),
        limaVm: Option.some("lab-lima"),
        limaTemplate: Option.some("/Users/operator/toolbox.yaml"),
        limaTemplateSha256: Option.some("d".repeat(64)),
        limaTemplateSignature: Option.some("/Users/operator/toolbox.yaml.sig"),
        limaTemplateCertificate: Option.some("/Users/operator/toolbox.yaml.pem"),
        remoteHost: Option.none(),
        remoteUser: Option.none(),
        remotePort: Option.none(),
        remoteIdentity: Option.none(),
        remoteKnownHosts: Option.none(),
        json: false,
      },
    },
  ])
})

test("runtime install parses a remote SSH host, user, port and trust files", async () => {
  const calls = await run([
    "runtime",
    "install",
    "--image",
    "registry.example.test/opencyber/toolbox@sha256:" + "a".repeat(64),
    "--backend",
    "remote",
    "--remote-host",
    "lab.example.test",
    "--remote-user",
    "opencyber",
    "--remote-port",
    "2222",
    "--remote-identity",
    "/home/operator/.ssh/id_ed25519",
    "--remote-known-hosts",
    "/home/operator/.ssh/known_hosts",
  ])
  expect(calls).toEqual([
    {
      command: "runtime install",
      input: {
        image: "registry.example.test/opencyber/toolbox@sha256:" + "a".repeat(64),
        backend: "remote",
        network: Option.none(),
        wslDistro: Option.none(),
        wslUser: Option.none(),
        wslRootfs: Option.none(),
        wslSha256: Option.none(),
        wslSignature: Option.none(),
        wslCertificate: Option.none(),
        limaVm: Option.none(),
        limaTemplate: Option.none(),
        limaTemplateSha256: Option.none(),
        limaTemplateSignature: Option.none(),
        limaTemplateCertificate: Option.none(),
        remoteHost: Option.some("lab.example.test"),
        remoteUser: Option.some("opencyber"),
        remotePort: Option.some(2222),
        remoteIdentity: Option.some("/home/operator/.ssh/id_ed25519"),
        remoteKnownHosts: Option.some("/home/operator/.ssh/known_hosts"),
        json: false,
      },
    },
  ])
})

test("runtime install rejects a malformed Lima template digest at parse time", async () => {
  await expect(
    run([
      "runtime",
      "install",
      "--image",
      "registry.example.test/opencyber/toolbox@sha256:" + "a".repeat(64),
      "--backend",
      "lima",
      "--lima-template",
      "/Users/operator/toolbox.yaml",
      "--lima-template-sha256",
      "abc",
    ]),
  ).rejects.toThrow()
})

test("runtime install rejects a malformed WSL2 rootfs digest at parse time", async () => {
  await expect(
    run([
      "runtime",
      "install",
      "--image",
      "registry.example.test/opencyber/toolbox@sha256:" + "a".repeat(64),
      "--backend",
      "wsl",
      "--wsl-sha256",
      "abc",
    ]),
  ).rejects.toThrow()
})

test("runtime install rejects a backend other than docker or podman", async () => {
  await expect(
    run([
      "runtime",
      "install",
      "--image",
      "registry.example.test/opencyber/toolbox@sha256:" + "a".repeat(64),
      "--backend",
      "containerd",
    ]),
  ).rejects.toThrow()
})

test("runtime status and doctor parse as read-only subcommands", async () => {
  const calls = await run(["runtime", "status"], ["runtime", "doctor", "--json"])
  expect(calls).toEqual([
    { command: "runtime status", input: { json: false } },
    { command: "runtime doctor", input: { json: true } },
  ])
})

test("the runtime group is visible in root help with its five subcommands", async () => {
  const help = await helpText()
  expect(help).toMatch(/^\s+runtime\s/m)
  expect(help).toContain("Install, verify and diagnose")
})

async function run(...commands: ReadonlyArray<ReadonlyArray<string>>) {
  const calls: Array<{ command: string; input: unknown }> = []
  const capture = (command: string) => async () => ({
    default: (input: unknown) =>
      Effect.sync(() => {
        calls.push({ command, input })
      }),
  })
  for (const args of commands)
    await Effect.runPromise(
      Runtime.run(
        Commands,
        [
          {
            spec: Commands.commands.runtime.commands.setup.spec,
            load: capture("runtime setup"),
          },
          {
            spec: Commands.commands.runtime.commands.install.spec,
            load: capture("runtime install"),
          },
          {
            spec: Commands.commands.runtime.commands.status.spec,
            load: capture("runtime status"),
          },
          {
            spec: Commands.commands.runtime.commands.doctor.spec,
            load: capture("runtime doctor"),
          },
          {
            spec: Commands.commands.runtime.commands.update.spec,
            load: capture("runtime update"),
          },
        ],
        { version: "test" },
      ).pipe(provide(args)),
    )
  return calls
}

async function helpText() {
  const pages: string[] = []
  await Effect.runPromise(
    Runtime.run(Commands, [], { version: "test" }).pipe(
      Effect.provideService(
        Console.Console,
        Object.assign(Object.create(console), { log: (page: string) => pages.push(page) }),
      ),
      provide(["--help"]),
    ),
  )
  return pages.join("\n")
}

function provide<A, E, R>(args: ReadonlyArray<string>) {
  return (effect: Effect.Effect<A, E, R>) =>
    effect.pipe(
      Effect.provideService(
        Console.Console,
        Object.assign(Object.create(console), { log: () => undefined }),
      ),
      Effect.provide(Stdio.layerTest({ args: Effect.succeed(args) })),
      Effect.provide(NodeServices.layer),
    )
}
