import { Effect } from "effect"
import { ForkCyberKali } from "@opencode/core/fork-cyber/kali"

// Shared by the real runtime, Kali, network and services fixtures. This module must not import `bun:test`: the compiled
// services smoke imports the services lab, which imports this fixture. Docker remains the default; Podman is selected
// explicitly by OPENCYBER_TEST_RUNTIME=podman so a local Windows run never guesses. Engine probes may report a bare
// 64-hex image ID, so normalize it here, at the test boundary, exactly like the production probe does.
export type TestEngine = "docker" | "podman"

export function normalizeImage(value: string): string {
  const trimmed = value.trim()
  return /^[a-f0-9]{64}$/i.test(trimmed) ? `sha256:${trimmed.toLowerCase()}` : trimmed
}

export const engine: TestEngine = process.env.OPENCYBER_TEST_RUNTIME === "podman" ? "podman" : "docker"
export const image = process.env.OPENCYBER_TEST_KALI_IMAGE ? normalizeImage(process.env.OPENCYBER_TEST_KALI_IMAGE) : undefined
// Rootless Podman scoped networking is refused unless the CI spike proved it and exported the switch.
export const scoped = engine === "docker" || process.env.OPENCYBER_PODMAN_SCOPED === "1"

export function config(overrides: Partial<ForkCyberKali.Config> = {}): ForkCyberKali.Config {
  if (!image) throw new Error("OPENCYBER_TEST_KALI_IMAGE is not set")
  return {
    backend: engine,
    image,
    network: { kind: "none" },
    ...overrides,
  }
}

export function manager(
  store: ForkCyberKali.Store,
  profile: string,
  overrides: Partial<ForkCyberKali.Config> = {},
) {
  return ForkCyberKali.manager(store, profile, config(overrides), {
    podmanScoped: scoped,
  })
}

// An engine CLI call used by network and Kali fixtures. It never reads a shell profile and keeps stderr for the test.
export function cli(args: readonly string[]) {
  return Effect.tryPromise(async () => {
    const child = Bun.spawn([engine, ...args], { stdout: "pipe", stderr: "pipe" })
    const [stdout, stderr, code] = await Promise.all([
      new Response(child.stdout).text(),
      new Response(child.stderr).text(),
      child.exited,
    ])
    if (code !== 0) throw new Error(stderr)
    return stdout.trim()
  })
}

export type NetworkAddresses = { ipv4: string; ipv6: string }

// Docker and Podman both expose NetworkSettings.Networks, but their go-template formatting and empty values differ.
// Parse the inspected JSON so the fixture does not depend on an engine-specific format string.
export function networkAddresses(stdout: string): NetworkAddresses {
  const [record] = JSON.parse(stdout) as Array<{
    NetworkSettings?: { Networks?: Record<string, { IPAddress?: string; GlobalIPv6Address?: string }> }
  }>
  const networks = Object.values(record?.NetworkSettings?.Networks ?? {})
  const ipv4 = networks.map((item) => item.IPAddress).find((value) => value)
  const ipv6 = networks.map((item) => item.GlobalIPv6Address).find((value) => value)
  if (!ipv4 || !ipv6) throw new Error(`The fixture container has no IPv4/IPv6 address: ${stdout.slice(0, 500)}`)
  return { ipv4, ipv6 }
}

export async function nameservers(target: string) {
  const resolv = await Effect.runPromise(cli(["exec", target, "cat", "/etc/resolv.conf"]))
  return resolv
    .split("\n")
    .flatMap((line) => {
      const match = line.match(/^\s*nameserver\s+(\S+)\s*$/)
      return match?.[1] ? [match[1]!] : []
    })
}
