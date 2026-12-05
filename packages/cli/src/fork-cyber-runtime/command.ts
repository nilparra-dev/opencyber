import { Schema } from "effect"
import { Flag } from "effect/cli"
import { Spec } from "../framework/spec"

const jsonFlag = () =>
  Flag.Boolean("json").pipe(Flag.withDescription("Output structured JSON"), Flag.withDefault(false))

const imageFlag = () =>
  Flag.String("image").pipe(
    Flag.withDescription("Digest-pinned image reference, registry/repository@sha256:<64 hex characters>"),
  )

const networkFlag = () =>
  Flag.String("network").pipe(
    Flag.withDescription(
      'Network for jobs: "host" for live tools without Docker, "none" for offline, an existing scoped container network, or "engagement" for a Docker per-engagement network. The WSL2 installer defaults to host',
    ),
    Flag.optional,
  )

const backendFlag = () =>
  Flag.String("backend").pipe(
    Flag.withSchema(Schema.String.check(Schema.isPattern(/^(docker|podman|wsl|lima|remote)$/))),
    Flag.withDescription(
      "Container backend: docker, podman, the managed WSL2 distro (wsl), the managed Lima VM (lima) or an operator SSH host (remote)",
    ),
    Flag.withDefault("docker"),
  )

const wslDistroFlag = () =>
  Flag.String("wsl-distro").pipe(
    Flag.withDescription("Managed WSL2 distro name (default opencyber-runtime)"),
    Flag.optional,
  )

const wslUserFlag = () =>
  Flag.String("wsl-user").pipe(
    Flag.withDescription("Rootless Linux user inside the managed distro (default opencyber)"),
    Flag.optional,
  )

const wslRootfsFlag = () =>
  Flag.String("wsl-rootfs").pipe(
    Flag.withDescription(
      "Rootfs tarball (.tar or .tar.gz) to import; required for a first --backend wsl install. Add --wsl-signature/--wsl-certificate to verify a signed bundle",
    ),
    Flag.optional,
  )

const wslSha256Flag = () =>
  Flag.String("wsl-sha256").pipe(
    Flag.withSchema(Schema.String.check(Schema.isPattern(/^[a-fA-F0-9]{64}$/))),
    Flag.withDescription("SHA-256 of the rootfs tarball, 64 hex characters; required for --backend wsl"),
    Flag.optional,
  )

const wslSignatureFlag = () =>
  Flag.String("wsl-signature").pipe(
    Flag.withDescription("Optional detached cosign signature over the rootfs tarball"),
    Flag.optional,
  )

const wslCertificateFlag = () =>
  Flag.String("wsl-certificate").pipe(
    Flag.withDescription("Cosign certificate that pairs with --wsl-signature"),
    Flag.optional,
  )

const limaVmFlag = () =>
  Flag.String("lima-vm").pipe(
    Flag.withDescription("Managed Lima VM name (default opencyber-runtime; never the shared default instance)"),
    Flag.optional,
  )

const limaTemplateFlag = () =>
  Flag.String("lima-template").pipe(
    Flag.withDescription(
      "Reviewed Lima template that declares mounts: [] and provides rootless Podman; required for a first --backend lima install",
    ),
    Flag.optional,
  )

const limaTemplateSha256Flag = () =>
  Flag.String("lima-template-sha256").pipe(
    Flag.withSchema(Schema.String.check(Schema.isPattern(/^[a-fA-F0-9]{64}$/))),
    Flag.withDescription("SHA-256 of the Lima template, 64 hex characters; required with --lima-template"),
    Flag.optional,
  )

const limaTemplateSignatureFlag = () =>
  Flag.String("lima-template-signature").pipe(
    Flag.withDescription("Optional detached cosign signature over the Lima template"),
    Flag.optional,
  )

const limaTemplateCertificateFlag = () =>
  Flag.String("lima-template-certificate").pipe(
    Flag.withDescription("Cosign certificate that pairs with --lima-template-signature"),
    Flag.optional,
  )

const remoteHostFlag = () =>
  Flag.String("remote-host").pipe(
    Flag.withDescription(
      "Remote Podman host reachable over SSH; operator configuration, never model or job input",
    ),
    Flag.optional,
  )

const remoteUserFlag = () =>
  Flag.String("remote-user").pipe(
    Flag.withDescription("Non-root user that runs rootless Podman on the remote host"),
    Flag.optional,
  )

const remotePortFlag = () =>
  Flag.Int("remote-port").pipe(
    Flag.withDescription("SSH port, 1-65535 (default OpenSSH port 22)"),
    Flag.optional,
  )

const remoteIdentityFlag = () =>
  Flag.String("remote-identity").pipe(
    Flag.withDescription("Absolute path to a local SSH identity file; no agent forwarding"),
    Flag.optional,
  )

const remoteKnownHostsFlag = () =>
  Flag.String("remote-known-hosts").pipe(
    Flag.withDescription(
      "Absolute path to a local known_hosts file; StrictHostKeyChecking=yes is always enforced",
    ),
    Flag.optional,
  )

const install = {
  image: imageFlag(),
  backend: backendFlag(),
  network: networkFlag(),
  wslDistro: wslDistroFlag(),
  wslUser: wslUserFlag(),
  wslRootfs: wslRootfsFlag(),
  wslSha256: wslSha256Flag(),
  wslSignature: wslSignatureFlag(),
  wslCertificate: wslCertificateFlag(),
  limaVm: limaVmFlag(),
  limaTemplate: limaTemplateFlag(),
  limaTemplateSha256: limaTemplateSha256Flag(),
  limaTemplateSignature: limaTemplateSignatureFlag(),
  limaTemplateCertificate: limaTemplateCertificateFlag(),
  remoteHost: remoteHostFlag(),
  remoteUser: remoteUserFlag(),
  remotePort: remotePortFlag(),
  remoteIdentity: remoteIdentityFlag(),
  remoteKnownHosts: remoteKnownHostsFlag(),
  json: jsonFlag(),
}

export const RuntimeCommand = Spec.make("runtime", {
  description: "Install, verify and diagnose the signed assessment runtime",
  commands: [
    Spec.make("setup", {
      description: "Install the easiest supported runtime with no Docker requirement",
      params: {
        backend: Flag.String("backend").pipe(
          Flag.withSchema(Schema.String.check(Schema.isPattern(/^(docker|podman|wsl|lima|remote)$/))),
          Flag.withDescription("Force a backend; the default is WSL2 on Windows and rootless Podman on Linux"),
          Flag.optional,
        ),
        manifest: Flag.String("manifest").pipe(
          Flag.withDescription("Runtime manifest URL; defaults to the published runtime-rootfs release"),
          Flag.optional,
        ),
        json: jsonFlag(),
      },
    }),
    Spec.make("install", {
      description: "Verify, pull and record a digest-pinned signed toolbox image",
      params: install,
    }),
    Spec.make("status", {
      description: "Show the managed or legacy runtime configuration and readiness",
      params: { json: jsonFlag() },
    }),
    Spec.make("doctor", {
      description: "Diagnose the runtime and exit 1 when a hard check fails",
      params: { json: jsonFlag() },
    }),
    Spec.make("update", {
      description: "Reinstall a different digest-pinned signed toolbox image",
      params: install,
    }),
  ],
})
