# Signed assessment runtime

Phase 3 retired every Kali-backed tool. This document is a historical record of the managed runtime; no current native tool requires it, the TUI `/runtime` notice and dialog are removed, and first run downloads no runtime component. Existing configurations, WSL distributions and files are left untouched for historical data.

Phase B1 of [coverage and runtime](coverage-runtime.md) makes the toolbox image operator-managed. The operator installs one digest-pinned image; OpenCyber verifies its cosign keyless signature, pulls it by digest, records the local image ID and uses that ID for every job. The model never chooses the image, the signature, the backend or runtime flags.

## One-command setup

`opencyber runtime setup` is the recommended path. On Windows it downloads the published WSL2 rootfs from the
`runtime-rootfs` release, verifies its SHA-256, imports it as the managed `opencyber-runtime` distro, enables systemd
and user linger, verifies the toolbox image with the cosign inside the rootfs, pulls it by digest and writes
`opencyber-runtime.jsonc` with `network: { "kind": "host" }`. It does not require Docker Desktop, Docker to be
installed or running, or Podman and cosign on the host. On Linux it uses an existing rootless Podman installation;
pass `--backend` to override the detection. On Linux the existing rootless Podman installation also needs `cosign` on
`PATH` for image signature verification; the Windows rootfs carries its own cosign.

Host networking is the no-Docker default for live work. The job shares the WSL2 VM network, so `nmap`, `nuclei`,
`ffuf`, `katana` and the other tools in the image can reach the target in free mode. It has no nftables guard, byte
budget or callback. Docker with a scoped or per-engagement network remains the path for enforced scope, traffic
budgets and the runtime SSRF callback.

```powershell
opencyber runtime setup
opencyber runtime doctor
```

The TUI shows a `/runtime` notice on Home when no usable runtime is configured. The same dialog reports the backend,
the image and the configuration path, can run setup and can run the full doctor. The doctor opens in a large,
scrollable dialog (arrow keys, Page Up/Down, Home/End) so long reports are readable. The model cannot run setup or
change the backend, image or flags.

The rootfs is built and published by `.github/workflows/fork-runtime-rootfs.yml`; its manifest is
`opencyber-runtime-rootfs.json` under the stable `runtime-rootfs` prerelease. The manifest carries the rootfs
SHA-256, which the CLI verifies before import, and the digest-pinned toolbox reference. The build also publishes a
cosign bundle for the rootfs for audit; the current CLI verifies the SHA-256, not that bundle.

Phase B2 adds a Linux rootless Podman backend beside the existing Docker one. Docker stays the default for legacy installations and for installations that do not select a backend. Phase B3 adds a Windows WSL2 backend that runs the same signed Podman toolbox inside a managed distro, without Docker Desktop. Phase B4 adds a macOS Lima backend that runs the same toolbox inside a managed Lima VM, also without Docker Desktop or admin. Phase B5 adds the Docker per-engagement network, the runtime SSRF callback listener and the browser CDP attach path; see [network controls](network.md). Phase B6 adds an opt-in remote SSH backend that runs the same B2 Podman lifecycle and B1 signed image installer on an operator-managed host. MicroVM/Firecracker/Kata isolation is not implemented, and the remote backend is not a hostile-artifact boundary.

## Operator flow

Install or update the runtime with a digest-pinned reference:

```bash
opencyber runtime install \
  --image ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<64 hex characters>
```

Add `--backend podman` to install the Linux rootless Podman backend:

```bash
opencyber runtime install \
  --image ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<64 hex characters> \
  --backend podman
```

Add `--backend wsl --wsl-distro <name> --wsl-user <user> --wsl-rootfs <tar> --wsl-sha256 <hex>` to import the managed WSL2 distro; see [Windows WSL2](#windows-wsl2).

Add `--backend lima --lima-template <file> --lima-template-sha256 <hex>` to start the managed Lima VM on macOS; see [macOS Lima](#macos-lima).

Add `--backend remote --remote-host <host> --remote-user <user>` to install and verify the image through an operator-managed SSH host; see [Remote SSH host](#remote-ssh-host).

Add `--network <name>` to record an existing scoped container network. The default is `{"kind":"none"}`. Scoped Podman networking is capability-gated; see [Rootless Podman](#rootless-podman).

```bash
opencyber runtime install \
  --image ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<64 hex characters> \
  --network audit-lab
```

The installer:

1. refuses tags and unpinned references before running the configured engine or cosign;
2. verifies the cosign keyless signature for the workflow identity and issuer below;
3. pulls the reference by digest;
4. checks that the engine recorded exactly that reference and digest, and records the local image ID;
5. writes `opencyber-runtime.jsonc` atomically with mode 0600.

A missing cosign, a failed signature, a failed pull or an inspection mismatch aborts before the write. The previous configuration is preserved.

`status` and `doctor` select the backend recorded in `opencyber-runtime.jsonc`. Status is read-only. Doctor may run one short-lived, networkless capability container on Podman and lists that local effect in its report. Both print a human-readable report by default and accept `--json`:

```bash
opencyber runtime status
opencyber runtime doctor
opencyber runtime doctor --json
```

`doctor` exits 1 when a hard check fails. `status` exits 0 and leaves the exit code alone. The checks cover the configuration file, managed versus legacy mode, the configured engine, the recorded image ID, the digest binding, the cosign signature, the configured network (none, host, scoped or engagement) and, on Podman, WSL2, Lima or remote, rootless readiness. Repair hints name the next operator action without exposing the assessed project's data. JSON output includes `backend`, `engine`, the Podman `checks` and, for remote, the `remote` host, user, SSH version, Podman readiness and rootless flag.

A configured Podman that is missing is a hard error. The loader never falls back to Docker, and the legacy `opencyber-kali.jsonc` file remains Docker-only.

`update` is a thin reinstall of a different digest-pinned reference:

```bash
opencyber runtime update \
  --image ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<64 hex characters>
```

There is no registry tag resolver. To move to a new build, read its published digest and pass that digest.

## Configuration

The managed file is `opencyber-runtime.jsonc` in the service's operator configuration directory (`Global.config`, or the isolated profile's configuration directory). It is not read from the assessed project. `backend` is required and is `"docker"`, `"podman"`, `"wsl"`, `"lima"` or `"remote"`. The `wsl` object is only valid with `"backend": "wsl"`; it defaults to `{"distro":"opencyber-runtime","user":"opencyber"}`, and the user must not be root. The `lima` object is only valid with `"backend": "lima"`; it defaults to `{"vm":"opencyber-runtime"}`, and the shared `default` instance is refused. The `remote` object is required with `"backend": "remote"` and is refused with every other backend; its host, user, port and local trust files are operator values, never model or job input.

```jsonc
{
  "format": "opencyber-runtime-v1",
  "backend": "podman",
  "image": {
    "reference": "ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<64 hex characters>",
    "digest": "sha256:<64 hex characters>",
    "id": "sha256:<local image ID>"
  },
  "signature": {
    "type": "cosign-keyless",
    "issuer": "https://token.actions.githubusercontent.com",
    "identity": "https://github.com/nilparra-dev/opencyber/.github/workflows/fork-runtime.yml@refs/heads/custom",
    "verified_at": "2026-01-01T00:00:00.000Z",
    "image_id": "sha256:<local image ID>",
    "digest": "sha256:<64 hex characters>"
  },
  "network": { "kind": "none" },
  "cpus": 1,
  "memory_mb": 512,
  "work_mb": 128,
  "timeout_ms": 300000
}
```

A WSL2 configuration records the managed distro and user next to the same signed image fields:

```jsonc
{
  "format": "opencyber-runtime-v1",
  "backend": "wsl",
  "wsl": { "distro": "opencyber-runtime", "user": "opencyber" },
  "image": {
    "reference": "ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<64 hex characters>",
    "digest": "sha256:<64 hex characters>",
    "id": "sha256:<local image ID inside the distro>"
  },
  "signature": {
    "type": "cosign-keyless",
    "issuer": "https://token.actions.githubusercontent.com",
    "identity": "https://github.com/nilparra-dev/opencyber/.github/workflows/fork-runtime.yml@refs/heads/custom",
    "verified_at": "2026-01-01T00:00:00.000Z",
    "image_id": "sha256:<local image ID inside the distro>",
    "digest": "sha256:<64 hex characters>"
  },
  "network": { "kind": "host" }
}
```

A Lima configuration records only the managed VM name next to the same signed image fields:

```jsonc
{
  "format": "opencyber-runtime-v1",
  "backend": "lima",
  "lima": { "vm": "opencyber-runtime" },
  "image": {
    "reference": "ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<64 hex characters>",
    "digest": "sha256:<64 hex characters>",
    "id": "sha256:<local image ID inside the VM>"
  },
  "signature": {
    "type": "cosign-keyless",
    "issuer": "https://token.actions.githubusercontent.com",
    "identity": "https://github.com/nilparra-dev/opencyber/.github/workflows/fork-runtime.yml@refs/heads/custom",
    "verified_at": "2026-01-01T00:00:00.000Z",
    "image_id": "sha256:<local image ID inside the VM>",
    "digest": "sha256:<64 hex characters>"
  },
  "network": { "kind": "none" }
}
```

A remote configuration records the operator SSH target and optional local trust files next to the same signed image fields:

```jsonc
{
  "format": "opencyber-runtime-v1",
  "backend": "remote",
  "remote": {
    "host": "lab.example.test",
    "user": "opencyber",
    "port": 2222,
    "identity": "/home/operator/.ssh/id_ed25519",
    "known_hosts": "/home/operator/.ssh/known_hosts"
  },
  "image": {
    "reference": "ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<64 hex characters>",
    "digest": "sha256:<64 hex characters>",
    "id": "sha256:<local image ID on the remote host>"
  },
  "signature": {
    "type": "cosign-keyless",
    "issuer": "https://token.actions.githubusercontent.com",
    "identity": "https://github.com/nilparra-dev/opencyber/.github/workflows/fork-runtime.yml@refs/heads/custom",
    "verified_at": "2026-01-01T00:00:00.000Z",
    "image_id": "sha256:<local image ID on the remote host>",
    "digest": "sha256:<64 hex characters>"
  },
  "network": { "kind": "none" }
}
```

The resource fields and the `network` union are the same bounded fields used by the Kali manager. The loader rejects:

- a reference that is not `registry-host/repository@sha256:<64 hex>`;
- `signature.image_id` different from `image.id`;
- `signature.digest` different from `image.digest`;
- a signature issuer or identity other than the workflow values below; and
- a reference whose digest differs from `image.digest`;
- a `wsl` object with `backend` other than `"wsl"`, or a root `wsl.user`;
- a `lima` object with `backend` other than `"lima"`, or the shared `default` VM name;
- a missing `remote` object, a `remote` object with another backend, a root `remote.user`, a host or user with whitespace or shell characters, a port outside 1-65535, or a relative identity or known-hosts path.

Execution uses `image.id`. The digest and reference are copied into the execution provenance as `image_digest` and `image_source`.

## Backends and images

| Backend | Selection | Requirements |
| --- | --- | --- |
| Docker | `"backend": "docker"`, or a legacy `opencyber-kali.jsonc` | A Docker CLI and daemon with Linux containers |
| Rootless Podman | `"backend": "podman"` | Linux, user namespaces, `uidmap`, subuid/subgid, cgroup v2, netavark and pasta or slirp4netns |
| WSL2 Podman | `"backend": "wsl"` | Windows with WSL2, an imported managed rootfs that already contains rootless Podman and the requested user |
| Lima Podman | `"backend": "lima"` | macOS with Lima, a reviewed mount-free template that already contains rootless Podman for its default user |
| Remote Podman | `"backend": "remote"` | A local OpenSSH client and an operator-managed Linux host with rootless Podman and a real SSH host key |

The installer and the runtime use the same engine. `opencyber runtime install --backend podman` checks that Podman answers before cosign or a pull. `--backend remote` checks local SSH and remote rootless Podman before cosign or a pull. A missing Podman or SSH client is reported with a doctor repair; it never becomes a Docker installation. Idempotence also requires the same backend and, for remote, the same host, user, port and trust files, so changing either deliberately reinstalls.

Docker image IDs are already `sha256:<64 hex>`. Podman may report a bare 64-hex ID from `image inspect`; the probe normalizes it to `sha256:<64 hex>` before it reaches the configuration, signature record or evidence. Execution passes Podman the bare ID because that is the engine's native image argument; Docker keeps its existing `sha256:` argument. The managed configuration always stores the normalized form.

## Rootless Podman

```bash
sudo apt-get install podman uidmap passt slirp4netns netavark aardvark-dns
sudo usermod --add-subuids 100000-165535 --add-subgids 100000-165535 "$USER"
loginctl enable-linger "$USER"
opencyber runtime install --backend podman --image <digest-pinned reference>
opencyber runtime doctor
```

`doctor` reads `podman info --format json` and `podman unshare -- true`, then reports named checks:

- local service, not a remote Podman socket;
- rootless mode;
- subuid and subgid mappings that cover container UID/GID 0 and 1000;
- `newuidmap`/`newgidmap` usable through `podman unshare`;
- cgroup v2 with `cpu`, `memory` and `pids` controllers, a systemd manager and delegation;
- netavark with aardvark-dns;
- pasta or slirp4netns for rootless networking;
- seccomp enabled.

When the image is present, doctor also runs one disposable `podman run --rm` container with `--network none`, `--log-driver none`, `--read-only`, `--read-only-tmpfs=false`, `--cap-drop all`, `no-new-privileges`, `memory.swap.max=0` and the configured image. It proves the image starts under those flags and that the swap cap is enforced. The report lists this local effect; `status` never starts a container.

Podman job flags differ from Docker deliberately: `--add-host host:ip`, `--security-opt no-new-privileges`, `--cap-drop all`, `--read-only-tmpfs=false`, `notmpcopyup` on both tmpfs mounts, and `--cgroup-conf memory.swap.max=0` instead of Docker's `--memory-swap`. Docker's argv is unchanged.

### Scoped networking is gated

`network: "none"` works on rootless Podman and is the default. Scoped networking needs the same nftables guard as Docker: a root container with `NET_ADMIN`, a workload joined with `--network container:<guard>`, pinned hosts, and Podman's own resolver denied explicitly. Whether rootless nftables can install that guard depends on the kernel and the runner.

The runtime refuses `kind: "scoped"` until that capability is proven. The refusal happens before the admission lock, before `reserveNetwork` and before any container is created. `status` reports `network: "unsupported"`; the engine is not reported as broken. The opt-in switch is `OPENCYBER_PODMAN_SCOPED=1`, and it defaults to off. Set it only after the CI spike below passes. The runtime adds Podman-specific DNS deny rules for every nameserver in the guard's `/etc/resolv.conf`; Docker's 127.0.0.11 stays covered by the existing loopback deny.

## Windows WSL2

Phase B3 runs the same signed Podman toolbox inside an operator-imported WSL2 distro. It does not use Docker Desktop, does not mount the project directory, and does not change the user's default distro.

`runtime setup` uses a published rootfs instead of asking for a local tarball. The rootfs contains Ubuntu 24.04,
systemd, `libpam-systemd`, `dbus-user-session`, rootless Podman and cosign. The requested user must have UID 1000;
setup refuses another UID because WSL `--exec` does not start a login session and the runtime binds the user bus at
`/run/user/1000`. Setup waits for systemd, enables and verifies `Linger=yes`, and every Podman call sets
`XDG_RUNTIME_DIR=/run/user/1000` and `DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus` before `podman`. The
rootfs carries an `/etc/opencyber-runtime` marker, so a retry after a failed image pull reuses the distro it already
imported instead of asking for a new rootfs; a distro without that marker is never adopted. The explicit `runtime
install --backend wsl --wsl-rootfs ... --wsl-sha256 ...` path below remains available for an operator-supplied rootfs
that meets the same UID and systemd requirements.

### Import and install

The operator supplies a WSL2 rootfs tarball that already contains rootless Podman and the requested user. OpenCyber never runs `apt-get` inside a pre-existing distro, never creates a user, and never falls back to Docker.

```powershell
opencyber runtime install `
  --backend wsl `
  --image ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<64 hex characters> `
  --wsl-distro opencyber-runtime `
  --wsl-user opencyber `
  --wsl-rootfs .\opencyber-rootfs.tar.gz `
  --wsl-sha256 <64 hex characters>
```

Add a detached keyless cosign signature for the tarball with `--wsl-signature <file>` and `--wsl-certificate <file>`.

The installer:

1. validates the reference, distro, user, rootfs path and 64-hex digest;
2. computes the rootfs SHA-256 and refuses on a mismatch;
3. verifies the detached signature, when supplied, with the workflow identity and issuer below;
4. refuses an existing distro name that has no matching managed configuration instead of overwriting or unregistering it; a matching managed distro is reused;
5. runs `wsl.exe --import <distro> <config-dir>\wsl\<distro> <rootfs> --version 2`; it never runs `--set-default`;
6. runs `podman info` as the requested user and refuses a rootful Podman or a missing user;
7. verifies the image signature, pulls the digest-pinned image through WSL2 Podman, records the image ID and writes the configuration.

A digest mismatch or an invalid detached signature is refused before the import directory is created and before any configuration write. Without --wsl-signature, the installer verifies only the operator-supplied SHA-256; it does not establish who published the tarball. If a later step fails after the import, the installer unregisters the distro it just created and reports that in the error. It never unregisters a distro it did not create.

When a managed configuration for the same distro and user already exists, `install` updates or repairs the image without importing the distro again: the rootfs flags are optional, an existing image is reused, and a missing image is verified and pulled. A configured distro that is missing still requires the rootfs flags.

### Command boundary

Every Podman call uses one prefix function:

```text
wsl.exe -d <distro> -u <user> --exec podman <args>
```

`--exec` is deliberate. Plain `--` runs the rest of the command through the distro's default shell, which re-splits and interprets job argv (pipes, semicolons and `{{...}}` format strings). `--exec` gives `wsl.exe` a real argv boundary, so no shell or string joining is involved. The design memo's `--` example was adapted for this reason.

The distro and user come only from the operator configuration. The model never supplies them, the image, or WSL flags. The adapter reuses the B2 Podman `createArgs`, image argument, readiness checks, labels, admission lock, budgets, evidence kinds, timeout and cleanup. Its provenance is `wsl2-podman-exec-v1` and its label is WSL2 Podman.

Cancellation kills the `wsl.exe` process for that call. It does not terminate or unregister any distro. Idle `shutdown` runs `wsl.exe --terminate <distro>` only; it never runs `--unregister` and never names another distro.

### Status and doctor

`status` and `doctor` report:

- WSL availability and the parsed `wsl --version` (the output is UTF-16LE on Windows);
- whether the configured distro is present;
- whether the requested user is present;
- `podman info` rootless readiness with the B2 checks: rootless, subuid/subgid, `newuidmap`, cgroup v2, controllers, delegation, netavark, aardvark-dns, pasta/slirp4netns and seccomp;
- the recorded image ID, image digest and cosign signature.

Status starts the managed distro to read `podman info` but never starts a container; the report lists that local effect. Doctor may run the same one disclosed B2 capability probe through WSL2 Podman (`--network none`, read-only, no-new-privileges, `memory.swap.max=0`) and lists it as a WSL2 Podman local effect. Doctor never imports or pulls. Signature re-verification for WSL uses the cosign inside the rootfs, not a host install. The `rootless-network` check accepts Podman 4.9 reporting `host.pasta`/`host.slirp4netns` instead of `host.rootlessNetworkCmd`.

### Network

`network: "none"` is supported and keeps the job offline. `network: "host"` is supported and is what `runtime setup`
writes on Windows. The job shares the WSL2 VM network, which is enough for live tools in free mode. Host mode has no
nftables guard, pinned hosts, byte budget or callback; it is not a scoped network and hardened modes refuse it.

Scoped and per-engagement networking are refused with an explicit B5 reason: mirrored networking, the nftables egress
guard, pinned hosts and the resolver deny are not implemented or proven for WSL2. `OPENCYBER_PODMAN_SCOPED=1` does
not apply to WSL2. There is no VPN, runtime callback or browser sidecar in B3.

### Uninstall and terminate

There is no `opencyber runtime uninstall` command. To stop the managed distro:

```powershell
wsl.exe --terminate opencyber-runtime
```

To remove it, unregister it explicitly and then remove the `opencyber-runtime.jsonc` entry or file:

```powershell
wsl.exe --unregister opencyber-runtime
```

OpenCyber never unregisters an existing distro by itself, and it never changes the default distro. Remove the image inside the distro with `wsl.exe -d <distro> -u <user> --exec podman rmi <id>` if you no longer need it.

### What was executed

On the development Windows 11 machine (WSL 2.7.14.0), with an operator-installed rootless Podman 5.7.0 inside Ubuntu 26.04:

- the gated real `wsl.exe -d Ubuntu -u nilparra --exec podman info` test passed;
- the gated real `network: "none"` lifecycle passed with a locally built `python:3-slim` test image: container create/start/exec, a running job stopped through `runtime.stop`, an input artifact and an output file transferred over stdin/stdout through `wsl.exe --exec`, and `wsl.exe --terminate`; it was not the published toolbox image;
- the real `network: "host"` free-mode path ran the published toolbox image through the managed distro: `nmap -sT -Pn -p 443 example.com` reported `443/tcp open` and the job returned `network: { "kind": "host", "reservation": 0 }`. A Python socket in the same profile connected to `example.com:443`. This proves live reachability without Docker; it does not prove a scope guard, byte budget or callback;
- the core `status` and `doctor` report with the real WSL2 probes passed every named check and the `memory.swap.max=0` capability probe;
- cancelling a real `wsl.exe ... --exec sleep 60` call killed that process and the distro still answered `podman info` afterwards;
- the gated managed-import test passed: it verified the exported Ubuntu rootfs SHA-256, imported it as a unique `opencyber-test-*` distro, ran `podman info` through it and unregistered it; the user's default distro (`docker-desktop`) was not changed. The existing Ubuntu distro was used for the tests and had rootless Podman installed for them; the lifecycle test terminated it, and it is not the default.
- the fixed rootfs recipe was built locally and imported into WSL2: the `opencyber` user had UID 1000, `libpam-systemd` and `dbus-user-session` started the systemd user manager, linger reported `Linger=yes`, `podman info` reported `cgroupManager: systemd`, a small busybox image was pulled through `XDG_RUNTIME_DIR`/`DBUS_SESSION_BUS_ADDRESS`, and `ForkCyberRuntimeInstall.install` wrote the configuration. The image signature was injected for this laboratory run.

Not executed or not proven:

- the published rootfs and its cosign blob bundle, and a real `opencyber-toolbox` pull and keyless signature from GHCR; the local fix run used a locally built rootfs, a stub cosign and a busybox image;
- scoped and per-engagement networking (B5);
- a Windows machine without WSL2, enterprise policy blocks, or a published end-to-end installer on a fresh machine.

The locally built test image and its build context were removed after the run; the operator-approved Podman installation in the existing Ubuntu distro remains.

Unit fixtures are not a capability claim. They prove the fixed prefix, config bindings, refusals, import ordering, cleanup, status computation and the shared lifecycle through a fake Podman. The list above is the real-WSL2 evidence.

## macOS Lima

Phase B4 runs the same signed Podman toolbox inside an operator-started Lima VM on macOS. It does not use Docker Desktop, does not run `sudo` on the host, does not mount the project directory or `$HOME`, and does not change any other Lima instance. The process boundary is `limactl`; the container engine inside the VM is the same rootless Podman used by B2 and B3.

This section documents a design that was exercised with injected probes on Windows. It has not been run on a macOS host; see [What was executed](#what-was-executed-1).

### Prerequisites

- macOS with hardware virtualization and Lima installed (`brew install lima`), with `limactl` on `PATH`;
- a reviewed Lima template supplied by the operator;
- a digest-pinned, cosign-signed toolbox image. Publish and prefer a native arm64 image for Apple silicon; x86-only tools run under Lima's emulation and are documented as slower;
- network access for the guest's first provisioning and for the image pull. Lima's default instance name `default` is refused; OpenCyber always manages a dedicated VM name.

### Template contract

The template is code the operator reviews and pins. OpenCyber refuses it before `limactl create` unless it satisfies the mount contract:

- an explicit top-level `mounts: []`. A missing `mounts`, a block list, an inline non-empty list, a quoted key, a second YAML document or a duplicate key is refused. Passing `--mount-none` as well means the guest cannot see the host home or the assessed project even if Lima's defaults change;
- a Linux guest in which rootless Podman is installed, configured for the template's default user, and available on that user's login `PATH`. The guest must satisfy the same B2 readiness checks: `newuidmap`/`newgidmap`, subuid/subgid coverage, cgroup v2 delegation, netavark, aardvark-dns, pasta or slirp4netns, and seccomp;
- no host folders, no project mount, no `$HOME` mount and no reliance on files outside the guest;
- the template may provision packages on first boot. OpenCyber does not run `apt-get`, create a user, or modify the guest afterwards.

The operator supplies the template's SHA-256. A detached keyless cosign signature and certificate are optional and are verified with the same workflow identity and issuer as the image; without them the digest proves integrity but not who published the template.

### Install and update

```bash
opencyber runtime install \
  --backend lima \
  --image ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<64 hex characters> \
  --lima-vm opencyber-runtime \
  --lima-template ./opencyber-lima.yaml \
  --lima-template-sha256 <64 hex characters>
```

Add `--lima-template-signature <file> --lima-template-certificate <file>` to verify a detached cosign signature over the template.

The installer:

1. refuses a host other than macOS and validates the VM name, template path and 64-hex digest;
2. reads the template and refuses any content that does not declare `mounts: []`; then checks its SHA-256 and, when supplied, the detached signature;
3. refuses an existing VM with no matching managed configuration; a matching managed VM is reused for image updates and repairs;
4. runs `limactl create --name <vm> --mount-none <template>` and then `limactl start <vm>`. The first boot downloads the guest image and runs provisioning, so it can take several minutes;
5. runs `podman info` through the VM and refuses rootful Podman or an unusable guest;
6. verifies the image signature, pulls the digest-pinned image through Lima Podman, checks the recorded digest, and writes the configuration atomically.

If a later step fails after this call created the VM, the installer runs `limactl delete --force <vm>` and says so in the error. It never deletes or stops a VM it did not create in that call. When a managed configuration for the same VM already exists, `install` updates or repairs the image without the template and without creating the VM again; the template flags are optional and are verified if supplied.

### Command boundary

Every Podman call uses one prefix function:

```text
limactl --tty=false shell --workdir / <vm> -- podman <args>
```

The VM name, template path and image come only from the operator configuration. Job argv is passed as separate host argv elements and is never joined by OpenCyber. `limactl shell` has no exec verb: it runs the guest login shell and applies its own shell escaping to every COMMAND argument, so the evaluated guest command preserves the argument boundaries; `--tty=false` keeps the CLI non-interactive, `--workdir /` makes the guest working directory deterministic, and `--` separates the instance from the command. Unlike WSL's `--exec`, this depends on Lima's quoting, and guest profile files can print to stdout; a guest that pollutes command output is reported as unreadable rather than trusted.

The adapter reuses the B2 Podman `createArgs`, image argument, readiness checks, labels, admission lock, budgets, evidence kinds, timeout and cleanup. Its label is `Lima Podman` and its provenance is `lima-podman-exec-v1`.

Cancellation kills the `limactl` process for that call. It does not stop, delete or restart the VM. Idle `shutdown` runs `limactl stop <vm>` only; it never runs `limactl delete` and never names another instance.

### Status and doctor

`status` and `doctor` report:

- `limactl` availability and the parsed `limactl --version`;
- whether the configured VM is present and its `list` state;
- `podman info` rootless readiness with the B2 checks: rootless, subuid/subgid, `newuidmap`, cgroup v2, controllers, delegation, netavark, aardvark-dns, pasta/slirp4netns and seccomp;
- the recorded image ID, image digest and cosign signature;
- for scoped and per-engagement configurations, the explicit B5 refusal.

Status starts a stopped managed VM to read `podman info` and lists that local effect; it never creates the VM, starts a container, pulls an image or imports anything. Doctor may also run the one disclosed B2 capability probe through Lima Podman (`--network none`, read-only, no-new-privileges, `memory.swap.max=0`) and lists it as a Lima Podman local effect. Both print a human-readable report or `--json`, and doctor exits 1 when a hard check fails.

### Network

`network: "none"` is supported. Scoped and per-engagement networking are refused with an explicit B5 reason: the nftables egress guard, pinned hosts, resolver deny and per-engagement network are not implemented or proven for Lima. `OPENCYBER_PODMAN_SCOPED=1` does not apply to Lima. There is no VPN, runtime callback or browser sidecar in B4.

### Stop and remove

```bash
limactl stop opencyber-runtime
```

This is also what idle shutdown runs. To remove the VM explicitly:

```bash
limactl delete --force opencyber-runtime
rm "$(opencyber runtime status --json | jq -r .path)"
```

OpenCyber never deletes a managed or unmanaged VM outside a failed install that created it. Remove the image inside the VM with `limactl shell <vm> -- podman rmi <id>` if you no longer need it.

### What was executed

No macOS host, Lima installation or `limactl` exists on this Windows development machine. No real Lima VM was created, started, stopped or deleted during this change, and no macOS capability is claimed.

The executed evidence is unit-level and uses injected control and Podman probes:

- the exact `limactl` argv for shell, create, start, stop, delete, list and version;
- the template contract: `mounts: []` accepted, and missing, block, inline, duplicate, quoted and multi-document forms refused;
- configuration defaults, the `default` VM refusal, the misplaced `lima` binding and the report fields;
- installer refusals for a non-macOS host, missing template, missing or wrong digest, unverified signature, unmanaged existing VM and host-mounting template, all before create;
- create, start, Podman proof, pull, inspect and atomic write ordering;
- cleanup deleting only a VM created by the failing call, and never deleting a reused VM;
- idle shutdown issuing `limactl stop` and never `limactl delete`;
- the shared B2 admission, evidence, cancellation and cleanup lifecycle through a fake Lima Podman.

The gated tests run only on macOS:

- `OPENCYBER_TEST_LIMA_VM=<name>` runs real `podman info` through `limactl` and a cancellation check;
- adding `OPENCYBER_TEST_KALI_IMAGE=<id>` runs a real `network: "none"` lifecycle with input and output artifacts;
- `OPENCYBER_TEST_LIMA_TEMPLATE=<file>` creates a unique test VM from the template, proves `podman info` and deletes it.

The B4 acceptance (`Same tests; no admin required`) remains gated until that macOS run exists with a reviewed template and the published signed toolbox.

## Remote SSH host

Phase B6 adds an opt-in remote backend. It runs the same B2 Podman lifecycle and the same B1 signed image installer on an operator-managed Linux host over SSH. It does not use Docker Desktop and it does not create or manage a remote VM. The host, user, port and trust files are operator configuration; the model, a job and the assessed project never supply them.

This is a tier 3 execution boundary in the plan's sense: a place to run fuzzing bursts or reach cloud-only targets away from the workstation. It is not a microVM. It shares the remote Linux kernel, and the remote account, SSH server and Podman installation are the operator's responsibility. Do not run hostile binaries, malware, kernel exploits or untrusted artifacts on it, and do not treat a successful remote job as evidence that hostile-artifact isolation exists. Firecracker, Kata, gVisor and any other microVM tier are not implemented in this change.

### Prerequisites

- a local OpenSSH client on macOS, Linux or Windows (`ssh -V`);
- a dedicated Linux host reachable over SSH with a host key the operator has verified;
- rootless Podman on that host that satisfies the B2 readiness checks in [rootless Podman](#rootless-podman): `uidmap`, subuid/subgid coverage, cgroup v2 delegation, netavark, aardvark-dns, pasta or slirp4netns, and seccomp;
- a digest-pinned, cosign-signed toolbox image. The pull happens on the remote host, so that host needs registry access;
- an SSH identity, or an agent available to the local `ssh` process, and a known-hosts entry for the host. OpenCyber never turns host-key checking off.

Use a dedicated host or a dedicated account. If an operator nevertheless runs an untrusted artifact, the host must be dedicated to that purpose; even then this backend is not a microVM and does not provide hostile-artifact isolation. The remote host's other tenants, containers and data are outside OpenCyber's boundary, and this backend does not inventory or isolate them.

### Install and update

```bash
opencyber runtime install \
  --backend remote \
  --image ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<64 hex characters> \
  --remote-host lab.example.test \
  --remote-user opencyber \
  --remote-port 2222 \
  --remote-identity /home/operator/.ssh/id_ed25519 \
  --remote-known-hosts /home/operator/.ssh/known_hosts
```

`--remote-port`, `--remote-identity` and `--remote-known-hosts` are optional; the port defaults to SSH's own default, and the identity and known-hosts paths default to the local user's SSH configuration. When supplied, both files must exist and be absolute. The user must not be root.

The installer:

1. validates the reference, host, user, port and absolute trust paths before any process;
2. proves the local `ssh -V` client;
3. runs `ssh ... podman info --format json` on the remote host and refuses a rootful Podman or an unreachable host;
4. verifies the cosign keyless signature for the workflow identity and issuer;
5. pulls the digest-pinned image through the remote Podman;
6. inspects it through the remote Podman, checks the recorded reference and digest, and records the remote image ID;
7. writes `opencyber-runtime.jsonc` atomically with mode 0600 and the operator's remote settings.

A missing SSH client, a host-key rejection, a failed remote `podman info`, a rootful Podman, a failed signature, a failed pull or an inspection mismatch aborts before the write. The previous configuration is preserved. A configured remote backend never falls back to local Docker.

A managed installation for the same host, user and trust files can repair or update its image without repeating the host flags; `install` still proves the SSH connection and the remote rootless Podman before the unchanged-image check. Changing any remote setting is a different installation and requires the flags again.

### SSH trust and command boundary

Every remote Podman call uses one fixed argv prefix:

```text
ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes \
  [-o UserKnownHostsFile=<absolute path>] [-i <absolute identity>] [-p <port>] \
  <user>@<host> podman <quoted args...>
```

`-T` disables pseudo-terminal allocation, `BatchMode=yes` disables interactive password and passphrase prompts, and `StrictHostKeyChecking=yes` refuses an unknown host key. There is no `StrictHostKeyChecking=no`, no `UserKnownHostsFile=/dev/null`, no agent forwarding (`-A`) and no other host-key bypass. Host and user are validated against a narrow character set, the port is an integer from 1 to 65535, and identity and known-hosts paths must be absolute and free of NUL and line breaks.

SSH joins its remaining arguments with spaces and the remote login shell evaluates the result. OpenCyber therefore sends one command element and applies POSIX single-quote quoting to every Podman argument:

```text
podman 'exec' '-i' 'env' 'true'
```

A single quote in an argument becomes the four-character sequence `'\''` inside the quoted token, so it cannot close the token. Semicolons, backticks, `$()`, braces, newlines, leading dashes and empty strings stay data. The fixed `podman` executable is the only unquoted word. Unit tests assert the exact argv and the exact quoted command for these cases; a remote shell has no model- or job-supplied argv to interpret.

The adapter reuses the B2 Podman `createArgs`, image argument, readiness checks, labels, admission lock, budgets, evidence kinds, timeout and cleanup. Its label is `Remote Podman` and its provenance is `remote-podman-ssh-v1`. Container names, labels, resource caps and cleanup remain the same as local Podman.

Cancellation kills the local `ssh` process for that call. The remote container may outlive the client until the engine's cleanup removes it; the remote host is not modified outside containers, images and the network objects this backend owns. Idle `shutdown` is a no-op: OpenCyber does not stop or restart a remote VM, Podman service or SSH daemon.

### Network, callbacks and scope

`network: "none"` is the only supported mode. The installer refuses `--network <name>` for `--backend remote`, and the engine refuses scoped and per-engagement networking before the admission lock, the budget reservation or any container, because there is no proven remote nftables guard, pinned-host path, resolver deny or per-engagement network. Runtime callbacks are also unavailable: a callback requires the per-engagement network, which this backend refuses. The refusal is explicit in status, doctor and the job error.

The remote backend is not selected automatically. There is one admission per owner and profile, no scoped or burst networking, and no remote VM lifecycle. An operator who needs those must wait for a planned remote network path or use the Docker backend where the per-engagement network is proven.

### Status and doctor

`status` and `doctor` report:

- local `ssh -V` availability and the parsed OpenSSH client version;
- the configured host, user and port;
- remote `podman info` rootless readiness with the B2 checks: local service, rootless, subuid/subgid, `newuidmap`, cgroup v2, controllers, delegation, netavark, aardvark-dns, pasta/slirp4netns and seccomp;
- the recorded image ID, image digest and cosign signature;
- for scoped configurations, the explicit remote refusal and a warning that the backend is not a microVM.

Status never starts a container, pulls an image or changes the remote host. Doctor may run the one disclosed B2 capability probe through remote Podman (`--network none`, read-only, no-new-privileges, `memory.swap.max=0`) and lists it as a remote Podman local effect. Both commands print a human-readable report or `--json`, and doctor exits 1 when a hard check fails.

### What was executed

The remote backend was exercised with injected SSH and Podman probes only. The evidence covers the exact SSH argv, single-quote quoting and injection resistance, configuration bindings, status and doctor computation, installer refusals and ordering, the shared lifecycle through a fake Podman, and the network and callback refusals. No real remote host was contacted during this change.

The gated tests run only when the operator provides a host:

- `OPENCYBER_TEST_REMOTE_HOST=<host>` with optional `OPENCYBER_TEST_REMOTE_USER` (default `opencyber`), `OPENCYBER_TEST_REMOTE_PORT`, `OPENCYBER_TEST_REMOTE_IDENTITY` and `OPENCYBER_TEST_REMOTE_KNOWN_HOSTS` runs a real `ssh ... podman info` and requires rootless Podman;
- adding `OPENCYBER_TEST_KALI_IMAGE=<id>` runs a real `network: "none"` lifecycle with input and output artifacts on that host.

The real remote run and the microVM tier remain gated and are not claimed by this change.

## Daemonless CI

`.github/workflows/fork-runtime-podman.yml` is a standalone lane. It installs rootless Podman, uidmap, passt, netavark, aardvark-dns and nftables; configures subuid/subgid and systemd cgroup delegation; verifies `podman info` (rootless, cgroup v2, cpu/memory/pids, netavark, DNS, pasta, seccomp); builds `fork-kali` with `podman build`; normalizes the image ID; attempts the rootless nftables guard spike; and runs the runtime, Kali, network and services suites with `OPENCYBER_TEST_RUNTIME=podman`. It then stops and masks Docker and re-runs the Podman conformance and doctor checks. If cgroup delegation is unavailable the readiness check fails loudly; it does not silently skip the limit tests. If the scoped spike fails, scoped tests are skipped explicitly, the workflow records `Scoped networking proven: false`, and the refusal gate remains active.

The workflow has not been executed on the development machine. It is the proof required for the Podman claims in this document; a local Windows run proves the injected probes and the refusal, not real Podman behavior.

## Signature identity

The publish workflow signs keylessly with:

- issuer: `https://token.actions.githubusercontent.com`
- identity: `https://github.com/nilparra-dev/opencyber/.github/workflows/fork-runtime.yml@refs/heads/custom`

A signature from another workflow, repository, branch or issuer is rejected. Verification requires cosign and, for keyless verification, the transparency-log lookup it performs.

## Precedence and legacy installations

The loader uses this order:

1. A valid `opencyber-runtime.jsonc` is the managed configuration.
2. If `opencyber-runtime.jsonc` is missing, a valid `opencyber-kali.jsonc` is mapped to the Docker backend as a legacy configuration. It has no digest and no signature record, and the report marks it as unmanaged.
3. If neither is usable, the runtime is disabled or invalid and the report names the file and the schema issues.

An unreadable, disabled or invalid `opencyber-runtime.jsonc` does not silently fall back to `opencyber-kali.jsonc`. A broken managed configuration is reported instead of quietly running the unmanaged path.

Legacy files keep working. Their digest and source fields are ignored, so a hand-edited legacy file cannot claim a verified digest. To adopt the managed path, run `opencyber runtime install`; the legacy file stays on disk as a fallback.

## Publishing, signing and verification

`.github/workflows/fork-runtime.yml` has three jobs:

- `build` runs on pull requests and non-PR pushes: it builds `linux/amd64` locally with buildx, loads it, and runs the Kali, runtime, network and services labs with `OPENCYBER_TEST_KALI_IMAGE` set to the built image ID. With `OPENCYBER_TEST_FUZZ=1`, it also runs the fuzz image lab: version and template checks, Schemathesis against a loopback OpenAPI fixture, and Nuclei against a loopback marker. It does not push.
- `publish` runs on non-PR pushes to `custom` and on manual dispatch from `custom`. Its permissions are `contents: read`, `packages: write`, `id-token: write` and `attestations: write`. It logs in to GHCR with `GITHUB_TOKEN`, builds `linux/amd64,linux/arm64` with SBOM and `provenance: mode=max`, pushes immutable SHA and `latest` tags, signs the pushed digest with cosign keyless, verifies it with the identity and issuer above, and writes the digest to the job summary and an artifact.
- `verify` runs after publish with read-only permissions. It pulls the published digest, checks `RepoDigests`, re-runs the Kali, runtime and fuzz labs against the published image, and runs `cosign verify` again.

Pull-request jobs never receive package-write or OIDC permissions. The workflows pin action commits and set `persist-credentials: false` on checkout.

Image version 9 contains the A3 fuzz tools: Schemathesis 3.39.16 in the venv, and Nuclei 3.11.1, `ffuf` 2.3.0 and `katana` 1.8.0 from Kali apt. The image also carries the curated `/opt/opencyber/nuclei-templates` set and `/opt/opencyber/fuzz-versions.txt`. See [fuzz](fuzz.md).

The image is published as `ghcr.io/<owner>/opencyber-toolbox`. The `9` tag is a convenience label; jobs use the recorded digest, never a tag.

## Rollback

Keep the previous reference and digest in the release notes or the `opencyber-runtime-reference` workflow artifact. To roll back, install that digest again:

```bash
opencyber runtime install \
  --image ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<previous digest>
```

The installer pulls that digest, records its local image ID and replaces the configuration atomically. The previous image remains in the engine's storage until the operator removes it.

## Limitations

- B1-B6 implement Docker, Linux rootless Podman, Windows WSL2 Podman, macOS Lima Podman and the opt-in remote SSH Podman backend, plus the Docker per-engagement network, runtime SSRF callback and browser CDP attach path. A managed Chromium sidecar image, a microVM/Firecracker/Kata tier and remote scoped networking are not implemented. The remote backend is not a hostile-artifact isolation boundary.
- The signed multi-arch publish workflow and the Podman workflow were written and reviewed but have not been executed on this machine. There is no host Docker daemon and no cosign, and no registry access for the signed toolbox. Podman exists only inside the Ubuntu WSL2 distro used for the B3 evidence; the B5 engagement/callback lab ran against a local Docker build of image 8, not `opencyber-toolbox`. Image 9 with the A3 fuzz tools was not built, signed, published or pulled from GHCR during this change.
- The `.github/workflows/fork-runtime-rootfs.yml` build and publish jobs were not executed on this machine; the workflow builds the rootfs with Docker on a hosted Linux runner. A locally built rootfs with the same recipe was imported and exercised on Windows WSL2, as listed under [What was executed](#what-was-executed). The published signed rootfs, the real toolbox pull and its keyless signature remain gated. The CLI verifies the rootfs SHA-256 from the published manifest; the cosign bundle over the rootfs is published for audit but is not verified by the current CLI.
- The explicit WSL2 installer still requires a rootfs tarball that already contains rootless Podman, `libpam-systemd`, `dbus-user-session` and the requested user with UID 1000. It never runs `apt-get`, creates a user, or bootstraps a distro. A missing or invalid digest or detached signature is refused before import. The published rootfs is built by the fork workflow, not by the installer. The legacy Docker configuration is migrated by running `opencyber runtime setup`; it is not edited in place.
- WSL2 scoped and per-engagement networking are refused. Mirrored networking, the nftables egress guard, pinned hosts and the resolver deny are unproven; `OPENCYBER_PODMAN_SCOPED` does not apply to WSL2. Host networking is supported for free mode and is the setup default; it has no scope guard, byte budget or callback.
- The Lima backend was not run on macOS. There is no macOS host, `limactl` or Lima template here, so no VM was created or started and no macOS capability is claimed. Its installer requires an operator-reviewed template that declares `mounts: []` and already provides rootless Podman; this change publishes neither a template nor a signed template artifact. Lima scoped and per-engagement networking are refused for the same reasons as WSL2.
- The B5 engagement network and callback sidecar ran against real Docker on this machine. Podman, WSL2 and Lima per-engagement networking, targets behind WSL2/Lima/VPN, external relays, a real Chromium sidecar/CDP attach and XSS/SSRF behind those networks were not executed and remain gated. `cyber_web_test` SSRF still uses its host listener.
- The B6 remote backend was not run against a real SSH host. Its injected tests prove quoting and injection resistance, not a working remote host or a real remote lifecycle.
- Unit tests inject the Docker, Podman, WSL2, Lima, remote SSH and cosign executors. They prove the refusals, bindings, flag translation, image-ID normalization, template mount validation, remote quoting and injection resistance, atomicity, status computation and the shared lifecycle through fake WSL2, Lima and remote Podman backends, not a real registry pull, signature, published rootfs, macOS VM, remote host or template install.
- The Podman acceptance proof is `.github/workflows/fork-runtime-podman.yml`. Rootless scoped networking is unproven until its spike passes; by default the runtime refuses `kind: "scoped"` on Podman and `network: "none"` remains available. There is no scoped parity or byte-budget claim without that proof.
- A legacy configuration runs but is unmanaged: no digest binding, no signature verification and no managed provenance fields. It is Docker-only.
- `cyber_container`'s `pull` action and `packages/core/src/fork-cyber/image-pull.ts` still use the host Docker CLI. They are not routed through the Podman adapter, so a Podman-only installation cannot use that action. The signed installer is the supported image path.
- The model cannot change the image, backend, signature or runtime flags. Only the operator's CLI and configuration do.
