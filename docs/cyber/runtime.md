# Signed assessment runtime

Phase B1 of [coverage and runtime](coverage-runtime.md) makes the toolbox image operator-managed. The operator installs one digest-pinned image; OpenCyber verifies its cosign keyless signature, pulls it by digest, records the local image ID and uses that ID for every job. The model never chooses the image, the signature, the backend or runtime flags.

Phase B2 adds a Linux rootless Podman backend beside the existing Docker one. Docker stays the default for legacy installations and for installations that do not select a backend. Phase B3 adds a Windows WSL2 backend that runs the same signed Podman toolbox inside a managed distro, without Docker Desktop. Lima (B4), the browser sidecar and remote or microVM runners (B5/B6) are later phases.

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

`doctor` exits 1 when a hard check fails. `status` exits 0 and leaves the exit code alone. The checks cover the configuration file, managed versus legacy mode, the configured engine, the recorded image ID, the digest binding, the cosign signature, the scoped network and, on Podman, rootless readiness. Repair hints name the next operator action without exposing the assessed project's data. JSON output includes `backend`, `engine` and the Podman `checks`.

A configured Podman that is missing is a hard error. The loader never falls back to Docker, and the legacy `opencyber-kali.jsonc` file remains Docker-only.

`update` is a thin reinstall of a different digest-pinned reference:

```bash
opencyber runtime update \
  --image ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<64 hex characters>
```

There is no registry tag resolver. To move to a new build, read its published digest and pass that digest.

## Configuration

The managed file is `opencyber-runtime.jsonc` in the service's operator configuration directory (`Global.config`, or the isolated profile's configuration directory). It is not read from the assessed project. `backend` is required and is `"docker"`, `"podman"` or `"wsl"`. The `wsl` object is only valid with `"backend": "wsl"`; it defaults to `{"distro":"opencyber-runtime","user":"opencyber"}`, and the user must not be root.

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
  "network": { "kind": "none" }
}
```

The resource fields and the `network` union are the same bounded fields used by the Kali manager. The loader rejects:

- a reference that is not `registry-host/repository@sha256:<64 hex>`;
- `signature.image_id` different from `image.id`;
- `signature.digest` different from `image.digest`;
- a signature issuer or identity other than the workflow values below; and
- a reference whose digest differs from `image.digest`;
- a `wsl` object with `backend` other than `"wsl"`, or a root `wsl.user`.

Execution uses `image.id`. The digest and reference are copied into the execution provenance as `image_digest` and `image_source`.

## Backends and images

| Backend | Selection | Requirements |
| --- | --- | --- |
| Docker | `"backend": "docker"`, or a legacy `opencyber-kali.jsonc` | A Docker CLI and daemon with Linux containers |
| Rootless Podman | `"backend": "podman"` | Linux, user namespaces, `uidmap`, subuid/subgid, cgroup v2, netavark and pasta or slirp4netns |
| WSL2 Podman | `"backend": "wsl"` | Windows with WSL2, an imported managed rootfs that already contains rootless Podman and the requested user |

The installer and the runtime use the same engine. `opencyber runtime install --backend podman` checks that Podman answers before cosign or a pull. A missing Podman is reported as `Podman is unavailable` with a doctor repair; it never becomes a Docker installation. Idempotence also requires the same backend, so changing `--backend` deliberately reinstalls.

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

Status starts the managed distro to read `podman info` but never starts a container; the report lists that local effect. Doctor may run the same one disclosed B2 capability probe through WSL2 Podman (`--network none`, read-only, no-new-privileges, `memory.swap.max=0`) and lists it as a WSL2 Podman local effect. Doctor never imports or pulls.

### Network

`network: "none"` is supported. Scoped networking is refused with an explicit B5 reason: mirrored networking, the nftables egress guard, pinned hosts and the resolver deny are not implemented or proven for WSL2. `OPENCYBER_PODMAN_SCOPED=1` does not apply to WSL2. There is no VPN or browser sidecar in B3.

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
- the core `status` and `doctor` report with the real WSL2 probes passed every named check and the `memory.swap.max=0` capability probe;
- cancelling a real `wsl.exe ... --exec sleep 60` call killed that process and the distro still answered `podman info` afterwards;
- the gated managed-import test passed: it verified the exported Ubuntu rootfs SHA-256, imported it as a unique `opencyber-test-*` distro, ran `podman info` through it and unregistered it; the user's default distro (`docker-desktop`) was not changed. The existing Ubuntu distro was used for the tests and had rootless Podman installed for them; the lifecycle test terminated it, and it is not the default.

Not executed or not proven:

- a signed rootfs tarball and its detached cosign signature (no such artifact exists in this change);
- a real `opencyber-toolbox` pull and signature from GHCR (no registry access or cosign here);
- scoped networking (B5);
- a Windows machine without WSL2, enterprise policy blocks, or a published end-to-end installer on a fresh machine.

The locally built test image and its build context were removed after the run; the operator-approved Podman installation in the existing Ubuntu distro remains.

Unit fixtures are not a capability claim. They prove the fixed prefix, config bindings, refusals, import ordering, cleanup, status computation and the shared lifecycle through a fake Podman. The list above is the real-WSL2 evidence.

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

- `build` runs on pull requests and non-PR pushes: it builds `linux/amd64` locally with buildx, loads it, and runs the Kali, runtime, network and services labs with `OPENCYBER_TEST_KALI_IMAGE` set to the built image ID. It does not push.
- `publish` runs on non-PR pushes to `custom` and on manual dispatch from `custom`. Its permissions are `contents: read`, `packages: write`, `id-token: write` and `attestations: write`. It logs in to GHCR with `GITHUB_TOKEN`, builds `linux/amd64,linux/arm64` with SBOM and `provenance: mode=max`, pushes immutable SHA and `latest` tags, signs the pushed digest with cosign keyless, verifies it with the identity and issuer above, and writes the digest to the job summary and an artifact.
- `verify` runs after publish with read-only permissions. It pulls the published digest, checks `RepoDigests`, re-runs the Kali and runtime labs against the published image, and runs `cosign verify` again.

Pull-request jobs never receive package-write or OIDC permissions. The workflows pin action commits and set `persist-credentials: false` on checkout.

The image is published as `ghcr.io/<owner>/opencyber-toolbox`. The `8` tag is a convenience label; jobs use the recorded digest, never a tag.

## Rollback

Keep the previous reference and digest in the release notes or the `opencyber-runtime-reference` workflow artifact. To roll back, install that digest again:

```bash
opencyber runtime install \
  --image ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<previous digest>
```

The installer pulls that digest, records its local image ID and replaces the configuration atomically. The previous image remains in the engine's storage until the operator removes it.

## Limitations

- B1-B3 implement Docker, Linux rootless Podman and Windows WSL2 Podman. Lima (B4), the browser sidecar and per-engagement network namespaces (B5), and microVM or remote runners (B6) are not implemented.
- The signed multi-arch publish workflow and the Podman workflow were written and reviewed but have not been executed on this machine. There is no host Docker daemon and no cosign, and no registry access for the signed toolbox. Podman exists only inside the Ubuntu WSL2 distro used for the B3 evidence; the tool used for the real lifecycle was a local `python:3-slim` test image, not `opencyber-toolbox`. The toolbox image was not built, signed, published or pulled from GHCR during this change.
- The WSL2 installer requires a rootfs tarball that already contains rootless Podman and the requested user. It never runs `apt-get`, creates a user, or bootstraps a distro, and this change does not publish a signed rootfs artifact. A missing or invalid digest or detached signature is refused before import.
- WSL2 scoped networking is refused. Mirrored networking, the nftables egress guard, pinned hosts and the resolver deny are B5 work; `OPENCYBER_PODMAN_SCOPED` does not apply to WSL2.
- Unit tests inject the Docker, Podman, WSL2 and cosign executors. They prove the refusals, bindings, flag translation, image-ID normalization, atomicity, status computation and the shared lifecycle through a fake WSL2 Podman, not a real registry pull, signature or published-rootfs install.
- The Podman acceptance proof is `.github/workflows/fork-runtime-podman.yml`. Rootless scoped networking is unproven until its spike passes; by default the runtime refuses `kind: "scoped"` on Podman and `network: "none"` remains available. There is no scoped parity or byte-budget claim without that proof.
- A legacy configuration runs but is unmanaged: no digest binding, no signature verification and no managed provenance fields. It is Docker-only.
- `cyber_container`'s `pull` action and `packages/core/src/fork-cyber/image-pull.ts` still use the host Docker CLI. They are not routed through the Podman adapter, so a Podman-only installation cannot use that action. The signed installer is the supported image path.
- The model cannot change the image, backend, signature or runtime flags. Only the operator's CLI and configuration do.
