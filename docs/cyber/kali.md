# Kali jobs

The `kali_run` and `kali_environment` tools are retired in Phase 3; no current native tool requires Kali, Docker, Podman or WSL. Historical Kali executions, captures and evidence remain readable through `evidence` and `cyber_report`. The mechanism record below is historical.

Phase 4 adds optional `kali_run` and `kali_environment` tools. Docker, Linux rootless Podman, Windows WSL2 Podman or macOS Lima Podman runs the job; the model supplies command arguments and artifact references. The Core plugin captures stdout, stderr, selected files, package inventory, image ID, engagement scope and runtime configuration in the phase 2 evidence database.

The implementation uses a fresh container per job, associated with the top-level engagement and data profile. The engine's unique container name admits one job per engagement across processes. Separate engagements can run concurrently. Files move between jobs through explicit artifact inputs and outputs. This replaces the roadmap's proposed persistent workspace: temporary state and background processes cannot silently carry into the next job.

## Runtime interface

Phase B0 of [coverage and runtime](coverage-runtime.md) puts the container commands behind a backend seam in `packages/core/src/fork-cyber/runtime.ts`. `kali.ts` keeps the public API (`Config`, `Run`, `limits`, `INPUT_LIMIT`, `manager`, `command`, `excerpt`, `diagnose`). Phase B2 extracts the shared lifecycle into `runtime/engine.ts` and adds `runtime/docker.ts` and `runtime/podman.ts` adapters. Phase B3 adds `runtime/wsl.ts`, which runs the same Podman argv and lifecycle through `wsl.exe --exec` inside a managed distro. Phase B4 adds `runtime/lima.ts`, which runs the same Podman argv and lifecycle through `limactl shell` inside a managed Lima VM. Phase B6 adds `runtime/remote.ts`, which runs the same Podman argv and lifecycle through one fixed SSH boundary on an operator-managed host; it is not a microVM and does not isolate hostile artifacts. Container names, labels, the admission lock, scoped-network policy, budgets, evidence kinds, caps, timeouts and cleanup are shared. Docker's argv is unchanged.

Phase B1 adds the managed configuration in [runtime](runtime.md). `opencyber-runtime.jsonc` records the signed registry digest, the local image ID and the cosign keyless signature; the manager receives the local image ID and copies the digest and reference into execution provenance. An installation with only `opencyber-kali.jsonc` still works as a legacy, unmanaged configuration.

`runtime/fake.ts` is an in-memory backend for tests and future adapters. It never spawns a process and needs no Docker. It mirrors the manager contract: idempotent `ensure`, per-owner single-job admission, stdout/stderr and declared-file evidence, `stop` scoped to one owner, and idle `shutdown`. Select it explicitly with `ForkCyberKali.manager(store, profile, config, { backend: "fake" })`; it is never the default. A fake result proves the interface and manager-level behavior, not container isolation, cgroups or network enforcement, which still require the real-container suite. Contract checks live in `packages/core/test/plugin/fork-cyber-runtime.test.ts`; its real-engine half follows the same `OPENCYBER_TEST_KALI_IMAGE` opt-in.

## Install and enable

Use Docker with Linux containers, Linux rootless Podman or Windows WSL2 Podman, and a CLI accessible to the OpenCyber service. The operator installs the signed image with the runtime command; there is no image-ID edit:

```bash
opencyber runtime install \
  --image ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<64 hex characters>
opencyber runtime install \
  --image ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<64 hex characters> \
  --backend podman
opencyber runtime install \
  --image ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<64 hex characters> \
  --backend wsl \
  --wsl-distro opencyber-runtime \
  --wsl-user opencyber \
  --wsl-rootfs <rootfs.tar.gz> \
  --wsl-sha256 <64 hex characters>
opencyber runtime doctor
```

On macOS, install the managed Lima backend with a reviewed mount-free template:

```bash
opencyber runtime install \
  --image <registry/repository@sha256:...> \
  --backend lima \
  --lima-template <template.yaml> \
  --lima-template-sha256 <64 hex characters>
opencyber runtime doctor
```

Docker remains the default when `--backend` is omitted. The managed `opencyber-runtime.jsonc` records the backend; a configured Podman that is missing is an error, never a Docker fallback. `--backend wsl` imports a managed distro from an operator-supplied rootfs that already contains rootless Podman and the requested user; see [Windows WSL2](runtime.md#windows-wsl2). `--backend lima` creates a managed VM from an operator-reviewed template that declares `mounts: []` and already contains rootless Podman; see [macOS Lima](runtime.md#macos-lima). `--backend remote --remote-host <host> --remote-user <user>` installs and runs the image on an operator-managed SSH host; see [Remote SSH host](runtime.md#remote-ssh-host). Only `network: "none"` is available there, and the remote runner is not a hostile-artifact boundary. Rootless Podman must satisfy the uidmap, subuid/subgid, cgroup v2, netavark, aardvark-dns, pasta/slirp4netns and seccomp checks in [signed runtime](runtime.md); `doctor` reports each one by name.

See [signed runtime](runtime.md) for the signature identity, configuration format, rollback and limitations. For development or a laboratory build, the multi-stage recipe still builds locally:

```sh
docker build --tag opencyber-kali:9 fork-kali
docker image inspect opencyber-kali:9 --format '{{.Id}}'
```

Version 9 adds pinned analyzers for the typed tools: Semgrep 1.178.0, Checkov 3.3.26 and Schemathesis 3.39.16 in `/opt/opencyber/venv`, built in a separate stage and copied into the final image. Their versions are in `/opt/opencyber/pip-freeze.txt`; the `python3-pefile` and `binwalk` packages come from the Kali repository. Semgrep reads only the curated rules in `fork-kali/rules/semgrep`, which the build validates. The rules are a small reviewed set, not the full public rule registry, so an empty result does not prove that no weakness exists.

Version 9 also installs Nuclei 3.11.1, `ffuf` 2.3.0 and `katana` 1.8.0 from Kali rolling for the retired [`cyber_fuzz`](fuzz.md) tool; they remain in the pinned image for historical reproducibility. The build copies the curated read-only templates to `/opt/opencyber/nuclei-templates`, validates them with `nuclei -validate`, and records the installed versions in `/opt/opencyber/fuzz-versions.txt`. None of these binaries is on the `kali_run` allowlist. The retired `cyber_fuzz` built its own fixed argv; `ffuf` and `katana` are installed for later phases and are not exposed yet.

The Dockerfile pins the official Kali base by digest. Its package repository is rolling, so a rebuild can install newer package versions. The resulting image ID and `/opt/opencyber/packages.txt` identify what actually ran; this is not a claim of bit-for-bit reproducible builds. Keep/export the built image if exact replay matters. The initial selection includes curl, nmap, DNS utilities, sqlmap, Python, jq, ripgrep and OpenSSL. Installed is not the same as allowed: `kali_run` runs only the binaries listed in [Binary allowlist and typed wrappers](#binary-allowlist-and-typed-wrappers). Extend the Dockerfile deliberately; the base image does not contain every Kali tool.

The recipe removes Nmap's packaged file capabilities so it can run under the existing capability-free workload. The [TCP inventory module](services.md) invokes the underlying binary with `--unprivileged`; arbitrary privileged/raw scans remain unavailable.

The installer writes `opencyber-runtime.jsonc` in the service's operator configuration directory, `Global.config`. With the optional profile launcher this is that profile's configuration directory. Neither file is loaded from the assessed project's `.opencode` directory.

Podman may report a bare 64-hex image ID. The runtime normalizes it to `sha256:<64 hex>` at the probe boundary and stores that form in the configuration and evidence. It passes Podman the bare ID for execution; Docker keeps `sha256:<64 hex>`.

A legacy installation keeps its existing `opencyber-kali.jsonc` in the same directory:

```jsonc
{
  "image": "sha256:<64 hex characters from docker image inspect>",
  "network": { "kind": "none" },
  "cpus": 1,
  "memory_mb": 512,
  "work_mb": 128,
  "timeout_ms": 300000,
}
```

Legacy mode still runs, but it is unmanaged: no recorded digest and no signature. The loader reads the managed file first; it falls back to the legacy file only when the managed file is missing. An unreadable, disabled or invalid managed file is reported instead of silently falling back.

An absent or malformed configuration disables Kali execution. Image tags are rejected; execution uses the immutable local image ID. The model cannot supply an image, host mount, Docker socket, privileged flag, device, capability or network override through these tools. Docker is not contacted during normal plugin activation.

Record an explicit engagement with the existing `engagement` tool, then call:

```json
{ "argv": ["jq", "--version"] }
```

Nmap is not on the allowlist. Its TCP scans run through [`cyber_services`](services.md), which builds the Nmap command itself.

To preserve a generated file, copy an input artifact to an output name:

```json
{
  "argv": ["cp", "source.txt", "result.txt"],
  "inputs": [{"name":"source.txt","artifact":"<artifact ID>"}],
  "outputs": ["result.txt"],
  "timeout_ms": 10000
}
```

Set `"callback": true` on a job that uses the Docker per-engagement network to start the fixed runtime SSRF listener. The harness generates `http://opencyber-callback:8080/<token>`, places it in the workload environment as `OPENCODE_CALLBACK_URL` and returns it as `callback.url` with the bounded hit sources in `callback` and a `kali.callback` artifact. The model cannot supply the URL, token, image, network or command. The current allowlist has no network client, so the model-facing `kali_run` path cannot fetch the URL itself; typed tools are expected to build that request. See [network controls](network.md#runtime-ssrf-callback).

`kali_run` returns an execution ID, output evidence ID, stdout/stderr artifact IDs, exit code and declared file artifacts. Each stream also returns `stdout_excerpt` and `stderr_excerpt`: a redacted preview of at most 8,000 characters and a `next_offset`, which is `null` when the stream fits. To read the rest, call `evidence` with the stream's artifact ID and `position` set to `next_offset`. `cyber_services` returns the Nmap XML the same way as `xml_excerpt`. A later job can pass `inputs: [{"name":"source.txt","artifact":"<artifact ID>"}]`. Inputs must belong to the same engagement. Files use simple names directly under `/work`; traversal, absolute paths and symlink exports are rejected. The host never extracts an untrusted archive or mounts an assessment directory.

## Binary allowlist and typed wrappers

`kali_run` accepts a free-form `argv`, so its first element is checked before anything starts. `argv[0]` must be a bare name from this list, which is versioned with the image recipe (`org.opencyber.kali.version`, currently 9):

`base64`, `cat`, `cp`, `cut`, `file`, `grep`, `head`, `jq`, `md5sum`, `sha256sum`, `strings`, `tail`, `tr`, `uniq`, `wc`

The list lives in `packages/core/src/fork-cyber/kali-allowlist.ts`. A test fails when its `IMAGE_VERSION` disagrees with the recipe, and a Docker test checks that every listed name exists in the configured image. The check is part of the same permission decision as the role and risk rules. A refusal is recorded in the decision log with reason `binary_not_allowlisted`, returned as `refused_by_policy`, and made before any Kali container is created. Free mode allows every action, so the allowlist does not apply there; the configured image, container bounds and job limits still do.

Names must be bare. A path such as `/usr/bin/cat` or `/work/cat` is refused. The image's `PATH` resolves names under `/usr/bin`, and `/work` is not on it.

Excluded on purpose:

- Interpreters and shells (`python3`, `sh`, `node`, `env`) run arbitrary code.
- `rg` and `sort` run the program named by `--pre` or `--compress-program`, so an allowed name could run anything.
- `nmap`, `curl`, `dig`, `whois` and `sqlmap` reach targets. Those actions belong to typed tools that record scope and evidence.
- `readelf` runs through `cyber_surface`. `aapt` has no tool yet. `nft` needs `NET_ADMIN`, which job containers do not have.

None of the listed utilities contacts a network. Scoped networking through `kali_run` therefore has no allowlisted binary; network work runs through typed tools.

**Typed wrappers.** A binary outside the list is exposed only as a typed action. The tool validates its own parameters with a schema, builds the argv itself from fixed values, calls the Kali manager directly, and parses the binary's output before it returns anything. The model never supplies the argv. `cyber_services` is the reference implementation. The retired [`cyber_fuzz`](fuzz.md) followed the same rule for Schemathesis and Nuclei: the operator profile and the fixed command determined every argument. It runs Nmap with fixed connect-scan flags (`--unprivileged -sT`) against one in-scope host and at most 32 declared ports, then parses the XML with a restricted parser that rejects entity declarations and checks the report against the requested ports. See [TCP service inventory](services.md).

To expose a new binary, install it in the Dockerfile, add the typed action with positive and negative fixtures, and bump `org.opencyber.kali.version` and `IMAGE_VERSION` in the same change. Add the binary to the allowlist only if it is offline and cannot run other programs.

## Limits and lifecycle

Each workload container runs as UID/GID 1000 with a read-only root filesystem, all capabilities dropped, no-new-privileges, 128 processes, 1,024 open descriptors and no inherited service credentials. The default CPU limit is one core. Memory and swap allowance are both set to 512 MiB, leaving no additional swap allowance. Temporary mounts bound `/work` to 128 MiB, `/tmp` to 32 MiB and shared memory to 16 MiB. Docker logs are disabled; the host captures command streams. These bounds cover job working data, not Docker's image cache or accumulated evidence storage.

The default command timeout is 60 seconds, capped by the operator's configured ceiling, which defaults to five minutes. A request can select at most 15 minutes. GNU timeout bounds the command; the host bounds each Docker CLI operation. The environment's PID 1 also expires after the command budget plus 120 seconds for preparation/export, so host death does not leave it running indefinitely. A stalled daemon can prevent timely cleanup; that is reported as an error.

Each stdout/stderr stream and each output file is capped at 2 MiB. Exceeding a stream limit fails the job, retains its bounded prefix and destroys the container. Up to 16 input and 16 output files are accepted, with a combined input budget of 4 MiB of base64. Requested files are captured after the command exits and before removal. A timeout or cancellation retains available stdout/stderr, but does not promise generated-file recovery.

Success, nonzero exits, timeouts and interruptions produce durable terminal records when storage is available. Exit zero plus successful capture and cleanup is `completed`; other outcomes are `error`. An abrupt host crash or failed evidence write may leave a `running` record, which remains unresolved and must not be treated as success. Execution and Docker changes are not one atomic transaction. Jobs are never automatically replayed.

Use `kali_environment` with `{"action":"status"}` to inspect this engagement's containers, or `{"action":"stop"}` to cancel active work and remove its containers and admission locks. The same stop operation clears stale locks after a service restart. Cleanup uses ownership labels and immutable container IDs, and does not delete evidence. Failed cleanup leaves diagnostic information and can require operator intervention. Do not purge an engagement archive while its job is running.

The reporting agent cannot operate these tools. Both tools assert the existing permission service. Child sessions use their parent's engagement and admission lock. These restrictions apply to this execution path; the ordinary host shell and other plugins remain governed by their own permissions. Operator configuration is an OS file, not a separate security boundary against a model that already has unrestricted host filesystem access.

## Network profiles

`none` keeps the job offline; only loopback exists in the container. Use the phase 3 HTTP tools when their scope,
redirect and request-rate controls match the task.

On Windows, `runtime setup` writes `host` by default. The job shares the WSL2 VM network and can run live tools
without Docker. Host mode has no nftables guard, pinned hosts, byte budget or callback, and hardened modes refuse it.
It is the free-mode path, not a scoped audit profile.

For an audit network provisioned by the operator, use the enforced profile:

```jsonc
"network": {
  "kind": "scoped",
  "name": "audit-lab"
}
```

The named network must already exist. Built-in `host`, `bridge` and `none` names are rejected. The manager installs manifest-derived nftables rules before creating the workload. A separate manager-only root container owns `NET_ADMIN`; the workload retains UID 1000 and zero capabilities. See [CY-10 network controls](network.md) for mandatory network budgets, pinned names, evidence and migration. Legacy `operator-managed` configuration is rejected; it cannot silently retain unrestricted networking.

Rootless Podman scoped networking is unsupported until `.github/workflows/fork-runtime-podman.yml` proves the rootless nftables guard, `--network container:<guard>` and pinned hosts. The runtime reports `network: "unsupported"` and refuses `kind: "scoped"` before reserving a budget or creating any container. `OPENCYBER_PODMAN_SCOPED=1` opts in after the proof and defaults to off. `network: "none"` and `network: "host"` work without it.

Workloads do not receive raw-socket capabilities, USB access or wireless devices. Free mode on WSL2 uses host networking; scoped modes do not. TCP connect scans work in both. Raw-packet and device workflows need a separately designed profile. Cyber phase agents cannot use the host shell, even under permissive agent configuration. The ordinary primary agent remains outside this boundary.

## Verification

The real-container suite builds no mocks. It executes the selected Kali image, transfers exact binary bytes, reopens the evidence store, checks fresh workspaces, validates cgroup limits and network isolation, exercises a local HTTP fixture on an internal container network, tests timeout/output overflow, cancellation, concurrent clients, nonzero exits and symlink rejection. The Location suite tests native registration, optional configuration, scope, reporting restrictions and permission denials.

PowerShell:

```powershell
$env:OPENCYBER_TEST_KALI_IMAGE = docker image inspect opencyber-kali:9 --format '{{.Id}}'
Set-Location packages/core
bun test test/plugin/fork-cyber-kali.test.ts test/plugin/fork-cyber-network.test.ts
```

Without `OPENCYBER_TEST_KALI_IMAGE`, the ordinary test run skips the real-container cases. Set `OPENCYBER_TEST_RUNTIME=podman` for the Podman lane; the shared fixture normalizes a bare image ID. `.github/workflows/fork-kali.yml` builds the image and sets this variable on Linux. `.github/workflows/fork-runtime-podman.yml` does the same with `podman build`, verifies rootless readiness, attempts the scoped spike, and re-runs the conformance after stopping Docker. Neither workflow is automatically added to GitHub branch protection, and neither has been executed on the development machine. No image is published by these workflows.

Phase B1 adds `packages/core/test/plugin/fork-cyber-runtime-config.test.ts`. Its installer, status and doctor cases inject the Docker and cosign executors, so they run without a daemon, cosign or network. `.github/workflows/fork-runtime.yml` builds and tests the multi-arch image and publishes the signed digest; that workflow has not been executed locally.

A3 adds `packages/core/test/plugin/fork-cyber-fuzz.test.ts`. Its engine cases need both `OPENCYBER_TEST_KALI_IMAGE` and `OPENCYBER_TEST_FUZZ=1`. `fork-kali.yml` and `fork-runtime.yml` set both and run the file. The version 9 image and those real-engine cases have not been built or run on this machine.

Local validation used Bun 1.4.2 and Docker Desktop's Linux engine on Windows: 114 tests passed across 11 Core files, including all seven Kali tests; five existing Windows-specific skips remained. Root `bun run check` passed all 35 typecheck tasks and lint. The image was built and the fixtures ran locally; no external assessment targets or compiled CLI smoke test were used.

Runtime decisions follow the official [Kali image guide](https://www.kali.org/docs/containers/using-kali-docker-images/), [Docker container options](https://docs.docker.com/engine/containers/run/), [resource constraints](https://docs.docker.com/engine/containers/resource_constraints/) and [tmpfs documentation](https://docs.docker.com/engine/storage/tmpfs/).
