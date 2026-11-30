# Managed runtime interface

Status: Track B0. The interface and both adapters exist in `packages/core/src/fork-cyber/`. The plugin does not use them yet, so the current Kali tools still take their own Docker path.

The interface is the seam from [coverage-runtime.md](coverage-runtime.md) section 5.1. The server owns the runtime manager. The cyber tools ask for a job and never see whether Docker, Podman, WSL2, Lima or a remote runner is underneath.

## Interface

```ts
interface Runtime {
  ensure(): Effect<Status, RuntimeError>
  status(): Effect<Status>
  pull(ref: DigestRef): Effect<Image, RuntimeError>
  network(engagement: string): Effect<NetworkHandle, RuntimeError>
  run(job: Job): Effect<JobResult, RuntimeError>
  stop(scope: string): Effect<void, RuntimeError>
  shutdown(): Effect<void>
}
```

`ensure` is idempotent. It verifies that the backend can run a job, and a managed backend starts or imports itself. It fails when the backend cannot become ready.

`status` never fails. An unreachable daemon or a missing image is a state with a reason, not an exception. This is what `doctor` reads.

`pull` takes `registry/repository@sha256:<digest>`. Tags are refused. The returned `Image` records the digest the daemon reported, the local image ID, the repo digests and the pull status line.

`network` returns the handle a job will use for an engagement. The Docker backend has one operator-configured network per runtime, so every engagement in that runtime shares it. Section 5.5 describes per-engagement networks for later phases.

`run` executes one ephemeral container. The job carries argv, a timeout, optional input files and optional output names. The image and resource limits come from `Config`, not from the job. A job cannot choose another image.

`stop` removes the containers owned by one scope. A scope is an opaque ownership token. When the Kali wrapper is wired, it should pass the engagement identity hash, which is the value the existing container labels use.

`shutdown` is the idle path. A shared daemon is left running. A backend that owns its VM terminates it.

`RuntimeError` is `ForkCyberDiagnostics.Failure`. A failure therefore carries the same category, kind, target state, effect state and recovery text as the rest of the cyber tools.

### Types

| Type            | Meaning                                                                                                              |
| --------------- | -------------------------------------------------------------------------------------------------------------------- |
| `Config`        | Immutable `sha256:` image ID, `none` or `scoped` network, memory, CPU, work disk, timeout and executable work.        |
| `Status`        | `backend`, state (`starting`, `ready`, `stopped`, `unavailable`), version and reason.                                |
| `Image`         | Digest-pinned reference, digest, local image ID, repo digests and pull status.                                        |
| `NetworkHandle` | Engagement plus `none` or a named scoped network.                                                                     |
| `Job`           | Scope, argv, timeout, up to 16 input files (bytes) and up to 16 output names.                                         |
| `JobResult`     | Container name, image, network, exit code, timeout flag, stdout, stderr, truncation flags and captured files.          |

The defaults in `limits(config)` match `ForkCyberKali.limits`: 512 MiB memory, one CPU, 128 MiB work disk, a 60 s default job and a 300 s operator ceiling.

## Lifecycle

1. Create an engagement and call `ensure` in the background.
2. The first tool that needs the runtime waits for readiness. Later jobs are warm.
3. Keep the runtime warm for the session.
4. Call `shutdown` after the idle window. The default is 15 minutes. The caller owns the timer.
5. Report `status` through `doctor` and `cyber_capabilities`.

The Docker backend maps lifecycle states like this:

| Situation                       | `status`                                  | `ensure`                   |
| ------------------------------- | ------------------------------------------ | --------------------------- |
| Daemon answers, image matches   | `ready` with the server version            | succeeds                    |
| Daemon answers, image absent    | `unavailable` with the image reason        | fails as `not_configured`   |
| Daemon answers, image ID differs | `unavailable` with the mismatch reason     | fails as `not_configured`   |
| Daemon unreachable              | `unavailable` with the daemon reason       | fails as `not_configured`   |
| After `shutdown`                | unchanged for Docker                        | succeeds again              |

The Docker adapter never starts Docker Desktop. Section 5.2 makes that an operator decision.

## Docker adapter

`ForkCyberRuntimeDocker.make(config, { cli })` builds a `Runtime`. The `cli` parameter defaults to the real Docker spawn and exists so tests can prove arguments and error mapping without Docker.

### Command construction

A job becomes one container with these fixed flags:

- `--pull never` so execution uses the local image ID that `status` checked.
- Labels `org.opencyber.environment=<scope>`, `org.opencyber.runtime.job=<uuid>`, `org.opencyber.kind=environment` and `org.opencyber.execution=<uuid>`. The environment and kind labels keep the existing Kali status and cleanup working during the migration.
- `--network none` or the configured scoped network.
- `--read-only`, `--cap-drop ALL`, `no-new-privileges:true`, user and group 1000.
- CPU, memory, memory-swap, 128 PIDs and a 1024 descriptor limit.
- A 128 MiB `/work` tmpfs with `nosuid,nodev` and `noexec` by default, a 32 MiB `/tmp` tmpfs and 16 MiB shared memory.
- No log driver, workdir `/work`, `HOME=/work` and `TMPDIR=/tmp`.
- `/bin/sleep` as PID 1, with a deadline of the job timeout plus 120 seconds. A dead host process therefore cannot leave the container running forever.

The container name is `opencyber-runtime-<uuid>`. The random suffix avoids a name collision with another client.

Inputs are written by the same Python script the Kali manager uses. It opens `/work/<name>` with `O_NOFOLLOW`, mode 0600, and decodes strict base64. The combined input budget is 4 MiB of base64. Outputs are read by the same script: regular files only, no symlinks, 2 MiB cap.

The job command runs as:

```text
docker exec <name> timeout --signal=TERM --kill-after=2s -- <seconds>s <argv...>
```

The process is removed after success, failure, timeout or interruption. Removal runs outside the interruptible region. If the job fails, its error wins. If the job succeeded and removal fails, the removal error is returned.

### Transport limits

The Docker CLI runs with `spawn`, no shell and no host mount. Each control command has a 30 s deadline, a pull has 300 s and the job exec gets the job timeout plus 10 s.

Each stream keeps at most 2 MiB. When a stream crosses the limit, the adapter keeps the prefix, marks the stream truncated and kills the CLI. `JobResult` exposes `stdout_truncated` and `stderr_truncated`, so a caller can record partial evidence instead of pretending the capture is complete.

### Pull

`pull` parses the reference with the same rule the engagement scope uses, runs `docker pull <ref>`, then `docker image inspect <ref>`, and rejects the image unless a repo digest ends with the requested digest. A tag cannot pass this path.

### Stop and shutdown

`stop(scope)` runs `docker ps -aq --filter label=org.opencyber.environment=<scope>` and removes each returned ID with `docker rm -f`. It never removes by name. A container that disappears between the list and the removal is a command failure, not a silent success.

`shutdown` does nothing for Docker. Stopping a shared daemon would break every other client on the host.

## Fake adapter

`ForkCyberRuntimeFake.make()` returns a `Runtime` that never spawns a process. It records each call in `calls`, exposes its `state`, and lets a test set the initial status, the network and fields of the job result.

The fake follows the same lifecycle. `shutdown` moves it to `stopped`, `run` refuses work until `ensure` is called again, and `ensure` fails while the initial status is `unavailable`.

## Error mapping

| Docker outcome                    | Category            | Kind           |
| --------------------------------- | ------------------- | -------------- |
| Docker executable cannot start    | `not_configured`    | `configuration` |
| Daemon does not answer            | `not_configured`    | `configuration` |
| Image missing or ID changed       | `not_configured`    | `configuration` |
| Scoped network missing            | `not_configured`    | `configuration` |
| Registry pull fails               | `target_unreachable` | `transport`     |
| Pulled digest is not recorded     | `tool_failure`      | `capture`       |
| Another Docker command exits non-zero | `tool_failure`  | `internal`      |
| CLI deadline expires              | `tool_failure`      | `interruption`  |
| CLI call is interrupted           | `tool_failure`      | `interruption`  |
| Invalid reference, scope or job   | `invalid_input`     | `input`         |

The recovery text comes from `ForkCyberDiagnostics.recoveries`. A caller can pass a `RuntimeError` to `ForkCyberDiagnostics.toolError` without translating it again.

## Integration steps

These changes are outside Track B0. They are the steps the orchestrator applies when replacing the Kali wrapper.

### Kali manager

`packages/core/src/fork-cyber/kali.ts`:

1. Add `ForkCyberRuntime` and `ForkCyberRuntimeDocker` imports.
2. In `manager` (line 77), build `const runtime = ForkCyberRuntimeDocker.make(configuration)`.
3. In `run` (line 125), keep artifact input resolution, lease validation, credential scrubbing, evidence writes, the capture callback, the derived-engagement check, the reserved-network check and the budget checks. Replace the container create/start/input/exec/output/removal block with `runtime.run`:
   ```ts
   const result = yield* runtime.run({
     scope: identity(owner),
     argv: input.argv,
     timeout_ms: timeout,
     inputs: [...inputs, ...leases].map((file) => ({ name: file.name, bytes: Buffer.from(file.base64, "base64") })),
     outputs: input.outputs,
   })
   ```
   Use `identity(owner)` for the scope so the label value matches the existing Kali identity. Map `JobResult.stdout`, `stderr`, `files` and `exit_code` to the current response. Keep `timed_out` as the signal for the existing 124/137 error.
4. Keep the admission lock, the resolver container and the guard container in place. The Runtime interface has no lock or policy hook. The nftables guard is B5 network work. The admission lock needs a follow-up method.
5. Replace `cleanup` (line 115) with `runtime.stop(identity(owner))` only for the full cleanup path. The execution-filtered and lock-preserving variants need a container list, which the interface does not expose yet. Keep the current listing until that method exists.
6. Replace `diagnose` (line 421) with `runtime.status()`. Map `state` and `reason` to the current `daemon`, `image` and `network` fields. For the network check, call `runtime.network("doctor")`, or keep `docker network inspect` until `network` accepts a backend-level check.
7. `limits` can become `ForkCyberRuntime.limits`. The result is identical.

Keep `ForkCyberKali.command` (line 535) for the resolver, guard and any container status call that remains.

### Image pull

`packages/core/src/fork-cyber/image-pull.ts`:

1. Replace the `Docker` function type (line 17) and the `cli` binding (line 21) with a `Runtime`, or with `(ref: DigestRef) => Effect<Image, RuntimeError>` for tests.
2. Keep every refusal before Docker runs: role, worker claim, scope authorization and reference validation. They are the policy boundary.
3. Replace lines 70 to 76 with `const image = yield* runtime.pull(input.image)`. Use `image.id`, `image.repo_digests`, `image.digest` and `image.status` in the capture. The last field preserves the pull status line.
4. `ForkCyberRuntime.pull` already performs the digest check, so the local `RepoDigests` check and the `Schema` inspect decode leave this file.

### Wiring and configuration

- `packages/core/src/fork-cyber/tools/runtime.ts` (lines 267 and 286) creates the Kali config and manager. Point it at `ForkCyberRuntimeDocker.make` when the Kali manager is replaced.
- `packages/core/src/fork-cyber/environment.ts` (line 51) decodes `opencyber-kali.jsonc` with `ForkCyberKali.Config`. `ForkCyberRuntime.Config` has the same shape, so the file can be decoded with either until the rename to `opencyber-runtime.jsonc`.
- No package manifest change is needed. The `./*` export maps `@opencode/core/fork-cyber/runtime/docker` to `src/fork-cyber/runtime/docker.ts`.

## Known limits

- Only the Docker backend exists. Podman, WSL2, Lima and the remote runner are B2, B3, B4 and B6.
- The runtime does not create networks, install nftables rules, run a resolver, start a VPN or run the browser sidecar. Scoped networking still uses the operator-created network and the Kali guard.
- There is no admission lock and no container list. Concurrent jobs for one engagement are not serialized by the runtime.
- The image is a local ID from the operator configuration. The adapter checks that ID and the pull digest, not a signature or an SBOM.
- A job has one operator image. Per-job images return with the browser sidecar.
- Inputs and outputs cross as bytes and names. Artifact storage, credential scrubbing and evidence records stay with the caller.
- `shutdown` leaves a shared Docker daemon alone.
- A host-side CLI deadline loses the partial stream because the CLI call fails. The GNU `timeout` inside the container normally returns 124 first and keeps the captured output.
- The Docker suite in this track uses a scripted CLI. A real-Docker run is part of the later backend matrix.

## Tests

From `packages/core`:

```powershell
bun test test/plugin/fork-cyber-runtime.test.ts
```

The suite uses no Docker and no network. It covers the interface contract with the fake adapter, the fake lifecycle, every `createArgs` flag, the exec, input, output and stop arguments, the error mapping table, pull with a matching and a missing digest, ensure and status states, run success, nonzero exit, timeout, cleanup on failure, the input budget, stop by label and the Docker no-op shutdown.
