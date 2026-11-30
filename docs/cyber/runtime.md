# Signed assessment runtime

Phase B1 of [coverage and runtime](coverage-runtime.md) makes the toolbox image operator-managed. The operator installs one digest-pinned image; OpenCyber verifies its cosign keyless signature, pulls it by digest, records the local image ID and uses that ID for every job. The model never chooses the image, the signature, the backend or runtime flags.

This phase is Docker-only. Podman, WSL2, Lima, the browser sidecar and remote or microVM runners are later phases.

## Operator flow

Install or update the runtime with a digest-pinned reference:

```bash
opencyber runtime install \
  --image ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<64 hex characters>
```

Add `--network <name>` to record an existing scoped Docker network. The default is `{"kind":"none"}`.

```bash
opencyber runtime install \
  --image ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<64 hex characters> \
  --network audit-lab
```

The installer:

1. refuses tags and unpinned references before running Docker or cosign;
2. verifies the cosign keyless signature for the workflow identity and issuer below;
3. pulls the reference by digest;
4. checks that Docker recorded exactly that reference and digest, and records the local image ID;
5. writes `opencyber-runtime.jsonc` atomically with mode 0600.

A missing cosign, a failed signature, a failed pull or an inspection mismatch aborts before the write. The previous configuration is preserved.

`status` and `doctor` are read-only. Both print a human-readable report by default and accept `--json`:

```bash
opencyber runtime status
opencyber runtime doctor
opencyber runtime doctor --json
```

`doctor` exits 1 when a hard check fails. `status` exits 0 and leaves the exit code alone. The checks cover the configuration file, managed versus legacy mode, the Docker daemon, the recorded image ID, the digest binding, the cosign signature and the scoped network. Repair hints name the next operator action without exposing the assessed project's data.

`update` is a thin reinstall of a different digest-pinned reference:

```bash
opencyber runtime update \
  --image ghcr.io/nilparra-dev/opencyber-toolbox@sha256:<64 hex characters>
```

There is no registry tag resolver. To move to a new build, read its published digest and pass that digest.

## Configuration

The managed file is `opencyber-runtime.jsonc` in the service's operator configuration directory (`Global.config`, or the isolated profile's configuration directory). It is not read from the assessed project.

```jsonc
{
  "format": "opencyber-runtime-v1",
  "backend": "docker",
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

The resource fields and the `network` union are the same bounded fields used by the Kali manager. The loader rejects:

- a reference that is not `registry-host/repository@sha256:<64 hex>`;
- `signature.image_id` different from `image.id`;
- `signature.digest` different from `image.digest`;
- a signature issuer or identity other than the workflow values below; and
- a reference whose digest differs from `image.digest`.

Execution uses `image.id`. The digest and reference are copied into the execution provenance as `image_digest` and `image_source`.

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

The installer pulls that digest, records its local image ID and replaces the configuration atomically. The previous image remains in Docker until the operator removes it.

## Limitations

- B1 is Docker-only. Podman (B2), WSL2 (B3), Lima (B4), the browser sidecar and per-engagement network namespaces (B5), and microVM or remote runners (B6) are not implemented.
- The signed multi-arch publish workflow was written and reviewed but has not been executed on this machine. There is no Docker daemon, no cosign and no registry access here, so the image was not built, signed, published or pulled during this change. That includes the version 9 fuzz tools.
- Unit tests inject the Docker and cosign executors. They prove the refusals, bindings, atomicity and status computation, not a real registry pull, signature or container run.
- A legacy configuration runs but is unmanaged: no digest binding, no signature verification and no managed provenance fields.
- The model cannot change the image, backend, signature or runtime flags. Only the operator's CLI and configuration do.
