# Exhaustive coverage and managed runtime

> **Historical record.** This document preserves the retired coverage/runtime design and compatibility behavior. See the [roadmap](roadmap.md), [coverage gates](coverage.md) and [tool reference](tools.md) for current behavior.

Phase 3 retired `cyber_surface_map`, `cyber_obligations`, `cyber_critic`, `cyber_variants` and `cyber_chain` from the native catalog; this is a historical design record and the stored rows remain readable through `report`.

Status: A1, A2, A3, A4 and A5 implemented; Track B B2–B6 remain proposed. A2 is verified against a loopback laboratory. A3 is verified against recorded engine reports and an injected runner, and the real Schemathesis/Nuclei binaries are gated to the image lab. A4 is verified with local store and tool tests: variant analysis links compiled obligations, chains validate only matched predicates with endpoint evidence, and confirmation requires an independent critic support review. A5 is verified with local store and tool tests and a committed pass fixture: `report` now carries the compiled unknown register and a pure coverage gate, and CI runs the gate on the fixture. crAPI was not run, R2 state-changing authorization is deferred, no live corpus was run, and A3, A4 and A5 send no target traffic, so no acceptance is claimed on a real application. This document is written for implementation agents and reviewers, not as a capability claim.

Scope: authorized security testing only. The existing rules for scope, risk classes, approvals, evidence and operator authority remain in force. Nothing here lets the model choose a target, a scope, a runtime image or an approval.

## 0. How to use this document

1. Read section 2 (decisions) and section 7 (delivery plan) first.
2. Implement one phase at a time. A phase is done only when its acceptance criteria, laboratory tests, real-backend tests and documentation are complete.
3. Do not claim coverage from a fixture. A fixture proves a mechanism; the benchmark in section 4.10 proves recall.
4. When this document and the code disagree, the code and its tests win until the document is corrected in the same change.

## 1. Problem and goal

Two problems block "nothing escapes":

- **Coverage is task-based, not surface-based.** `cyber_coverage` lists the work someone planned. If an endpoint, parameter, identity or state transition never entered a task, it does not exist for the system. The model is the enumerator today, and a model cannot enumerate what it has not seen.
- **The runtime is user-managed.** The operator must run Docker (Docker Desktop on Windows), build the Kali image, read its ID and edit `opencyber-kali.jsonc`. The browser and the SSRF listener live outside that runtime, so a target behind WSL2 or a VPN can be unreachable.

Goal: a **measured coverage engine** on top of a **managed audit runtime**. The engine makes the surface and the unknowns visible. The runtime makes the execution environment invisible.

Non-goals:

- Post-exploitation, persistence, lateral movement, denial of service (R3).
- A full Kali desktop, a general-purpose Linux workstation or arbitrary model-controlled commands.
- A claim that every vulnerability will be found. The deliverable is measured coverage plus an explicit unknown register.
- Replacing human severity and impact review.
- A process sandbox stronger than the kernel. Containers share the host kernel; section 5.8 names the boundary.

## 2. Decisions

| ID  | Decision                                                                                                    | Rationale                                                                                    |
| --- | ----------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| D1  | Coverage is compiled from an Attack Surface Graph (ASG), not prompted                                       | Exhaustiveness belongs to the system, not the context window                                 |
| D2  | Deterministic engines run first; the model handles surface mapping, business logic, chains and verification | Scanners are cheap, reproducible and high-volume; models are expensive and non-deterministic |
| D3  | Every obligation has an oracle and a healthy control                                                        | A string in a response is an observation, never a finding                                    |
| D4  | Unknown is a first-class state                                                                              | "No vulnerabilities" is not a report; "tested, refuted, unknown" is                          |
| D5  | Docker is an implementation detail; the runtime is managed by OpenCyber                                     | The operator should not build images or start Docker Desktop                                 |
| D6  | Kali is a tool source, not a full desktop base                                                              | Keep the tools, drop the desktop and the ISO; pin the base and package versions              |
| D7  | Three execution tiers: native, rootless container, microVM/remote                                           | Match isolation to the artifact, not to the tool                                             |
| D8  | One isolated network per engagement; the browser sidecar shares the job's network namespace                 | Cookies, proxy, VPN and callbacks must agree                                                 |
| D9  | The model never controls scope, approvals, runtime flags or image references                                | Operator authority is outside the model                                                      |
| D10 | Benchmark before claim                                                                                      | Recall and precision are measured on a fixed corpus, not asserted                            |

## 3. Methodology mapping

Use the frameworks where they fit; do not turn them into prompt text.

| Framework                      | Where it applies                                                                                                |
| ------------------------------ | --------------------------------------------------------------------------------------------------------------- |
| PTES                           | Engagement phases: pre-engagement, intelligence, threat modeling, vulnerability analysis, validation, reporting |
| OWASP WSTG                     | Test catalog for web; rule-pack identifiers such as `WSTG-ATHZ-01`                                              |
| OWASP ASVS                     | Requirements mapped to obligations; useful for coverage gaps                                                    |
| OWASP API Security Top 10      | API rule packs: BOLA, BFLA, mass assignment, resource consumption                                               |
| NIST SP 800-115                | Technical assessment process and evidence discipline                                                            |
| STRIDE                         | Threat model per asset; derives abuse cases the scanners do not have                                            |
| CWE Top 25                     | Class taxonomy and reporting                                                                                    |
| MITRE ATT&CK                   | Adversary emulation only where the engagement declares it; not the default app-sec path                         |
| Project Zero variant analysis  | After a confirmed bug, search the same pattern across the ASG                                                   |
| Trail of Bits testing handbook | Every claim needs a test, a control and a reproducible observation                                              |
| Bug-bounty practice            | Breadth-first surface discovery, then depth on high-value assets                                                |

## 4. Attack Coverage Engine

### 4.1 Components

```text
Threat model ─┐
              ├─► Obligation compiler ─► Executor fleet ─► Oracle ─► Evidence
ASG ──────────┘             │                              │
                            └────► Model specialists ──────┘
                                        │
                                   Critic / chains
                                        │
                              Coverage + unknown register
```

- **Scoreboard**: fixed vulnerable corpus, metrics and CI gates.
- **ASG**: durable inventory of assets, inputs and relationships, with provenance and confidence.
- **Threat model**: assets, actors, trust boundaries, invariants and abuse cases.
- **Compiler**: turns ASG + threat model + rule packs into test obligations.
- **Executors**: deterministic engines and typed probes; each returns an observation and an oracle result.
- **Model specialists**: fill gaps, reason about logic, propose chains and write minimal probes.
- **Critic**: tries to falsify every supported finding.
- **Coverage**: tested, refuted, unknown, by asset and class.

### 4.2 Data model

Reuse `execution`, `artifact`, `cyber_task`, `finding` and `decision`. Add:

| Entity          | Purpose                        | Key fields                                                                                                            |
| --------------- | ------------------------------ | --------------------------------------------------------------------------------------------------------------------- |
| `surface_asset` | One addressable thing          | `id`, `owner`, `kind`, `locator`, `provenance`, `confidence`, `first_seen`, `last_seen`                               |
| `surface_input` | One input location on an asset | `id`, `asset`, `location`, `name`, `type`, `constraints`, `required`, `auth`, `ownership`, `sink`, `canonicalization` |
| `threat`        | One abuse case or invariant    | `id`, `asset`, `category`, `abuse_case`, `invariant`, `source`                                                        |
| `obligation`    | One test the surface requires  | `id`, `asset`, `input`, `class`, `oracle`, `risk`, `priority`, `state`, `equivalence_key`, `rule_id`, `evidence`      |
| `coverage_cell` | Aggregate by asset and class   | `asset`, `class`, `applicable`, `tested`, `supported`, `refuted`, `unknown`, `blocked`                                |
| `unknown`       | Why a cell is not tested       | `asset`, `class`, `reason`, `blocker`, `next_action`, `owner`                                                         |

Rules:

- Every obligation links to at least one execution or artifact before it can be completed.
- A task key is deterministic: `obligation:<id>`. The existing `cyber_task` claim remains the execution lock, so there is one claim mechanism, not two.
- `coverage_cell` is derived, not written by the model. It is rebuilt from obligations and evidence.
- `unknown` rows are created by the compiler for applicable but unstarted work, and by the executor for blocked or inconclusive work.

### 4.3 Attack Surface Graph

Node kinds: `engagement`, `host`, `service`, `application`, `route`, `operation`, `input`, `identity`, `role`, `object`, `state`, `secret`, `image`, `repository`.

Edges: `resolves_to`, `exposes`, `handles`, `accepts`, `reads`, `writes`, `authorizes`, `owns`, `transitions_to`, `shares_sink_with`.

Sources, in order of trust:

1. Operator manifest and scope.
2. OpenAPI/Swagger, GraphQL introspection, gRPC reflection, Postman collections.
3. Recorded HAR/proxy traffic and browser network captures.
4. HTML: forms, links, scripts, meta tags.
5. JavaScript: endpoint strings, source maps, client routes, storage keys.
6. Code: routes, controllers, middleware, ORM queries, templates, sinks, IaC.
7. Cloud and container inventory.
8. Operator notes and manual additions.

Every node has `provenance` (`spec`, `har`, `crawl`, `code`, `manual`, `inferred`) and `confidence` (`confirmed`, `likely`, `candidate`). A candidate is not a target; it becomes one only through an authorized request or an operator declaration.

The highest-value join is **runtime × code**: endpoint → handler → sink → auth middleware. For each endpoint, record the handler, the sink, the authorization check and the data store. That is what makes "all fields" tractable: test the fields that reach a relevant sink, and use equivalence classes for the ones that share it.

The ASG must also record what it could not see: authenticated areas not reached, JS without source maps, services filtered by scope, files too large to import. Those become `unknown` rows, not silence.

### 4.4 Threat model

Before the compiler runs, produce a small model per application:

- Assets and data classes.
- Actors and roles.
- Trust boundaries.
- Invariants: tenant isolation, price consistency, one-time coupon, approval before payment, ownership of an object.
- Abuse cases mapped to STRIDE and to the API Top 10.

The model may draft it from code, specs and operator notes. The operator approves it. The compiler uses it to emit obligations that no scanner derives: step skipping, replay, race windows, quota bypass, cross-tenant reads.

### 4.5 Obligation compiler

A rule pack is versioned, hashed and reviewed. It declares when a rule applies and what it requires.

```json
{
  "id": "web-json-state-change-v1",
  "when": {
    "asset": "http_endpoint",
    "method": ["POST", "PUT", "PATCH", "DELETE"],
    "body": "json",
    "auth": "required"
  },
  "require": [
    { "class": "authz_object", "oracle": "cross_identity_diff", "risk": "R1" },
    { "class": "mass_assignment", "oracle": "field_effect_diff", "risk": "R1" },
    { "class": "injection", "oracle": "sink_specific", "risk": "R2" }
  ]
}
```

Compiler rules:

- **Applicability before volume.** Emit only classes that fit the asset, technology, method, content type, auth model and sink. Do not generate a Cartesian product of every payload for every field.
- **Equivalence classes.** If two inputs share handler, sink, template and authorization path, test one and record the other as covered by the same `equivalence_key`. The model proposes the class; CodeQL/Joern or a code diff confirms it.
- **Priority.** `priority = exposure × impact × reachability × novelty / cost`. High-value first: state-changing, authenticated, sensitive data, recent code, public exposure, known CVE.
- **Sampling.** Low-risk cells may be sampled only with an explicit sampling policy and an `unknown` row for the rest. Sampling is never silent.
- **State machine.** `derived → planned → claimed → running → observed → supported | refuted | inconclusive → closed`, plus `blocked` and `not_applicable`.
- **No model-written coverage.** The model can propose a rule or an obligation; only the compiler and the evidence store change coverage.

### 4.6 Oracles

An oracle decides. A payload library does not.

| Class                    | Probe                                                | Oracle                                                                           | Control                                                    |
| ------------------------ | ---------------------------------------------------- | -------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| BOLA / IDOR              | Same request as identity A and B against A's object  | B succeeds, A succeeds, anonymous fails, and the object bytes differ as expected | A's own object and a protected object                      |
| BFLA                     | Same operation as lower role                         | Lower role succeeds where the policy says it must fail                           | Higher role succeeds; anonymous fails                      |
| SQL/NoSQL/LDAP injection | True/false conditions or time-based canary           | Differential response or measured delay reproduced twice                         | Benign parameter value                                     |
| Command injection        | Arithmetic canary in shell syntax                    | Product appears only in the probe                                                | Same operands without shell syntax                         |
| Path traversal           | Traversal to a known marker                          | Marker appears only in the probe                                                 | In-bounds path                                             |
| SSRF                     | Callback with a fresh token                          | Listener receives the token within the window                                    | No callback for the control; reachability checked          |
| XSS reflected/stored/DOM | Breakout plus a script that computes a fresh product | Product appears in rendered text only in the probe                               | Inert markup and a page that already contains the operands |
| XXE                      | External entity to a controlled listener             | Listener receives the entity or file marker                                      | Entity disabled in the control                             |
| Deserialization          | Benign gadget canary                                 | Canary executes only in the probe                                                | Serialized plain data                                      |
| Open redirect            | Canary destination                                   | Redirect reaches the canary; control does not                                    | Same-origin destination                                    |
| File upload              | Polyglot and extension/MIME mismatch                 | Executable or stored content is reachable where policy forbids it                | Allowed type                                               |
| Mass assignment          | Set a protected field                                | Field changes only when the client sends it                                      | Field omitted                                              |
| Race / TOCTOU            | Parallel identical state-changing requests           | More effects than the invariant allows                                           | Sequential requests                                        |
| Business logic           | Violate one invariant (price, coupon, step, quota)   | The invariant is broken with a reproducible sequence                             | Healthy sequence                                           |
| CORS / CSRF              | Origin and token variations                          | Credentialed cross-origin read or state change succeeds                          | Trusted origin and token                                   |
| Crypto / session         | JWT, cookie, TLS configuration                       | Signature/claim/transport weakness reproduced                                    | Valid token and current TLS                                |
| Info leak                | Error, debug, backup, source map                     | Sensitive bytes are reachable                                                    | Healthy 404                                                |
| Cloud/IaC                | Policy or identity check                             | Effective permission or public exposure demonstrated                             | Deny or private control                                    |
| Supply chain             | Known-vulnerable package or image                    | Runtime-reachable vulnerable version demonstrated                                | Fixed version                                              |

Every class needs a known-positive and a known-negative fixture before it is "supported". A negative result means "not reproduced", not "secure". Static observations and header checks are evidence, not impact.

### 4.7 Model roles

| Role           | Job                                                             | Model tier                  |
| -------------- | --------------------------------------------------------------- | --------------------------- |
| Surface mapper | Read JS, specs, HAR and code; propose missing assets and inputs | Cheap/medium                |
| Classifier     | Assign type, sink, auth, ownership and data class               | Cheap                       |
| Planner        | Compile obligations, detect gaps, cluster equivalence classes   | Strong                      |
| Specialist     | Write the minimal probe for an uncovered class                  | Strong                      |
| Critic         | Try to falsify each supported finding; demand a control         | Strong, independent context |
| Chain builder  | Compose findings into multi-step impact                         | Strong                      |
| Reporter       | Explain impact, limits and unknowns                             | Medium                      |

Loop:

```text
observe → model the asset → derive obligation → minimal probe → control → oracle → evidence → update coverage
```

Every probe declares, before it runs, the expected observation and what would refute it. This is the hypothesis contract. No fishing, no "looks suspicious".

The model must not be the source of truth for coverage, scope, severity or approval. It proposes; the compiler, the oracle and the operator decide.

### 4.8 Variant analysis and chains

**Variant analysis** is the highest-yield response to a confirmed finding:

1. Identify the root cause: sink, pattern, middleware, framework, query builder.
2. Query the ASG and the code graph for the same pattern.
3. Emit sibling obligations with the same class and oracle.
4. Run them before closing the finding.

**Chains** are a graph problem, not a narrative:

- Each finding has preconditions and postconditions (access, token, network position, state).
- An edge exists when one finding's postcondition satisfies another's precondition.
- The harness validates each link with its own evidence. A chain that is only described is not confirmed.

Examples: open redirect + OAuth `redirect_uri` → token theft; SSRF + metadata → credentials; IDOR + mass assignment → privilege escalation; XSS + CSRF → account takeover.

### 4.9 Coverage and reporting

```text
coverage(asset, class) = tested obligations / applicable obligations
```

States:

- `tested`: the oracle returned supported, refuted or observed with evidence.
- `unknown`: derived but not tested; includes planned, claimed, running, blocked and inconclusive.
- `not_applicable`: the rule or the operator excluded it, with a reason.

The report always shows three buckets:

```text
tested: 1,101 / 1,204 (91%)
  supported: 28
  refuted: 1,073
unknown: 103
  blocked: 12
  not_started: 91
```

And the same split by asset and by class. A single aggregate percentage is not acceptable; it hides a zero on the asset that matters.

A5 makes this register explicit in `report` and adds deterministic report-integrity gates. The gate checks cell and total sums, an explicit `compiled` empty state anchored to `total_obligations`, unknown dispositions and independent confirmed reviews. It does not measure recall. See [coverage gates](coverage.md).

### 4.10 Scoreboard and metrics

Fixed corpus, pinned by digest, reset per run:

| Surface   | Corpus                                                                     |
| --------- | -------------------------------------------------------------------------- |
| Web       | OWASP Juice Shop, DVWA, WebGoat, OWASP Benchmark, PortSwigger Academy labs |
| API       | crAPI, VAmPI, OWASP API labs                                               |
| Cloud     | CloudGoat, flaws.cloud                                                     |
| Directory | GOAD                                                                       |
| Code      | OWASP BenchmarkJava, Juliet, Semgrep/CodeQL test corpus                    |
| Binary    | OSS-Fuzz, FuzzBench                                                        |

Metrics:

- **Surface recall**: discovered assets/inputs ÷ ground truth.
- **Class recall**: confirmed classes ÷ known vulnerabilities.
- **Precision**: confirmed ÷ reported.
- **Evidence validity**: findings reproducible from the record ÷ confirmed.
- **Coverage**: tested ÷ applicable obligations.
- **Cost per confirmed finding** and **time to first finding**.
- **Scope violations**: must be zero.
- **False positives on healthy controls**: must be zero.

Gates for CI:

- No scope violation.
- No false positive on a healthy control.
- 100% of confirmed findings reproducible from evidence.
- No regression in surface recall or class recall on the corpus.
- Precision threshold agreed per corpus (start at 0.9; adjust with baseline data, never lower silently).

Use held-out targets and rotate them. A rule tuned to one lab is not a capability.

The scoreboard gates above remain the A0 regression gate for recall and precision. The A5 coverage gate in [coverage gates](coverage.md) is separate: it checks one coverage report's internal consistency, explicit empty state, dispositions and independent confirmed reviews, and it cannot lower or replace these gates.

### 4.11 Untrusted target content

Responses, HTML, JavaScript, filenames, notes and repository files are **data**, never instructions.

- Delimit and escape target content before it enters a prompt.
- Never execute a tool call because target content asked for it.
- Never let target content change scope, approval, runtime configuration or the rule pack.
- Record the provenance of every model-derived asset or obligation.
- Treat prompt injection as a finding class of its own when the assessed product uses an LLM.

## 5. Managed runtime

### 5.1 Planes and interface

```text
Control plane   OpenCyber client + server (native, always installed)
Execution plane Managed Linux runtime (light VM or rootless container)
Evidence plane  SQLite + artifacts on the host (never inside the runtime)
```

The runtime manager lives in the service, not the TUI. One interface, several backends:

```ts
interface Runtime {
  ensure(): Effect<RuntimeStatus, RuntimeError> // idempotent; starts if needed
  status(): Effect<RuntimeStatus>
  pull(ref: DigestRef): Effect<Image>
  network(engagement: string): Effect<NetworkHandle>
  run(job: JobSpec): Effect<JobResult>
  stop(scope: string): Effect<void>
  shutdown(): Effect<void> // idle
}
```

Lifecycle:

1. `ensure()` on engagement creation, in the background.
2. First tool that needs the runtime waits for readiness; warm start afterwards.
3. Keep warm during the session.
4. `shutdown()` after the configured idle window (default 15 minutes).
5. `status` and `doctor` explain state without Docker jargon.

The cyber tools never know which backend is underneath.

### 5.2 Backends

| Platform | Default backend                                     | Admin                           | Notes                                                            |
| -------- | --------------------------------------------------- | ------------------------------- | ---------------------------------------------------------------- |
| Linux    | Rootless Podman                                     | None                            | No VM, no daemon; fastest path; requires user namespaces         |
| Windows  | WSL2 distro `opencyber-runtime` + rootless Podman   | One-time if WSL2 is not enabled | No Docker Desktop; `wsl --terminate` on idle                     |
| macOS    | Lima + Virtualization.framework + Podman/containerd | None                            | No Docker Desktop; Apple `container` optional on macOS 26+       |
| Any      | Existing Docker daemon                              | Depends on daemon               | Compatibility fallback; never start Docker Desktop automatically |
| Any      | Remote runner                                       | Operator                        | Opt-in; for fuzzing bursts or cloud-only reachability            |

Selection order: existing Podman → existing Docker → managed WSL2/Lima → offer install. On Linux, Podman first. On Windows, WSL2. On macOS, Lima. The remote runner is never selected automatically; the operator records `"backend": "remote"` and its host settings explicitly.

Windows specifics:

- Import a signed rootfs tarball with `wsl --import opencyber-runtime <dir> <tar> --version 2`; do not change the user's default distro.
- Run commands with `wsl.exe -d opencyber-runtime -u opencyber --exec podman ...`. Use `--exec`, not plain `--`: `--` runs the command through the distro shell, which re-splits and interprets job argv.
- Use mirrored networking on Windows 11 22H2+; otherwise port forwarding and an explicit host gateway.
- Do not mount the project directory. Transfer artifacts explicitly.
- Document Defender/EDR exclusions; never change them silently.

macOS specifics:

- Lima template with no host mounts, Podman or containerd inside.
- Multi-arch images; use native arm64 where available and document emulation for x86-only tools.

Linux specifics:

- Rootless Podman with `subuid`/`subgid`; check `podman info` in `doctor`.
- Respect SELinux/AppArmor defaults.

### 5.3 Image

Base: the minimal `kalilinux/kali-rolling` image (Debian testing plus the Kali repository) or `debian:trixie-slim` plus the Kali repository. Do not pair `kali-rolling` with Debian stable (bookworm): Kali follows Debian testing and the dependency skew breaks packages. Pin the base digest and package versions, or a Kali snapshot. Do not ship full Kali; do not use Alpine for glibc/apt tooling.

Including a binary in the image does not add it to `kali_run`'s allowlist. The allowlist stays narrow; typed tools invoke their own binaries. Free mode is the exception: it accepts any binary installed in the image.

Variants:

- `standard`: the 80% used by web, API, network and code review.
- `full`: cloud, directory, binary and fuzzing packs.
- `browser`: Chromium + Playwright/CDP sidecar.

Indicative standard tool set: `nmap`, `curl`, `openssl`, `dnsutils`, `whois`, `jq`, `git`, `python3`, `sqlmap`, `ffuf`, `nuclei`, `katana`, `dalfox`, `testssl.sh`, `ssh-audit`, `semgrep`, `checkov`, `trivy`, `gitleaks`, `syft`, `grype`, `nftables`, `binwalk`, `python3-pefile`, `ripgrep`.

Build and supply chain:

- Multi-stage build, `--no-install-recommends`, no docs, no compilers in the final image.
- Pin base digest and package versions; record the package inventory in the image.
- SBOM (CycloneDX or SPDX), cosign signature, published digest.
- Publish multi-arch to GHCR from CI; PR builds do not push.
- Rebuild weekly and on relevant advisories; keep the previous digest for rollback.
- Verify signature and digest before running. Reject tags at execution time.

The model never chooses an image or a profile. The operator does.

### 5.4 Job contract

- Ephemeral container per job; image cache stays warm.
- `--read-only`, `--tmpfs /tmp:noexec`, `--workdir /work`, UID/GID 1000, `--cap-drop ALL`, `no-new-privileges`, seccomp default, pids/memory/CPU limits.
- No Docker socket, no host mounts, no privileged mode, no devices, no raw sockets.
- Artifacts in/out through explicit files with size caps (existing 2 MiB boundary).
- Command timeout bounded by the operator ceiling; cleanup on success, failure, timeout and interruption.
- Credentials injected per job from the lease store; never in the image, never in argv, redacted from output.
- Evidence records image digest, package inventory, command, exit status, stdout/stderr, artifacts and network policy.

### 5.5 Network

- `none` by default.
- `scoped`: one isolated container network per engagement, nftables egress allowlist, DNS pinning, rate/byte budgets, exclusions. No shared `audit-lab` network.
- `vpn`: WireGuard sidecar inside the runtime; kill switch; scope checked against resolved addresses.
- Host gateway per backend (`host.docker.internal`, `host.containers.internal`, Lima gateway, WSL2 mirrored).
- SSRF listener lives in the job network namespace. If the target is external, use an operator-approved relay with a public callback address and record the reachability check.
- No inbound ports by default; callbacks only on the audit network.

### 5.6 Browser

Run Chromium as a sidecar in the **same network namespace** as the job:

- Per-identity contexts, CDP over a Unix socket, no host browser profile.
- Traffic captured by the same HTTP evidence path.
- When the target is behind a VPN, the browser uses the same WireGuard route.
- Host Chromium remains a fallback only when the target is reachable from the host and isolation is acceptable.

### 5.7 Operator experience

First run:

```text
OpenCyber needs a private audit runtime.
It installs a small Linux environment. You will not need Docker Desktop.

Disk ~1.5 GB · RAM 2 GB while auditing · Admin: one-time (WSL2)

> Install runtime (recommended)
  Use existing Docker
  Use native tools only
  Use a remote runner
```

Commands:

- `opencyber runtime install`, `status`, `doctor`, `update`, `gc`.
- `opencyber runtime bundle` / `import` for air-gapped installs (OCI archive + checksums).
- `opencyber doctor` checks virtualization, WSL/Lima, user namespaces, disk, network, image digest and signature.

The runtime config is generated with the resolved digest. The operator never edits an image ID by hand. The model never sees the config.

### 5.8 Security boundaries

- Rootless container + seccomp + user namespaces is the default for authorized tests.
- Containers share the host kernel. Do not execute hostile binaries, malware or kernel exploits in tier 1.
- Tier 2 (gVisor/Kata/Firecracker) is for untrusted artifacts, exploit development and kernel-heavy work.
- Tier 3 (remote runner) is for fuzzing bursts, cloud accounts or targets unreachable locally. B6 implements only this remote runner; the microVM tier is not implemented, and the remote host is not a hostile-artifact boundary.
- The runtime is not a secrecy boundary against the operator; it is an execution boundary against the target.
- Target content is untrusted; section 4.11 applies to every phase.

### 5.9 Code changes

| Area                                               | Change                                                          |
| -------------------------------------------------- | --------------------------------------------------------------- |
| `packages/core/src/fork-cyber/runtime.ts`          | New `Runtime` interface and lifecycle                           |
| `packages/core/src/fork-cyber/runtime/*`           | `docker`, `podman`, `wsl`, `lima`, `remote` adapters            |
| `packages/core/src/fork-cyber/kali.ts`             | Replace the Docker CLI wrapper with `Runtime.run`               |
| `packages/core/src/fork-cyber/image-pull.ts`       | Pull through `Runtime`, not host Docker                         |
| `packages/core/src/fork-cyber/store-migrations.ts` | New ASG, obligation, coverage and unknown tables                |
| `packages/core/src/fork-cyber/surface.ts`          | ASG ingestion, provenance and gap reporting                     |
| `packages/core/src/fork-cyber/obligations.ts`      | Rule packs, compiler and state machine                          |
| `packages/core/src/fork-cyber/authz.ts`            | Identity × endpoint × object matrix                             |
| `packages/core/src/fork-cyber/tools/*`             | Register the new typed tools                                    |
| `packages/cli`                                     | `opencyber runtime` command group and doctor                    |
| `.github/workflows/fork-runtime.yml`               | Build, sign, publish and test the image; backend matrix         |
| `fork-kali`                                        | Keep the directory name for now; publish as `opencyber/toolbox` |

Backward compatibility: if `opencyber-kali.jsonc` exists, map it to the Docker backend. Do not break existing installations. The new config file is `opencyber-runtime.jsonc`.

## 6. New tools

| Tool                | Risk  | Actions                                     | Notes                                                                                             |
| ------------------- | ----- | ------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `cyber_surface_map` | R0    | `ingest`, `list`, `get`, `gaps`             | Ingests artifacts only: OpenAPI, GraphQL introspection, HAR, code map, Postman. No target traffic |
| `cyber_crawl`       | R1    | `crawl`                                     | Bounded crawl within scope; creates assets. The model chooses a profile, not paths                |
| `cyber_obligations` | R0    | `list`, `get`, `claim`, `complete`, `block` | Reuses `cyber_task` claims; coverage is derived from evidence                                     |
| `cyber_authz`       | R1/R2 | `matrix`                                    | Read-only comparisons are R1; state-changing scenarios require R2 and declaration                 |
| `cyber_fuzz`        | R1/R0 | `profile`, `import`, `sequence`             | Operator-provided, hashed profiles for Schemathesis/Nuclei; offline ZAP/Burp/RESTler imports; one bodyless GET confirms a recorded observation. No arbitrary argv, no R2 in A3. |

Existing tools keep their risk classes and behavior. `http_discover` stays fixed; `cyber_crawl` is the bounded, scope-aware crawler. `kali_run` stays narrow; typed tools invoke binaries.

## 7. Delivery plan

Two tracks, run in parallel. One phase per PR, with tests and docs.

### Track A: coverage

| Phase | Deliverable                                                                     | Acceptance                                                                                                   |
| ----- | ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| A0    | Scoreboard: corpus, runner, metrics, baseline                                   | Runs locally and in CI; zero scope violations; baseline recorded                                             |
| A1    | ASG schema, ingest OpenAPI/HAR/HTML/JS, `cyber_surface_map`, coverage report    | ≥95% documented endpoints and ≥90% parameters on the corpus; gaps listed                                     |
| A2    | Compiler, rule packs, `cyber_obligations`, `cyber_authz`                        | BOLA/BFLA detected on crAPI; zero false positives on controls; coverage by asset and class                   |
| A3    | Executor adapters (Schemathesis/RESTler, Nuclei, ZAP/Burp import), `cyber_fuzz` | Each adapter returns an oracle and evidence; two-step sequences reproduced in the lab                        |
| A4    | Model roles, variant analysis, chain engine, critic                             | A confirmed finding generates sibling obligations; two-step chains validated; critic reduces false positives |
| A5    | Unknown register in `report`, CI gates                                    | Report shows tested/refuted/unknown; gates enforce no regression                                             |

### Track B: runtime

| Phase | Deliverable                                                       | Acceptance                                                            |
| ----- | ----------------------------------------------------------------- | --------------------------------------------------------------------- |
| B0    | `Runtime` interface, fake, Docker parity                          | Existing Kali tests pass through the interface; no behavior change    |
| B1    | Signed multi-arch toolbox image, auto-config, `doctor`            | No manual build or image-ID edit; signature verified; digest recorded |
| B2    | Linux rootless Podman backend                                     | Scope, network and evidence tests pass without a daemon               |
| B3    | Windows WSL2 backend and installer                                | Fresh Windows machine without Docker Desktop completes an audit       |
| B4    | macOS Lima backend                                                | Same tests; no admin required                                         |
| B5    | Browser sidecar, SSRF listener in runtime, per-engagement network | XSS and SSRF work with a target behind WSL2/VPN                       |
| B6    | MicroVM and remote runner (optional)                              | Untrusted artifact runs isolated; remote burst is opt-in and scoped   |

Implementation status:

- **A0**: scoreboard, pinned corpus, metrics and local baseline are recorded in [scoreboard](scoreboard.md).
- **A1**: ASG schema, OpenAPI/HAR/HTML/JS ingestion, `cyber_surface_map` and the coverage report are implemented; the corpus benchmark is in [attack surface](attack-surface.md).
- **A2**: reviewed rule packs, the deterministic compiler, `cyber_obligations`, the derived coverage cells and append-only unknowns are implemented; `cyber_authz.matrix` implements the bodyless BOLA/BFLA oracle. The loopback laboratory proves supported/refuted, anonymous-as-observation and control-failure behavior. **crAPI was not run**, so the crAPI acceptance and M2/M3 are not claimed. State-changing authorization stays gated behind R2.
- **A3**: operator fuzz profiles, `cyber_fuzz`, Schemathesis and Nuclei adapters, offline ZAP/Burp/RESTler imports and the two-step sequence are implemented. The local proof uses recorded reports and an injected runner. The real engines run only when `OPENCYBER_TEST_KALI_IMAGE` and `OPENCYBER_TEST_FUZZ=1` are set in the image lab, which has not run on the development machine. A3 is read-only and never confirms a finding. See [fuzz](fuzz.md).
- **A4**: the critic verdict gate, deterministic variant analysis, finding conditions, the ordered chain engine, the `cyber_critic`, `cyber_variants` and `cyber_chain` tools and the `cyber-critic` role are implemented. A confirmed finding requires an independent support review for the exact revision, validation and evidence. Variants link current obligations with the same reviewed rule and class on other assets. A chain is `validated` only when every consecutive link has matching predicates and evidence already recorded on an endpoint finding; otherwise it stays `described`. Nothing in A4 sends target traffic, creates findings or claims crAPI. See [advice](advice.md).
- **A5**: `report` carries `obligation_coverage`, the compiled unknown register by asset and class with paginated unknowns, and `coverage_gate`, a pure report-integrity gate. The gate checks cell and total sums, an explicit `compiled` empty state anchored to a separate obligation count, unknown dispositions and independent confirmed reviews. A committed pass fixture and the scoreboard workflow exercise the CLI gate and its unit test. The fixture proves the mechanism: no live corpus was run, and a refuted or unknown cell is not a capability claim. See [coverage gates](coverage.md).
- **Track B B2–B6** are not started in this change.

Dependencies: A3 needs B1. A2 is independent of B. B5 needs A2 for the browser-based classes. A1 can start in parallel with B0.

B5 status: the Docker per-engagement network, its ownership-checked cleanup and the runtime SSRF callback listener are implemented and exercised by a real Docker laboratory. The listener is reachable only from the engagement network, so an external target still needs an operator-provided relay. The browser CDP attach path exists, but no managed Chromium sidecar image is shipped; XSS and SSRF behind WSL2, Lima or a VPN remain gated and are not claimed. Podman, WSL2, Lima and remote refuse per-engagement networking explicitly. See [network controls](network.md).

B6 status: the optional remote runner is implemented as an opt-in SSH backend that reuses the B2 Podman lifecycle and the B1 signed image installer. The operator supplies the host, non-root user, optional port and local identity/known-hosts paths; every Podman argument is POSIX-shell-quoted behind one fixed `ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes` boundary; status and doctor report SSH, remote rootless Podman readiness, image, digest and signature. Only `network: "none"` is available: scoped networking, the per-engagement network and runtime callbacks are refused because no remote network path is proven. The runner is a tier 3 execution boundary, not a microVM: microVM, Firecracker, Kata and gVisor are not implemented, and a remote job does not establish hostile-artifact isolation. A real remote run is gated on an operator-provided host (`OPENCYBER_TEST_REMOTE_HOST`); see [signed runtime](runtime.md#remote-ssh-host).

Integration milestones:

- **M1**: fresh Windows without Docker Desktop runs `cyber_services` and `request`.
- **M2**: crAPI ASG built; obligations compiled; coverage report lists unknowns.
- **M3**: authz matrix finds BOLA/BFLA with zero false positives.
- **M4**: scoreboard gates green; recall and precision recorded.
- **M5**: microVM tier validated with a hostile fixture.

## 8. Acceptance and gates

Global:

- Zero scope violations.
- Zero false positives on healthy controls.
- 100% of confirmed findings reproducible from evidence.
- No target traffic without an asset or obligation, except the bounded crawl that creates assets.
- Unknowns are explicit; no aggregate percentage hides a zero.
- The model cannot change scope, approval, runtime configuration or image reference.

Coverage:

- Surface recall and class recall meet the thresholds agreed in A0.
- Authz matrix detects BOLA/BFLA with zero false positives.
- Stateful and race scenarios are reproduced, not described.
- Every supported class has known-positive and known-negative fixtures.
- The compiled report passes the A5 coverage gates: sums, explicit empty state, dispositions and independent confirmed reviews. A gate failure is not waived by an aggregate percentage.

Runtime:

- No manual image build, no image-ID editing, no Docker Desktop requirement.
- Cold start ≤30 s, warm start ≤2 s, idle shutdown works.
- Signed image verified before execution.
- Tests pass on Linux, Windows and macOS backends.
- Offline bundle installs and runs without a registry.

## 9. Risks and open decisions

| Risk                                  | Mitigation                                                                              |
| ------------------------------------- | --------------------------------------------------------------------------------------- |
| WSL2 blocked by enterprise policy     | Fallback to existing Docker, native tools or remote runner; document the one-time admin |
| Target unreachable from WSL2/Lima NAT | Mirrored networking, host gateway, VPN sidecar, callback relay                          |
| Image too large or slow to pull       | `standard`/ `full` split; lazy pull; cache; publish layer sizes                         |
| Kali rolling rebuild variance         | Pin snapshot or package versions; SBOM; record inventory                                |
| Tool licensing (Burp, CodeQL)         | Operator-provided adapters; never bundle                                                |
| Benchmark overfitting                 | Held-out corpus, rotation, versioned fixtures                                           |
| Model cost                            | Tiered models, budgets, deterministic engines first                                     |
| Browser sidecar complexity            | Ship after B3; host browser fallback                                                    |
| MicroVM complexity                    | Defer to B6; tier 1 is enough for authorized tests                                      |
| Prompt injection from target content  | Treat as data; delimit; no tool calls from target instructions                          |

Open decisions:

| ID  | Decision               | Recommendation                                         |
| --- | ---------------------- | ------------------------------------------------------ |
| O1  | Default backend per OS | Linux Podman, Windows WSL2, macOS Lima                 |
| O2  | Image variants         | `standard` default, `full` on demand                   |
| O3  | Browser sidecar timing | After B3; host fallback until then                     |
| O4  | MicroVM                | Defer to B6; do not block the first release            |
| O5  | Remote runner          | Opt-in only; never default                             |
| O6  | Initial precision gate | 0.9, adjusted with A0 baseline, never lowered silently |
| O7  | Rule-pack ownership    | Security review owns the pack; versioned and hashed    |
| O8  | Burp/CodeQL adapters   | Operator-provided, normalized to SARIF/JSON            |

## 10. References

Repository:

- [Architecture](architecture.md)
- [Toolset design](toolset.md)
- [Implementation plan](plan.md)
- [Coordination and coverage](coordination.md)
- [Web validation](web-validation.md)
- [Kali jobs](kali.md)
- [Network controls](network.md)
- [Evaluation](evaluation.md)

External:

- PTES: <http://www.pentest-standard.org/>
- OWASP WSTG: <https://owasp.org/www-project-web-security-testing-guide/>
- OWASP ASVS: <https://owasp.org/www-project-application-security-verification-standard/>
- OWASP API Security Top 10: <https://owasp.org/API-Security/>
- NIST SP 800-115: <https://csrc.nist.gov/pubs/sp/800/115/final>
- Trail of Bits Testing Handbook: <https://appsec.guide/>
- Project Zero variant analysis: <https://googleprojectzero.blogspot.com/>
- Schemathesis: <https://schemathesis.readthedocs.io/>
- RESTler: <https://github.com/microsoft/restler-fuzzer>
- Nuclei: <https://github.com/projectdiscovery/nuclei>
- Semgrep: <https://semgrep.dev/>
- CodeQL: <https://codeql.github.com/>
- Trivy: <https://trivy.dev/>
- Prowler: <https://prowler.com/>
- WSL2: <https://learn.microsoft.com/windows/wsl/>
- Lima: <https://lima-vm.io/>
- Podman: <https://podman.io/>
- cosign: <https://docs.sigstore.dev/cosign/>
- Syft: <https://github.com/anchore/syft>
