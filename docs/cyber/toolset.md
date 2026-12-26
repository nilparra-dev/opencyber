# OpenCyber audit toolset: design and roadmap

> **Historical record.** The target catalog, risk classes and delivery waves below are kept for design history. The callable catalog is the 11-tool [tool reference](tools.md); see [modes](modes.md) and the [roadmap](roadmap.md) for current behavior.

Status: accepted with the recommendations in section 7 (#81). Implementation status is in section 10. Baseline when proposed: `origin/custom` at `bc43767fcf`.

This document defines the target catalog of tools for authorized security assessments and the rules every tool must follow. It extends the phase plan in [plan.md](plan.md): phases 0 to 6 remain the implemented foundation, and new surface modules are planned here. Work items below use stable IDs (`OC-###`) and are tracked as GitHub issues.

## 1. Goals and non-goals

Goals:

- Support authorized assessments of different kinds of systems: web applications, network services, identity directories, cloud accounts, hosts, source code, dependencies, containers, databases, binaries and operational technology.
- Make every tool declare the target types it accepts, its risk class, its phase, and the evidence it produces.
- Enforce scope, rate limits and permissions in the harness, not in the prompt.
- Return structured results that a model can use with few tokens and few retries.

Non-goals:

- Benchmark and evaluation infrastructure. Those are covered by [evaluation.md](evaluation.md) and the harness guide.
- Post-exploitation, persistence, lateral movement and denial of service. These are risk class R3 and are performed by an operator outside the harness.
- Physical radio and hardware OT testing. These require equipment and a human operator.

## 2. Baseline when proposed

This section records the catalog at `bc43767fcf`, when the plugin registered 22 cyber tools. It is kept as the starting point for the waves below and is not updated. Section 10 tracks what has landed since, and the [tool reference](tools.md) lists the current catalog.

| Tool                                                                                                                                          | Current behavior                                                                                      | Verified limit                                         |
| --------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- | ------------------------------------------------------ |
| `request`, `replay`, `compare`                                                                                                 | HTTP(S) requests with scope, rate limits, evidence and response comparison                            | Web only. `http_discover` is planned                   |
| `cyber_browser`                                                                                                                               | Isolated Chromium identity: navigation, interaction, screenshots, cookie and localStorage checkpoints | No WebSockets, service workers, downloads or popups    |
| `cyber_web_test`                                                                                                                              | Feature-based web test plan                                                                           | Documents work; runs no tests                          |
| `cyber_dns`                                                                                                                                   | A, AAAA, CAA, CNAME, TXT, MX, NS, SOA queries                                                         | No AXFR, SRV or PTR                                    |
| `cyber_services`                                                                                                                              | TCP inventory through an nmap connect scan, IPv4 and IPv6, up to 32 ports                             | No UDP, version detection or scripts                   |
| `cyber_surface`                                                                                                                               | Modules `tls`, `ssh`, `identity`, `cloud`, `mobile`, `binary`, `wireless`, `ot`                       | Each module is narrow. `cloud` covers S3 only          |
| `cyber_artifacts`                                                                                                                             | Analysis of original bytes: literal patterns and asset references                                     | No unpacking or decompilation                          |
| `cyber_code_review`                                                                                                                           | Source snapshots and SARIF import                                                                     | Does not run the analyzer                              |
| `cyber_local_validation`                                                                                                                      | Candidate compared with a healthy control in an offline container                                     | Local laboratory only                                  |
| `kali_run`, `kali_environment`                                                                                                                | Arbitrary `argv` in a Kali container; network `none` by default                                       | No typed inputs, no declared risk, no binary allowlist |
| Governance: `engagement`, `notes`, `cyber_tasks`, `cyber_coverage`, `capabilities`, `findings`, `evidence`, `report`, `subagents` | Provenance, tasks, coverage, findings and reporting                                                   | `findings` has no re-verification action               |

Phase roles (`roles.ts`) currently grant `observe` to recon and enumeration, and the same `assess` set to exploit-web, exploit-net, postex and validate. The exploitation and post-exploitation roles therefore share one tool set, and the phase split is nominal. `cyber-postex` has no tools of its own.

In short, the typed tools are mostly web tools. Work outside the web relies on `kali_run`, where the model writes commands without typed inputs, risk declaration or allowlisting.

## 3. Cross-cutting rules

These rules apply to every tool. They should be in place (W0) before new domain tools are added.

**R-1. Typed targets.** The scope manifest models hosts, CIDR ranges, services and S3 resources. It must support the following target types, each with a named enforcement point:

| Target type              | Example                                               | Enforcement point                                                                          |
| ------------------------ | ----------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| `host`, `cidr`, `domain` | `10.0.0.5`, `10.0.0.0/24`, `app.example.test`         | Kali egress policy; pinned addresses in HTTP (existing)                                    |
| `service`                | `10.0.0.5:445/tcp`                                    | Egress policy per port (existing)                                                          |
| `url`                    | `https://app.example.test/api`                        | HTTP scope (existing)                                                                      |
| `cloud_resource`         | `arn:aws:s3:::bucket`, account, subscription, project | Read-only identity and resource filter before each API call. Network policy does not apply |
| `repo_path`              | Snapshot of a directory                               | No access outside the snapshot                                                             |
| `container_image`        | `registry/repo@sha256:…`                              | Pull by digest only                                                                        |
| `device`                 | Industrial or wireless device address or serial       | Same as `host`; simulator by default                                                       |
| `directory`              | Active Directory domain or organizational unit        | Bounded read-only directory account                                                        |

**R-2. Risk class per action.**

| Class                    | Definition                                                                             | Allowed in                                                                       |
| ------------------------ | -------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| R0, passive or local     | No traffic to targets: file analysis, offline review, declared public OSINT            | `assessment`, `free`                                                             |
| R1, bounded active       | Traffic inside scope with rate limits and no destructive effects: reads, benign probes | `assessment`, `free`                                                             |
| R2, intrusive validation | Test payloads, credential testing, exploitability confirmation                         | Only with an engagement flag and per-action approval. Laboratory only by default |
| R3, impact               | Denial of service, writes, persistence, lateral movement, access to real data          | Not implemented in the harness                                                   |

R2 actions are denied in the internal `development` mode. In assessment mode an R2 action is denied unless the engagement declares it under `rules_of_engagement.validation`, and a declared action needs an operator approval for each action and target (OC-401). Free mode bypasses the ceiling. `review` is retired; OpenCyber exposes only `assessment` and `free`. See [approval.md](approval.md).

**R-3. One decision point.** A single function evaluates (action, target type, risk class, phase, engagement flags) and returns `allow`, `ask` or `deny` before `execute()`. Every decision is written to the audit log, including denials. This replaces the repeated checks in `plugin/fork-cyber.ts` (around lines 180, 239–251 and 531), which currently combine `ForkCyberPolicy.allowed` with `ForkCyberRoles.allowed`.

**R-4. Phase ceilings.** Each phase declares the highest risk class its tools may use.

| Phase               | Ceiling             | Tool families                                            |
| ------------------- | ------------------- | -------------------------------------------------------- |
| `cyber-recon`       | R1                  | Discovery, DNS, stateless HTTP, inventory                |
| `cyber-enum`        | R1                  | Service and identity enumeration without validation      |
| `cyber-exploit-web` | R2, flag required   | Web validation tools                                     |
| `cyber-exploit-net` | R2, flag required   | Service validators                                       |
| `cyber-postex`      | None                | No tools until a VM tier exists with per-action approval |
| `cyber-validate`    | R2, laboratory only | Candidate validation                                     |
| `cyber-code-review` | R0                  | Code, dependencies, secrets, containers (offline)        |
| `cyber-report`      | Read                | Findings, evidence, coverage                             |

**R-5. Typed wrappers over `kali_run`.** Each binary used in Kali is exposed as an action with a fixed `argv` and schema-validated parameters. `kali_run` remains for R0 and R1 work without a wrapper. It uses a binary allowlist and only reaches targets inside scope.

**R-6. Result and error contract.** Every tool returns:

- a short summary, structured fields, and an artifact ID for raw output;
- a truncated preview with `next_offset` for long results;
- an error with a category (`not_configured`, `invalid_input`, `outside_scope`, `target_unreachable`, `budget_exceeded`, `tool_failure`, `refused_by_policy`) and a concrete recovery step.

Parts of this contract exist already (H04 to H07 in the harness guide). New tools must follow it completely.

**R-7. Tool count.** Model performance degrades as the catalog grows. The catalog proposed here adds 9 tools and absorbs 2 (`cyber_dns` and `cyber_web_plan`), for 29 in total. That is above the small-catalog guidance in the research notes. Two decisions reduce it:

- Merge `request`, `replay` and `compare` into one `http` tool with actions (3 to 1), giving 27 tools. Decision D-6.
- Measure tool-call errors per tool with the repeated model matrix before and after each wave.

Every new tool needs a discriminator test and one literal example call in its description, as established in #53.

**R-8. Credentials stay out of the model and the container.** Cloud and directory credentials live in the OpenCyber service with the minimum scope needed by an engagement. Kali receives only what a single action needs. The model sees tool metadata and redacted output, never secret values.

**R-9. External data sources.** Queries to third parties (certificate transparency logs, internet-wide host search services) reveal interest in the target. They run only when the engagement declares passive OSINT as permitted (D-5).

## 4. Tool catalog by domain

"Candidate base" names the tool expected to back an action. None of these has been evaluated yet. Each needs a license check, a maintenance check and a pinned version before it enters the image.

### D1. Discovery

| Action                          | Risk | Target   | Status                   | Candidate base                                  |
| ------------------------------- | ---- | -------- | ------------------------ | ----------------------------------------------- |
| `cyber_discover` `passive_dns`  | R0   | `domain` | New; absorbs `cyber_dns` | dnsutils (present)                              |
| `cyber_discover` `certificates` | R0   | `domain` | New; subject to R-9      | Public certificate transparency query           |
| `cyber_discover` `host_sweep`   | R1   | `cidr`   | New                      | nmap `-sn` (present)                            |
| `cyber_discover` `fingerprint`  | R1   | `url`    | New                      | HTTP client plus a web technology fingerprinter |

### D2. Network services

| Action                       | Risk | Target    | Status       | Candidate base                                                                                                                         |
| ---------------------------- | ---- | --------- | ------------ | -------------------------------------------------------------------------------------------------------------------------------------- |
| `cyber_services` `inventory` | R1   | `service` | Exists (TCP) | nmap (present)                                                                                                                         |
| `cyber_services` `udp_top`   | R1   | `service` | New          | nmap `-sU`; requires privileges, to be evaluated                                                                                       |
| `cyber_services` `version`   | R1   | `service` | New          | nmap `-sV` without scripts                                                                                                             |
| `cyber_services` `probe`     | R1   | `service` | New          | Unauthenticated checks: anonymous FTP, LDAP root DSE, SMB signing, NFS exports, Redis, MongoDB and Elasticsearch information endpoints |
| `cyber_surface` `tls`        | R1   | `service` | Exists       | testssl or sslyze, to be evaluated                                                                                                     |
| `cyber_surface` `ssh`        | R1   | `service` | Exists       | ssh-audit, to be evaluated                                                                                                             |

### D3. Web applications

| Action                                        | Risk | Target   | Status                          | Candidate base                                                                                                                        |
| --------------------------------------------- | ---- | -------- | ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `request`, `replay`, `compare` | R1   | `url`    | Exist                           | —                                                                                                                                     |
| `http_discover`                               | R1   | `url`    | Planned                         | Bounded content discovery with a fixed wordlist and rate limit (e.g. ffuf)                                                            |
| `cyber_browser`                               | R1   | `url`    | Exists                          | Chromium                                                                                                                              |
| `cyber_web_test` `openapi`                    | R0   | artifact | New                             | Local schema analysis                                                                                                                 |
| `cyber_web_test` `graphql`                    | R1   | `url`    | New                             | Controlled schema introspection                                                                                                       |
| `cyber_web_test` `jwt`                        | R0   | artifact | New                             | Offline token analysis                                                                                                                |
| `cyber_web_test` `access_matrix`              | R1   | `url`    | New; partly in `identity` today | HTTP with two or three identities                                                                                                     |
| `cyber_web_test` `validate`                   | R2   | `url`    | New                             | Per-class validators: SQL injection, XSS, SSRF, open redirect, path traversal, command injection (e.g. sqlmap, browser-confirmed XSS) |
| `cyber_web_test` `plan`                       | R0   | `url`    | New; absorbs `cyber_web_plan`   | —                                                                                                                                     |

Validation oracles must be deterministic: a canary, an echoed value or a measured difference. The appearance of a string in a response is not an oracle. SSRF is confirmed by a callback to a server inside the scope.

### D4. Identity and directory (VM or lab tier)

| Action                              | Risk | Target          | Status                   | Candidate base                                                        |
| ----------------------------------- | ---- | --------------- | ------------------------ | --------------------------------------------------------------------- |
| `cyber_directory` `ldap_enum`       | R1   | `directory`     | New                      | ldapsearch, enum4linux-ng, to be evaluated                            |
| `cyber_directory` `kerberos_config` | R1   | `directory`     | New                      | Configuration only: accounts without pre-authentication, exposed SPNs |
| `cyber_directory` `password_policy` | R1   | `directory`     | New                      | Policy read                                                           |
| `cyber_directory` `adcs_templates`  | R1   | `directory`     | New                      | Template read                                                         |
| `cyber_directory` `collect`         | R1   | `directory`     | New                      | Read-only collection, to be evaluated                                 |
| `cyber_directory` `auth_test`       | R2   | `directory`     | New; disabled by default | Allowlisted accounts and lockout-aware pacing                         |
| `cyber_directory` `crack`           | R2   | Supplied hashes | New; disabled by default | Only hashes supplied for the engagement                               |

### D5. Cloud

| Action                       | Risk | Target           | Status | Candidate base                                                 |
| ---------------------------- | ---- | ---------------- | ------ | -------------------------------------------------------------- |
| `cyber_surface` `cloud` (S3) | R1   | `cloud_resource` | Exists | —                                                              |
| `cyber_cloud` `iam_analyze`  | R0   | artifact (JSON)  | New    | Offline analysis of exported policies                          |
| `cyber_cloud` `iac_scan`     | R0   | `repo_path`      | New    | checkov or similar, to be evaluated                            |
| `cyber_cloud` `inventory`    | R1   | `cloud_resource` | New    | Provider CLI with a read-only audit identity                   |
| `cyber_cloud` `config_audit` | R1   | `cloud_resource` | New    | prowler or ScoutSuite, to be evaluated                         |
| `cyber_cloud` `k8s_rbac`     | R1   | `cloud_resource` | New    | Read-only kubeconfig; kubescape or kube-bench, to be evaluated |

Cloud enforcement relies on identity and resource filtering. Kali needs an allowlist of provider API endpoints, which is separate from target addresses.

### D6. Hosts

| Action                         | Risk | Target   | Status        | Candidate base                                                                |
| ------------------------------ | ---- | -------- | ------------- | ----------------------------------------------------------------------------- |
| `cyber_host` `audit`           | R1   | `device` | New (VM tier) | Benchmark-style configuration checks through a read-only SSH or WinRM account |
| `cyber_host` `privesc_config`  | R1   | `device` | New (VM tier) | SUID, capabilities, sudoers, cron and service permissions. No exploitation    |
| `cyber_host` `patch_inventory` | R0   | artifact | New           | Installed packages matched against a pinned advisory database                 |

### D7. Source code, dependencies and secrets

| Action                             | Risk           | Target      | Status | Candidate base                                                                               |
| ---------------------------------- | -------------- | ----------- | ------ | -------------------------------------------------------------------------------------------- |
| `cyber_code_review` `snapshot`     | R0             | `repo_path` | Exists | —                                                                                            |
| `cyber_code_review` `sast`         | R0             | `repo_path` | New    | semgrep (SARIF import exists)                                                                |
| `cyber_code_review` `sca`          | R0             | `repo_path` | New    | Lockfiles matched against a pinned advisory database (osv-scanner or grype, to be evaluated) |
| `cyber_code_review` `secrets`      | R0             | `repo_path` | New    | gitleaks over the snapshot and its history; redacted output                                  |
| `cyber_code_review` `import_sarif` | R0             | artifact    | Exists | —                                                                                            |
| `cyber_local_validation`           | R2, laboratory | `repo_path` | Exists | —                                                                                            |

### D8. Containers

| Action                              | Risk | Target            | Status | Candidate base                                |
| ----------------------------------- | ---- | ----------------- | ------ | --------------------------------------------- |
| `cyber_container` `image_scan`      | R0   | `container_image` | New    | trivy or grype with a pinned offline database |
| `cyber_container` `dockerfile_lint` | R0   | `repo_path`       | New    | hadolint                                      |
| `cyber_container` `runtime_review`  | R0   | artifact (JSON)   | New    | Analysis of exported `docker inspect` output  |
| `cyber_container` `pull`            | R1   | `container_image` | New    | Pull by digest from a registry in scope       |

### D9. Binaries, mobile and firmware

| Action                         | Risk           | Target   | Status   | Candidate base                           |
| ------------------------------ | -------------- | -------- | -------- | ---------------------------------------- |
| `cyber_surface` `mobile` (APK) | R0             | artifact | Exists   | aapt (present)                           |
| `cyber_surface` `binary` (ELF) | R0             | artifact | Exists   | binutils (present)                       |
| `cyber_binary` `pe`            | R0             | artifact | New      | To be evaluated                          |
| `cyber_binary` `firmware`      | R0             | artifact | New      | binwalk, isolated                        |
| `cyber_binary` `dynamic`       | R2, laboratory | artifact | Deferred | Execution in a container without network |

### D10. Databases

| Action                           | Risk | Target    | Status                   | Candidate base                              |
| -------------------------------- | ---- | --------- | ------------------------ | ------------------------------------------- |
| `cyber_database` `unauth_check`  | R1   | `service` | New                      | Official client per engine, to be evaluated |
| `cyber_database` `config_review` | R0   | artifact  | New                      | Exported configuration                      |
| `cyber_database` `auth_test`     | R2   | `service` | New; disabled by default | Same controls as directory `auth_test`      |

### D11. Wireless and operational technology

| Action                                  | Risk | Target   | Status               |
| --------------------------------------- | ---- | -------- | -------------------- |
| `cyber_surface` `wireless` (PCAP)       | R0   | artifact | Exists               |
| `cyber_surface` `ot` (Modbus simulator) | R1   | `device` | Exists               |
| Live radio and physical OT              | —    | —        | Out of harness scope |

### D12. Validation

| Action                                                 | Risk | Target                     | Status                                                 |
| ------------------------------------------------------ | ---- | -------------------------- | ------------------------------------------------------ |
| Validator contract: pre-state, action, oracle, cleanup | R2   | Per validator              | New. Shared by `validate` and `cyber_local_validation` |
| `findings` `retest`                                    | R1   | Same target as the finding | New. Re-runs the finding's validator to confirm a fix  |

### D13. Governance

| Element                                                                                                 | Status  | Change                                                  |
| ------------------------------------------------------------------------------------------------------- | ------- | ------------------------------------------------------- |
| `engagement`                                                                                            | Exists  | Expanding scope requires operator approval              |
| `cyber_tasks`, `cyber_coverage`, `capabilities`, `notes`, `evidence`, `report`, `subagents` | Exist   | No catalog change                                       |
| `findings`                                                                                              | Exists  | Add `retest`                                            |
| R2 approval                                                                                             | New     | Reuse the upstream `ask` permission flow for R2 actions |
| Audit log                                                                                               | Partial | Record decisions denied by the matrix                   |

## 5. Delivery waves

Each wave ends with the positive and negative laboratory fixtures for its domains and a repeated model matrix run. A wave is complete when its acceptance criteria pass, not when its tools exist.

| Wave                                     | Purpose                                                                     | Work items       |
| ---------------------------------------- | --------------------------------------------------------------------------- | ---------------- |
| **W0** Foundations                       | Make scope, risk and decisions explicit before adding tools                 | OC-101 to OC-108 |
| **W1** R0 and R1 without a VM            | Complete web, discovery, code, container and offline cloud coverage         | OC-201 to OC-207 |
| **W2** VM tier, directory and live cloud | Host, directory, live cloud and database checks with read-only identities   | OC-301 to OC-307 |
| **W3** R2 with approval                  | Validation and credential testing, disabled by default outside laboratories | OC-401 to OC-405 |

### Work items

| ID     | Work item                                                                                                           | Depends on     |
| ------ | ------------------------------------------------------------------------------------------------------------------- | -------------- |
| **W0** |                                                                                                                     |                |
| OC-101 | Typed targets in the scope manifest (R-1), with a test per target type                                              | —              |
| OC-102 | Risk class on every tool action; decision function (R-2, R-3)                                                       | OC-101         |
| OC-103 | Phase ceilings; remove duplicated permission checks (R-4)                                                           | OC-102         |
| OC-104 | Binary allowlist for `kali_run`; typed wrapper pattern (R-5)                                                        | OC-102         |
| OC-105 | Error categories and result contract (R-6)                                                                          | —              |
| OC-106 | `findings retest` action                                                                                            | OC-102         |
| OC-107 | Audit log records denied decisions                                                                                  | OC-102         |
| OC-108 | Decide tool consolidation (D-6) with measurements from the matrix                                                   | —              |
| **W1** |                                                                                                                     |                |
| OC-201 | `http_discover`: bounded content discovery                                                                          | OC-102, OC-105 |
| OC-202 | `cyber_web_test`: `openapi`, `graphql`, `jwt`, `plan`                                                               | OC-102, OC-105 |
| OC-203 | `cyber_discover`: `passive_dns` (absorbs `cyber_dns`), `host_sweep`, `fingerprint`, `certificates` (subject to D-5) | OC-101, OC-102 |
| **W2** |                                                                                                                     |                |
| OC-301 | Laboratory VM tier: Windows directory and Linux hosts, reproducible from code                                       | W1             |
| OC-302 | `cyber_host`: `audit`, `privesc_config`, `patch_inventory`                                                          | OC-301, OC-307 |
| OC-303 | `cyber_directory`: `ldap_enum`, `kerberos_config`, `password_policy`, `adcs_templates`, `collect`                   | OC-301, OC-307 |
| OC-304 | `cyber_cloud` live actions: `inventory`, `config_audit`, `k8s_rbac`                                                 | OC-307         |
| OC-305 | `cyber_database`: `unauth_check`, `config_review`                                                                   | OC-104         |
| OC-306 | `cyber_binary`: `pe`, `firmware`                                                                                    | OC-104         |
| OC-307 | Credential brokering for cloud and directory identities (R-8)                                                       | OC-101         |
| **W3** |                                                                                                                     |                |
| OC-401 | R2 approval flow using the `ask` permission path                                                                    | OC-102, OC-107 |
| OC-402 | `cyber_web_test` `validate` with per-class oracles                                                                  | OC-401, OC-405 |
| OC-403 | `cyber_directory` `auth_test` and `crack`; disabled by default                                                      | OC-401, OC-307 |
| OC-404 | `cyber_database` `auth_test`; disabled by default                                                                   | OC-401, OC-307 |
| OC-405 | Validator contract and canary oracles, shared with `cyber_local_validation`                                         | OC-401         |

## 6. Definition of done for a tool

A tool is complete when all of the following hold:

- Its actions are typed with a schema. Its description contains one literal example call, and a test covers the action discriminator.
- Its target types and risk class are declared, and the decision function is tested.
- A decision of `deny` produces zero network traffic. This is tested, not assumed.
- It has one positive and one negative laboratory fixture with a known outcome.
- Its output follows R-6: summary, structured fields, artifact reference, `next_offset` for long results, categorized errors.
- Model-visible output contains no secret values.
- It is documented in a `fork-cyber-*.md` guide.
- It is fork-owned code, so it needs no ledger entry. Any change to upstream files requires a ledger row under `FORK.md` section 7.

## 7. Open decisions

Each decision was accepted with its recommendation (#81). Outcomes:

- **D-1** applied in #55: the scope manifest validates all ten kinds and records six. `repo_path` and `container_image` are refused by manifests until OC-205 and OC-206 record them.
- **D-2** applied in #57 and extended by OC-401: R2 is refused outside assessment mode. Inside it, only actions the engagement declares run, each after an operator approval for that action and target.
- **D-3** kept: the VM tier waits for the W1 milestone.
- **D-4** kept as the design: credential custody belongs to the OpenCyber service. OC-307 is built, with the exceptions named in section 10.
- **D-5** kept as the design: passive OSINT needs an engagement declaration. OC-203 will check it before `certificates`.
- **D-6** deferred: the three `http_*` tools stay separate until OC-108 measurements exist. Measuring needs model runs, and those need a budget decision.
- **D-7** accepted: W2 and W3 issues stay public. They hold acceptance criteria, not exploit payloads. Review any detail beyond that before publishing it.

| ID  | Decision                                   | Recommendation                                                                                                       |
| --- | ------------------------------------------ | -------------------------------------------------------------------------------------------------------------------- |
| D-1 | Target types in W1                         | `host`, `cidr`, `domain`, `url`, `repo_path`, `container_image`. Cloud and directory targets move to W2              |
| D-2 | Credential testing (R2)                    | Outside the harness by default. Inside it only with per-action approval and a fixed list                             |
| D-3 | Timing of the VM tier                      | After W1, once the laboratory has a reproducible build                                                               |
| D-4 | Custody of cloud and directory credentials | OpenCyber service, never the Kali container                                                                          |
| D-5 | Passive OSINT                              | Allowed only when the engagement declares it                                                                         |
| D-6 | Merging `http_*` into one tool             | Decide with the repeated model matrix results from OC-108                                                            |
| D-7 | Public visibility of W2 and W3 content     | The repository is public (`FORK.md` section 2.1). Keep W3 details in a private tracker, or publish them after review |

## 8. Verification and risks

- **Licenses and maintenance.** Every candidate base is checked for license, maintenance status and a pinned version before it enters the image.
- **Unverified candidates.** Candidate bases marked "to be evaluated" must not be used until the laboratory validates them.
- **False positives.** A finding is confirmed only by its deterministic oracle. Tool output alone is an observation.
- **Scope enforcement.** Network scope is enforced at egress. Cloud and directory scope is enforced by identity and resource filters. Each enforcement point has its own tests.
- **Reproducibility.** Laboratory targets are built from code and images pinned by digest. A run is reproducible from its recorded configuration, not from its transcript.
- **Model performance.** Tool count and schema complexity are measured with the repeated model matrix in [harness.md](harness.md) before and after each wave.

## 9. Tracking

- This document is the design source of truth. Changes to scope or risk classes are made here through a pull request.
- Each work item (`OC-###`) is one GitHub issue titled with its ID, for example `OC-101: typed targets in the scope manifest`. The issue links to its section of this document.
- The wave is a GitHub milestone (W0 to W3). Dependencies are recorded as linked issues.
- Pull requests reference their issue with `Refs #<n>`, and the title follows the repository convention `type(scope): summary`.
- Open decisions (D-1 to D-7) are tracked in a single issue, and each decision is closed by updating this document.

## 10. Implementation status

Updated with each merge. "Done" means the acceptance criteria in the work item's issue are met, with exceptions named below.

| ID     | Status                   | Change                                                                                                                                                                                                                                                                                                               |
| ------ | ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| OC-101 | Done                     | #55, PR #83: typed targets in the scope manifest                                                                                                                                                                                                                                                                     |
| OC-102 | Done                     | #57, PR #84: risk class per action and one decision function                                                                                                                                                                                                                                                         |
| OC-103 | Done                     | #61, PR #94: phase risk ceilings; exploitation phases split their surfaces; post-exploitation has no tools                                                                                                                                                                                                           |
| OC-104 | Done                     | #60: `kali_run` admits only allowlisted bare names (`kali-allowlist.ts`, image version 5); refusals are `binary_not_allowlisted` decisions. Wrapper pattern documented in `../guides/kali.md` with `cyber_services` as reference                                                                                     |
| OC-105 | Done                     | #58, PR #86 and PR #100: seven shared categories, recovery steps and the `kind` mapping; bounded previews with `next_offset` for `kali_run` and `cyber_services`, tested in `fork-kali.yml`. Tool-specific recovery text is kept by exception (see below)                                                            |
| OC-106 | Done                     | #62, PR #95: `finding_retest` (R1) replays a finding's HTTP evidence and links each execution; a separate tool, not an action of `findings`                                                                                                                                                                          |
| OC-107 | Done                     | #63, PR #85: append-only decision log, including denials                                                                                                                                                                                                                                                             |
| OC-108 | Open                     | #59. Needs a model budget decision                                                                                                                                                                                                                                                                                   |
| OC-201 | Done                     | #64, PR #87: `http_discover`                                                                                                                                                                                                                                                                                         |
| OC-202 | Done                     | #65, PR #88: `cyber_web_test` with openapi, jwt, graphql and plan. The duplicate `cyber_web_plan` tool was removed in Track 3                                                                                                                                                                                        |
| OC-203 | Done                     | #66: `cyber_discover` with `passive_dns` (absorbs `cyber_dns`), `certificates` (declared passive OSINT, D-5), `host_sweep` (scoped Kali) and `fingerprint`. Exception: names beyond 200 in `certificates` stay in the artifact, with no offset action. See `../guides/discovery.md`                                  |
| OC-204 | Partial                  | #67 (closed) and branch `cyber-probes-remaining`: `version`, `probe` (redis_info, elasticsearch_root, ldap_root_dse, smb_signing, nfs_exports, mongodb_build_info), `udp_top` (not_configured, no raw sockets). Open: anonymous FTP, which is an authentication attempt and needs an operator decision on risk class |
| OC-205 | Partial                  | #68: `secrets` (PR #92), `sast` (pinned Semgrep 1.178.0 in the Kali image, curated rules, network none), `sca` (pinned advisory snapshot contract). Open: a licensed advisory database and a broader Semgrep rule pack, both decisions                                                                               |
| OC-206 | Partial                  | #69: `dockerfile_lint` and `runtime_review` (PR #96), `pull` (R1, digest only, registry in scope, local registry lab), `image_scan` (advisory snapshot contract). Open: the advisory database decision                                                                                                               |
| OC-207 | Done                     | #70: `iam_analyze` (PR #93) and `iac_scan` (Checkov 3.3.26 pinned in the Kali image, snapshot files only, network none)                                                                                                                                                                                              |
| OC-301 | Partial                  | Linux half in `fork-lab/linux-host/` (base image pinned by digest, egress denied, teardown tested). Open: Windows directory and the VM tier, which need a Windows VM                                                                                                                                                 |
| OC-302 | Partial                  | `cyber_host` `audit` and `privesc_config` over SSH with a `host_login` lease, tested against the Linux lab. Open: `patch_inventory`, which needs the advisory database decision                                                                                                                                      |
| OC-303 | Partial                  | `cyber_directory` `ldap_enum`, `password_policy` and `collect` with an OpenLDAP lab; StartTLS credential binds verify the server certificate by default. Open: Active Directory labs (Windows VM), private CA installation and certificate pinning                                                     |
| OC-304 | Partial                  | `cyber_cloud` `inventory`, `config_audit` and `k8s_rbac`: read-only GET requests, scope checked before every call. The laboratory is a local fixture. Open: the live-account laboratory, which needs a provisioned account                                                                                           |
| OC-305 | Done                     | #76: `cyber_database` `unauth_check` and `config_review`, with redis and elasticsearch laboratories                                                                                                                                                                                                                  |
| OC-306 | Done                     | `cyber_binary` `pe` (pefile) and `firmware` (binwalk), both R0, network none, nothing executed. `dynamic` is deferred (R2)                                                                                                                                                                                           |
| OC-307 | Done, with one exception | #72: sealed storage and schema 10 (#108), the operator script (#109), the lease decision (#111), Kali delivery and output replacement (#112), `cyber_credentials list` (#113), and wrapped base64 in output replacement (this PR). Exception: web identities (decision 4), named in `../guides/credentials.md`       |
| OC-401 | Done                     | #78: engagement declaration, operator approval, approvals that expire after 10 minutes. See ../guides/approval.md                                                                                                                                                                                                    |
| OC-402 | Done, with limits        | `validate` for open_redirect, path_traversal, sql_injection, command_injection, xss (browser canary) and ssrf (callback in scope). Limits are named in `../guides/web-validation.md`                                                                                                                                 |
| OC-403 | Partial                  | `cyber_directory` `auth_test` (one simple bind per call, 3 attempts per label and host in 30 minutes) and `crack` (supplied hashes only). Open: `john` is not in the image, and operators cannot import hash sets or wordlists yet                                                                                   |
| OC-404 | Partial                  | `cyber_database` `auth_test` (R2, disabled by default; one attempt per label and target each minute, three in thirty minutes). Redis is a real lab; elasticsearch is a protocol stand-in. Open: a real engine laboratory for Elasticsearch                                                                                                                                                             |
| OC-405 | Done                     | #79: one validator record (`validation.ts`) for `cyber_local_validation`: pre-state, action, oracle result, cleanup and effects. Failed runs and cleanup are unknown effects, never a reproduction                                                                                                                   |

Track A added the coverage layer after this catalog: A1 `cyber_surface_map`; A2 `cyber_obligations` and `cyber_authz`; A3 `cyber_fuzz`; A4 `cyber_critic`, `cyber_variants` and `cyber_chain`. A5 adds no tool: it extends `report` with the compiled unknown register and its coverage gate. Phase 3 retired `cyber_surface_map`, `cyber_obligations`, `cyber_critic`, `cyber_variants` and `cyber_chain`; their tables and report projections remain readable. The current catalog is 11 native tools: `engagement`, `notes`, `evidence`, `findings`, `report`, `capabilities`, `request`, `replay`, `compare`, `sequence` and `proxy`. Phase 3 also retired every Kali-backed and analyzer tool including `kali_run`, `kali_environment`, `cyber_services`, `cyber_surface`, `cyber_host`, `cyber_directory`, `cyber_database`, `cyber_artifacts`, `cyber_binary`, `cyber_code_review`, `cyber_local_validation`, `cyber_cloud`, `cyber_container` and `cyber_supply_chain`; stored evidence stays verifiable and historical findings, checks, analyzer reports and provenance remain readable without Kali, Docker, Podman or WSL installed. The [tool reference](tools.md) is authoritative, [advice](advice.md) covers the A4 roles, variants, chains and critic, and [coverage gates](coverage.md) covers A5.

Deviations from the tables above, recorded where they were made:

- `compare` is R0. Its description states it makes no network activity; the table grouped it with R1.
- `cyber_dns` is R0, and it queries the operator's resolver for an authorized name.
- `kali_run` is R1 even though its argv is free-form. OC-104 narrows it to the allowlisted binaries; none of them contacts a network.
- `cyber_surface` `cloud.policy` and `binary.elf` are R0, because they read a local artifact.
- The `plan` action of `cyber_web_test` builds the pending feature test plan; the duplicate `cyber_web_plan` tool was removed in Track 3.
- OC-105 keeps tool-specific recovery text in `coordination.ts`, `store.ts`, `discovery.ts`, `dns.ts`, `http.ts`, `web-test.ts`, `web-validation.ts`, `finding-retest.ts`, `scope.ts`, `environment.ts`, `services.ts`, `local-validation.ts`, `artifact-validation.ts`, `container-review.ts`, `cloud-analysis.ts` and `plugin/fork-cyber.ts`. Each of those steps names something concrete for that failure, such as which task revision to read or which Dockerfile to select, and a generic category step would drop it. A failure still carries its category, so the shared vocabulary is unchanged; only its recovery text differs.
