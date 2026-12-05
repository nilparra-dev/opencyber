# CY-10 network controls

Cyber phase agents execute commands only through Kali. The execution hook rejects the host `shell` even if later configuration grants it. Recon, enumeration and reporting keep their narrower tool sets. The ordinary primary agent, third-party plugins and operator processes are outside this isolation boundary.

## Configure scoped jobs

Install the signed image and record the network with `opencyber runtime install --image <digest-pinned reference> --network audit-lab`, or set `network` in the operator's legacy `opencyber-kali.jsonc`. A laboratory build (`opencyber-kali:9`) uses the same legacy fields. See [Kali jobs](kali.md) and [signed runtime](runtime.md). The existing container network must reach the assessment targets. The previous `operator-managed` profile is rejected. `none` remains available without network budgets or nftables.

On Linux rootless Podman, scoped networking is capability-gated. The runtime reports `network: "unsupported"` and refuses `kind: "scoped"` before the admission lock, `reserveNetwork` or any container until the nftables guard is proven by the `fork-runtime-podman` CI spike. `OPENCYBER_PODMAN_SCOPED=1` is the opt-in and defaults to off. Setting it without the proof can make jobs fail at the first nftables command; it cannot widen scope. `network: "none"` is unaffected.

Supply explicit process budgets in the engagement's `rules_of_engagement.network`. These example values are lab settings, not recommended production limits:

```json
{
  "connections_per_second": 2,
  "packets_per_second": 100,
  "bytes_per_job": 1048576,
  "bytes_total": 10485760,
  "duration_ms": 60000
}
```

All fields are positive integers. `bytes_per_job` cannot exceed `bytes_total`. HTTP `max_rps` remains a separate shared request-start budget for HTTP tools and captured browser requests. Arbitrary TCP traffic cannot be counted as HTTP requests.

## Host networking

`network: "host"` is the no-Docker default that `runtime setup` writes on Windows. The job shares the WSL2 VM network
and can reach the target with `nmap`, `nuclei`, `ffuf`, `katana` and the rest of the image. It has no nftables guard,
pinned hosts, byte budget or callback. The engine accepts it only through the free-mode tool path; hardened modes
refuse a host configuration before any container starts. Use a scoped or per-engagement Docker network when you need
destination pinning or budgets.

## Per-engagement network

Docker can derive the isolated network instead of requiring an operator-named one. Record the mode with:

```bash
opencyber runtime install --image <digest-pinned reference> --network engagement
```

The managed configuration stores `{"network":{"kind":"engagement"}}`. The name is derived from the data profile and engagement owner as `opencyber-eng-<32 hex characters>`; no job, tool or model input supplies it. A decoded configuration that includes a `name` beside `kind: "engagement"` is refused.

The engine creates the network with the same ownership labels as a container (`org.opencyber.environment`) plus `org.opencyber.network=engagement` and `org.opencyber.kind=engagement-network`. If a network with the derived name already exists, the engine inspects those labels. It reuses the network only when both the mode label and the engagement/profile identity match; otherwise it refuses the job. It never adopts or deletes a network it did not create.

The resolver, guard and workload attach exactly as they do to an operator-provided scoped network. The resolver joins the engagement network to resolve declared hosts, the guard receives the pinned hosts and installs the complete nftables policy, and the workload shares the guard's network namespace. Budgets, exclusions, resolver deny, connection/packet/byte limits, evidence, cancellation and cleanup are unchanged.

The network is removed after the last OpenCyber container for that owner is stopped. Removal is ownership-checked and idempotent. If a foreign container is still attached (for example, a laboratory target or a target container the operator started), cleanup leaves the network in place and reports `network.removed: false`; it never disconnects or deletes that container. Removing the target and stopping the engagement removes the network. A missing network is reported as `removed: false`, not an error.

The per-engagement mode is Docker-only. The managed configuration rejects it for `backend: "podman"`, `"wsl"`, `"lima"` and `"remote"`, and the engine refuses it before a budget reservation or container if a caller bypasses the configuration. The remote backend also refuses runtime callbacks with an explicit reason because no remote network path is proven. The refusal uses the same reason as the scoped Podman/WSL2/Lima path: their nftables guard, pinned hosts and resolver deny are not proven. `network: "none"` is unaffected.

## Runtime SSRF callback

A `kali_run` job on the per-engagement network may set `"callback": true`. The engine then starts one fixed callback sidecar for that job:

- the same operator-installed toolbox image, with a fixed `python3` HTTP server, fixed port `8080` and fixed network alias `opencyber-callback`;
- a fresh random token per job; only `GET /<token>` is accepted, and the server records the source address of matching requests and nothing else, at most 64 hits;
- the harness-generated URL `http://opencyber-callback:8080/<token>` is placed in the workload environment as `OPENCODE_CALLBACK_URL` and returned in the job result as `callback.url`; the model cannot supply the URL, token, image, network or command;
- a `kali.callback` artifact records the URL and the bounded source list, and the result reports `callback.hits`, `callback.sources` and `callback.evidence`;
- hits are read once, shortly after the command exits. A callback that arrives later is outside this job's evidence window and is not counted.

The target is expected to request the callback. The workload cannot reach the callback through the guard unless the target address is in scope, so the workload should ask the target to fetch the URL, not fetch it itself. The sidecar is removed with the job.

This listener is not a public relay. A target outside the engagement network, behind a VPN or behind WSL2/Lima NAT cannot reach it. For an external target, use an operator-provided relay with a public callback address and record the reachability check; the runtime listener does not create one.

`cyber_web_test.validate` with class `ssrf` still uses the host-side listener described in [web validation](web-validation.md); it is not routed through the runtime callback. That integration would require web validation to run inside or against the engagement network and is not part of B5. The runtime callback is the Kali-job path, and it is real only on Docker.

## Browser isolation

`opencyber-browser.jsonc` now accepts either the existing host executable or an operator-provided CDP endpoint:

```jsonc
{
  "cdp": "http://browser-sidecar:9222",
}
```

The manager uses Playwright `connectOverCDP` instead of launching a host browser. The endpoint must be an absolute `http(s)` or `ws(s)` URL. Cookies, captured HTTP, permissions and evidence behavior are unchanged. An operator can point this at a Chromium sidecar that shares the engagement network; the runtime does not ship or start a Chromium sidecar image in B5. The host executable remains the fallback when no sidecar is available. Changing the executable or endpoint requires a plugin reload.

A real XSS or SSRF test behind WSL2, Lima or a VPN is not claimed. The CDP attach path is implemented and schema-tested; no real sidecar image, WSL2/VPN browser run or XSS-behind-those-networks result exists in this change.

## What was executed

Real Docker on the development Windows machine, with the locally built `opencyber-kali:8` image:

- the new engagement laboratory created two owners, proved deterministic distinct names, checked the ownership labels, started one target per network and ran a job against each target (marker `first` and `second`);
- a foreign target kept its network alive; after the target was removed, `stop` removed the network and a second `stop` was idempotent;
- a same-named unlabelled network was refused, not adopted;
- a target container on the engagement network requested the runtime callback through `OPENCODE_CALLBACK_URL`; the job recorded exactly one token hit from the target's address, and a control route recorded zero hits with a different token;
- the existing real scoped network suite still passed unchanged (allowed IPv4/IPv6, exclusions, redirects, DNS, firewall, quotas and rates).

Gated and not executed here:

- Podman, WSL2, Lima and remote per-engagement networking (refused by design and by unit tests; no real run);
- a target behind WSL2, Lima or a VPN reaching the runtime callback;
- an external relay or public callback address;
- a real Chromium sidecar, real CDP attach, and any XSS or SSRF behind those networks;
- `cyber_web_test` SSRF through the runtime listener (still the host listener).

## Enforcement and evidence

The manager resolves declared hostnames and hostname exclusions in a short-lived resolver container. Failure to resolve an exclusion fails the job. It pins every returned address in the guard's hosts file and records the resolution in evidence. It installs a complete IPv4/IPv6 nftables policy before creating the workload in the guard's network namespace. The guard alone has `NET_ADMIN`; it never executes model-supplied commands. Workloads cannot change the firewall or hosts file. No model credentials or host mounts enter these containers.

Docker's embedded resolver is `127.0.0.11` and the existing loopback deny covers it. Podman uses a routable resolver. On the Podman path the manager reads the guard's `/etc/resolv.conf`, and the policy adds explicit UDP/TCP port 53 deny rules for those nameservers before the allow list. A nameserver that the engagement explicitly declares as a DNS service is left allowed. Docker's policy output is unchanged.

Exclusions precede inclusions, including IP/CIDR exclusions. The policy allows only TCP/UDP to included addresses and networks. It blocks loopback, including Docker's embedded DNS, before destination NAT. Runtime hostname lookups use pinned hosts entries. Explicitly in-scope DNS servers remain ordinary allowed destinations. IPv6 neighbor discovery uses a separate bounded allowance so permitted IPv6 connections work. The policy does not allow incoming listening services or forwarding.

Connection rate limits apply to packets in conntrack's `new` state, including retransmissions and unanswered UDP traffic. Packet rate limits apply to outgoing allowed traffic. Both use a token bucket with a one-packet burst; excess traffic is dropped rather than queued. The byte quota shares one counter across outgoing and incoming IP packets. A packet crossing the quota is dropped. This bounds delivery through the namespace, not bytes a remote peer has already put on the wire. ARP and bounded IPv6 neighbor discovery are link-control traffic outside that quota.

Before network access, SQLite atomically reserves the full `bytes_per_job` against the top-level engagement's `bytes_total`. Different clients and child sessions share that total. Failed jobs, cancellation and restarts do not refund reservations. This conservative accounting avoids promising unused credit after a crash. Increasing the explicit manifest total permits additional work without deleting prior accounting. Export includes the budget row; an operator purge deletes it with the archive. One job per engagement is admitted at a time by the existing Docker lock.

The command deadline is the smallest of the requested timeout, operator ceiling and engagement `duration_ms`. Existing CPU, memory, filesystem and output limits still apply. Each execution records the manifest and configuration, plus `kali.network.policy` with the resolved addresses, nftables rules, budget and cumulative reservation. `kali.network.counters` records terminal kernel counters when the guard remains available. Losing that audit or failing cleanup makes the execution an error. Cancellation still preserves available command output and cleans up containers.

`cyber_fuzz` profile runs use this scoped profile because Schemathesis and Nuclei must reach the target. Offline imports do not start a Kali job. The profile's rate limit is enforced by the engine, while the separate connection, packet and byte budgets still bound the container network.

A job uses the scope snapshot admitted at its start. Stop active work before changing its scope. Addresses behind a permitted host may serve other virtual hosts; an IP firewall cannot distinguish them. These numeric controls do not prove a request is nondestructive, enforce the free-text time window, or interpret `no_dos` as a semantic classifier. They do not cover raw sockets, devices, an allowed remote proxy's onward traffic, or unsupported browser capture paths.

## Storage migration

Archive schema 4 adds `network_budget`; schema 1/2/3 archives migrate in place without replacing notes, tasks or evidence. Earlier binaries reject schema 4. Portable `opencyber-archive-v2` exports gain an additive `network_budget` array. No upstream database migration, public Protocol change or generated client change is involved.

## Verification

`fork-cyber-network.test.ts` uses real Docker, nftables, SQLite and local HTTP/UDP fixtures. It checks permitted IPv4/IPv6, hostname and CIDR exclusions, IPv4-mapped IPv6, redirect blocking, embedded DNS blocking, firewall mutation denial, connection and packet rates, byte exhaustion, job duration, schema migration and shared persistent reservations. `fork-cyber-network-engagement.test.ts` adds the per-engagement network and runtime callback laboratory described above; it is Docker-only and skips when the Podman lane is selected. The Kali suite covers lifecycle, cancellation, output bounds and artifact retention. The real Location suite verifies host-shell rejection under permissive phase-agent configuration.

Run the Core suites with `OPENCYBER_TEST_KALI_IMAGE` set to the rebuilt image ID and `OPENCYBER_TEST_RUNTIME=podman` for the Podman lane. The fork Kali workflow runs both suites on Linux with Docker, including the engagement and callback laboratory. `.github/workflows/fork-runtime-podman.yml` runs them on rootless Podman, attempts the nftables guard spike, and skips the scoped cases explicitly when the spike fails; the scoped refusal gate is still tested. A local Windows/Docker result does not substitute for either CI run. The real Podman scoped result has not been executed on the development machine.

The opt-in live smoke uses a compiled CLI installed into a temporary profile, a real Fireworks model and a synthetic loopback fixture. From `packages/cli`:

```sh
bun script/fork-cyber-live.ts <compiled-binary> <existing-credential-database>
```

It reads only the existing Fireworks API credential, passes it in the CLI process environment and writes no credential into the temporary profile. It uses `accounts/fireworks/models/deepseek-v4p1-flash`, at most eight steps per agent and a four-minute process deadline. Success requires one completed recon task, one HTTP request and one linked evidence artifact. The profile retains transcripts, the database and `result.json` for inspection. This is an opt-in paid model call, not a CI test or model-quality benchmark. The GUI, automatic updater and installer download paths are not exercised.

Local validation on Windows with Bun 1.4.2 passed 102 tests across ten Core files, including real Docker and Chromium fixtures. Root `bun run check` passed lint and all 35 typecheck tasks. The compiled Windows CLI completed the live Fireworks smoke twice, including a copy installed outside the checkout in a separate temporary profile. Both runs recorded exactly one completed recon task, one HTTP request and one linked evidence artifact. The binary build omitted the web UI. Linux CI for this change has not been run locally.

Mechanisms follow the [nftables manual](https://netfilter.org/projects/nftables/manpage.html) and [Docker container options](https://docs.docker.com/engine/containers/run/). The live model ID is published in the [Fireworks model catalog](https://fireworks.ai/models/deepseek-ai/deepseek-v4p1-flash).
