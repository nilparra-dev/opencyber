# Fuzz executors (A3)

> **Historical record.** The fuzz executor tool is retired; stored profiles, reports and evidence remain readable through `evidence` and `report`. See the [tool reference](tools.md).

The `cyber_fuzz` tool is retired in Phase 3; no current native tool runs fuzz profiles or records new import/sequence actions. Stored fuzz executions, observations, imported scanner reports and provenance remain readable through `evidence` and `report`. The mechanism record below is historical.

This is the A3 deliverable of [coverage and runtime](coverage-runtime.md): operator-owned fuzz profiles, the
`cyber_fuzz` tool, Schemathesis and Nuclei adapters, offline ZAP/Burp/RESTler imports, and a two-step
confirmation. The model picks a profile id. It never supplies argv, a template path, an engine version, a flag or
an image.

Status: implemented and tested with recorded reports and an injected runner. The real Schemathesis and Nuclei
binaries are exercised only by the gated image lab in `.github/workflows/fork-kali.yml` and
`.github/workflows/fork-runtime.yml`. That lab has not run on this machine: there is no Docker daemon here.
This page is a mechanism description, not a capability claim for any target.

## What A3 does not do

- It does not confirm findings. A Schemathesis failure, a Nuclei template match and an imported scanner result are
  observations.
- It does not fuzz state-changing operations. Profiles declare `mode: "read_only"` and only `GET`, `HEAD` or
  `OPTIONS`. The built-in Schemathesis profile uses GET.
- It does not execute RESTler. RESTler reports are an offline import.
- It does not chain findings. The sequence action is one recorded observation plus one bodyless GET. The general
  chain engine is A4; see [advice](advice.md).
- It does not write coverage cells or findings. Historical `cyber_obligations.complete` rows remain readable;
  no current tool completes obligations.

## Operator profiles

The profile file lives in the operator configuration directory, next to the other cyber configuration:

```
<OPENCODE_CONFIG_DIR>/cyber/opencyber-fuzz.jsonc
```

A missing file uses the two reviewed built-ins. A present file must decode strictly. Unknown keys are rejected, so
an accidental `argv`, `args`, `command`, `flags`, `image`, `template` or `templates` field cannot ride
along with a valid profile.

```jsonc
{
  "format": "opencyber-fuzz-profiles-v1",
  "version": 1,
  "profiles": [
    {
      "id": "api-readonly",
      "version": 1,
      "engine": "schemathesis",
      "engine_version": "3.39.16",
      "mode": "read_only",
      "methods": ["GET"],
      "limits": {
        "max_examples": 10,
        "max_requests": 50,
        "max_rps": 5,
        "timeout_ms": 60000
      },
      "reviewed_by": "OpenCyber security review",
      "reviewed_at": "2026-11-30",
      "sha256": "<sha256 of the canonical profile without this field>"
    }
  ]
}
```

Rules enforced by the loader:

- `engine` is `schemathesis` or `nuclei`.
- `engine_version` must equal the pinned image version: `3.39.16` or `3.11.1`.
- `mode` is `read_only`. `state_changing` is not a valid value.
- `methods` is a non-empty subset of `GET`, `HEAD` and `OPTIONS`. A Nuclei profile declares exactly GET.
- A Schemathesis profile requires `limits.max_examples` and no `template_set`.
- A Nuclei profile requires `template_set: "opencyber-readonly-v1"` and no `max_examples`.
- `sha256` is required. It is the SHA-256 of the canonical JSON of the profile without the `sha256` field. Keys are
  sorted recursively. Arrays keep their order. A mismatch is refused as hash drift.
- Duplicate ids are refused. A profile that replaces a built-in cannot move to a lower version.
- The operator file adds to the built-ins or replaces one by id. The model only selects an id.

The built-ins are:

| Id | Engine | Version | Limits | SHA-256 |
| --- | --- | --- | --- | --- |
| `api-readonly` | Schemathesis | 3.39.16 | 10 examples, 50 requests, 5 rps, 60 s | `9eafb61b2f16df34bc9b6bc7735d98b063f5a3117e434293b50f42d00ead2699` |
| `web-readonly` | Nuclei | 3.11.1 | 100 requests, 5 rps, 60 s | `ae33c0da55e8f10f187a8bc6d20d17cac22bfb5b31146e465d0bca7526d48a43` |

Both are frozen in memory and reviewed. The test suite hard-codes their hashes, so an accidental edit fails.

## Profile runs

Input:

```json
{
  "action": "profile",
  "profile": "api-readonly",
  "target": "http://127.0.0.1:8080",
  "artifact": "<OpenAPI artifact id>",
  "obligation": "<optional obligation id>"
}
```

Before anything is written, the tool checks the role, the worker claim, the optional obligation claim, the profile
id, the target URL against the engagement manifest, the scoped network and the engagement network budgets. A
Schemathesis run also reads the OpenAPI artifact and rejects anything over 2 MiB. The artifact must belong to the
same engagement.

The model cannot send a target outside scope, add an artifact path, or choose an image. A profile run against a URL
uses the configured scoped Kali network because the engine must reach the target. Offline imports never start a
Kali job.

### Fixed Schemathesis command

The executor builds this argv from the profile. There is no model string in it.

```
/opt/opencyber/venv/bin/schemathesis run /work/schema.json
  --base-url <target>
  --checks all
  --hypothesis-max-examples <limits.max_examples>
  --hypothesis-seed 0
  --workers 1
  --max-failures 10
  --rate-limit <limits.max_rps>/s
  --request-timeout <derived, at most 5000>
  --method <anchored profile methods>
  --junit-xml /work/schemathesis.xml
  --no-color
```

Schemathesis 3.39.16 names the example cap `--hypothesis-max-examples`. The A3 plan calls it `--max-examples`; the
pinned engine's real flag is used here.

The JUnit report is parsed into observations. Method and path come from the testcase name. The check comes from the
failure body. The HTTP status comes from the `[500]` line. The response body after that line and the
`Reproduce with:` command are hashed separately. The summary carries only those hashes.

Oracle:

- `reproduced` when every failure has method, path, check, status, a request hash and a response hash.
- `not_reproduced` when the run recorded no failing check.
- `inconclusive` when the report is malformed or truncated, or a failure lacks the reproduction data.

### Fixed Nuclei command

```
nuclei -target <target>
  -t /opt/opencyber/nuclei-templates/templates
  -jsonl -o /work/nuclei.jsonl
  -rl <limits.max_rps>
  -timeout <derived, 1 to 30 seconds>
  -retries 0
  -ni
  -duc
  -nc
```

The template directory is fixed and curated. `-ni` disables interactsh, `-duc` disables the update check and
`-nc` disables color. There is no community template download, no headless mode and no payload set.

JSONL lines are parsed into observations with template id, severity, matched path, matcher name and, when the
report includes them, request/response hashes. Query strings are removed from the summary. A template match returns `observed`; no match returns
`not_observed`; malformed or truncated JSONL returns `inconclusive`. A Nuclei match is not a confirmed
vulnerability.

### Engine check

Both engines run through a fixed Python wrapper. It reads `/opt/opencyber/fuzz-versions.txt` and, for Nuclei,
`/opt/opencyber/nuclei-templates/manifest.json`. If the image engine version or template-set id does not match the
profile, the wrapper writes an error to `/work/fuzz-engine.json` and exits before running the engine. The wrapper
also writes the exact argv it executed and the engine's real exit code. Schemathesis exit 1 (checks failed) is
mapped to a successful job. Any other unexpected exit is an error.

The action execution is `cyber_fuzz`. The Kali engine job is a separate `kali_run` execution. Its raw report,
stdout, stderr and `fuzz-engine.json` stay in private artifacts. The action summary is the evidence returned to
the model.

## Offline imports

```json
{
  "action": "import",
  "source": "zap",
  "artifact": "<recorded report artifact id>"
}
```

`source` is `zap`, `burp` or `restler`. The tool reads the artifact, rejects anything over 2 MiB, and parses
the recorded report. It sends no target traffic and starts no Kali job. The oracle is always `not_available`,
because the importing tool did not run the check and the report is not proof. The limitations say so.

Supported shapes:

- ZAP JSON: `site[].alerts[].instances[]` with URI, method and optional request/response bodies.
- Burp XML: `issues/issue` with host, path, severity, confidence and base64 request/response.
- RESTler JSON: an array, or `bugs`, `results` or `issues` arrays with optional request and response objects.

A malformed report fails the action with an input or evidence error. A partially truncated report records parse
errors in the summary. Missing lines are never treated as no findings.

## Two-step sequence

```json
{
  "action": "sequence",
  "observation": "<completed cyber_fuzz summary artifact id>",
  "confirmation": {
    "url": "http://127.0.0.1:8080/observed",
    "marker": "OPENCYBER-FUZZ-MARKER"
  }
}
```

Step 1 is a recorded `cyber_fuzz` profile summary, or the latest completed run of a profile id. The summary must
contain at least one observation and a usable oracle (`reproduced` or `observed`). Step 2 is one in-scope
bodyless GET with a marker. The URL is authorized before the action execution is written.

Results:

- `supported` when step 1 is usable and step 2 returns 2xx with the marker.
- `refuted` when step 1 is usable and step 2 returns 2xx without the marker.
- `inconclusive` when step 1 has no usable oracle, or step 2 returns a non-2xx status.

The summary includes both evidence ids: the step 1 summary artifact and the step 2 HTTP output artifact. A transport
failure is an explicit error, not a refutation.

This is the A3 lab proof, not a general chain engine. It does not compose findings, add authentication, follow
redirects or change state.

## Observations and evidence

Every action returns the `opencyber-fuzz-v1` summary:

```json
{
  "format": "opencyber-fuzz-v1",
  "action": "profile",
  "profile": { "id": "api-readonly", "sha256": "..." },
  "engine": "schemathesis",
  "version": "3.39.16",
  "profile_sha256": "...",
  "target": "http://127.0.0.1:8080",
  "observations": [
    {
      "source": "schemathesis",
      "method": "GET",
      "path": "/items/1",
      "check": "Undefined status code",
      "status": 500,
      "request_sha256": "...",
      "response_sha256": "...",
      "evidence": "<raw report artifact id>"
    }
  ],
  "oracle": "reproduced",
  "reason": "...",
  "parse_errors": [],
  "limitations": ["..."]
}
```

The summary never contains request headers, response bodies or query strings. Those remain in the private artifacts.
The model can pass an artifact id to `evidence` and read the raw report.

## Obligations

All three actions accept an optional `obligation` id. When it is present:

1. The obligation must exist and be current.
2. If a historical active task exists for it, the execution attaches through the existing coordination path;
   otherwise the id is refused. Current tools do not compile or claim obligations.
3. Stored obligation and coverage rows remain readable through `report`.

The tool never completes an obligation, writes a coverage cell or creates a finding. A refuted or inconclusive run
is not a completed obligation; no current tool records an obligation outcome.

## Limits

- Read-only only. State-changing fuzzing, authenticated profiles and R2 runs are deferred.
- Schemathesis runs only the methods in the profile. The built-in uses GET. A profile cannot add headers or
  credentials in A3.
- Nuclei uses two curated templates: a laboratory marker and `/.git/config`. The engine does not download
  community templates.
- `max_requests` is a declared budget. The executor bounds wall time with `max_requests / max_rps + 15 s` and the
  profile timeout, because the pinned engines do not expose an exact total-request stop flag. This is not an exact
  request counter.
- A template match or a Schemathesis failure is an observation. The two-step sequence raises confidence, not a
  finding.
- The local test suite uses recorded reports and an injected runner. The real binaries run only in the gated image
  lab.

## Image tools

Image version 9 adds:

| Tool | Version | Source | Use |
| --- | --- | --- | --- |
| Schemathesis | 3.39.16 | pinned pip in the builder venv | `api-readonly` |
| Nuclei | 3.11.1 | Kali rolling apt | `web-readonly` |
| `ffuf` | 2.3.0 | Kali rolling apt | installed for later phases, not invoked by `cyber_fuzz` |
| `katana` | 1.8.0 | Kali rolling apt | installed for later phases, not invoked by `cyber_fuzz` |

The build records the package versions in `/opt/opencyber/fuzz-versions.txt`, copies
`fork-kali/nuclei-templates` to `/opt/opencyber/nuclei-templates`, and runs `nuclei -validate` over `templates/`. The
curated template manifest is the template-set contract. A broken template fails the image, not a job.

`ffuf` and `katana` are not on the `kali_run` allowlist and are not exposed as model commands.

## Verification

From `packages/core`:

```sh
bun test test/plugin/fork-cyber-fuzz.test.ts test/plugin/fork-cyber-fuzz-profiles.test.ts test/plugin/fork-cyber-architecture.test.ts
bun test test/plugin/fork-cyber-authz.test.ts test/plugin/fork-cyber-obligations.test.ts test/plugin/fork-cyber-kali-allowlist.test.ts test/location-layer.test.ts
bun typecheck
```

The local suite covers profile hashing and refusals, fixed argv snapshots, every report parser, malformed input,
scope and artifact refusal with zero traffic, the worker claim, obligation linking, and the loopback two-step lab
with supported, refuted and inconclusive results. The gated tests run when both `OPENCYBER_TEST_KALI_IMAGE` and
`OPENCYBER_TEST_FUZZ=1` are set. They check the installed versions, validate the template set, run Schemathesis
against a local OpenAPI lab and Nuclei against a local marker.

A real-image run proves that the image contains working engines and that the parsers accept their output. It does not
prove recall, precision or coverage on a real application.
