# OpenCyber evidence storage (phase 2)

The built-in cyber plugin stores its archive at `~/.local/share/opencyber/opencyber/evidence.sqlite` by default (the profile launcher keeps its own under the profile), outside the checkout and upstream session tables. The existing SQLite runtime adapter supplies the database, WAL and scoped connection lifetime. No new package dependencies or upstream database migrations are needed.

[Phase 6](coordination.md) added tasks, hypotheses and execution-linked coverage. [CY-10](network.md) extends the archive to schema 4 with durable network byte reservations. Portable `opencyber-archive-v2` exports include coordination rows and a `network_budget` array; purge removes them too. Schema 5 adds operator approvals, finding validation and task successors. Exports also include `approvals`, `finding_validation` and `task_retries`. Schema 1/2/3/4 data migrates in place; previous confirmations become candidates with evidence retained and revision incremented. Earlier binaries reject schema 5. See [audit corrections](audit.md). The A1 attack surface graph adds `surface_assets`, `surface_inputs`, `surface_edges`, `surface_ingests` and `surface_gaps`; exports include them and purge removes them too. A2 adds `rule_pack`, `obligation`, `obligation_input` and the append-only `coverage_unknown` view inputs. A4 adds `finding_review`, `finding_condition`, `finding_variant`, `finding_chain` and `finding_chain_link` at schema 16; exports include them and purge removes them too. Schema 20 adds `note_metadata` for structured note kind/references and `engagement_proposal` for durable pending scope proposals; exports include `note_metadata` and `engagement_proposal` (and note rows carry `kind`/`references_json`), and purge removes both. The current archive version is 20.

An engagement archive belongs to a top-level Session ID. Descendants share it; unrelated sessions cannot retrieve or reference its artifacts through the cyber tools. This is tool-level separation within a local application, not an OS sandbox: an agent with unrestricted shell or file access can access the same user's files. The default install is already independent of the official `opencode` state; the optional launcher below adds a separate on-disk profile for engagements.

## Audit workspaces

Every top-level Session owns a stable editable workspace at
`<data>/opencyber/workspaces/<session-id>/` (inside a profile:
`<profile>/data/opencode/opencyber/workspaces/<session-id>/`), with prepared `notes/`, `research/`, `reports/` and
`tmp/` directories. Child sessions share their primary session's workspace across restarts; custom session IDs are
escaped before becoming directory names. The paths appear in the initial context, after compaction, and in
`capabilities.workspace`. The same contexts and `capabilities.workspace_permissions` summarize the
effective mode, active folder, allowed destinations, report-export default, actions requiring approval and the
difference between OpenCyber policy denials (`denied_by: "opencyber"`) and operating-system permission failures
(`denied_by: "operating_system"`, `os_permission_denied` or `os_write_failed`).

In assessment mode, authorized agents can use the existing `write`, `edit` and `patch` tools inside their own audit
workspace without external-directory approval, and `report` format `writeup` defaults to
`reports/writeup-<timestamp>` inside that workspace. Writeup exports read archived evidence and notes offline without a browser, new screenshots or target traffic; `report.md`, `report.html` and `assets/` are always written, while `report.pdf` is added only when an existing headless browser renders it. The HTML and PDF are laid out as a consultancy report: cover, contents, executive summary, results, one page or more per finding, hypotheses ruled out, limitations and an evidence index with the SHA-256 of each record. HTTP evidence is printed as the request and its response, with credentials redacted. A failed PDF render preserves Markdown and HTML and reports `pdf_status: "failed"` with `pdf_error`. Private notes and screenshots not linked to a finding are excluded from the shared report by default; `include_notes` and `include_unlinked_captures` opt in explicitly. `writeup.preview: true` returns the inclusion manifest, excluded defaults, destination approval state and planned files without writing or prompting. An explicit `output_dir` is validated before any file is written.
A destination outside the audit workspace triggers a `cyber_export` approval request for that concrete resolved
path; if the operator declines, nothing is written and the tool returns `status: "rejected"` with `requested`,
`alternative`, `reason` and `retry_same_request: false` rather than silently redirecting elsewhere or repeating the
same request. Symlinks along export destinations and local screenshot paths are resolved before access checks, so a
link into another audit's workspace cannot read or write that audit's files. Read-only phase roles remain denied by
their role permissions; the primary build agent is authorized by default. Another audit's workspace, the evidence
database and unrelated paths remain outside the hardened scope. Raw evidence originals stay in `evidence.sqlite`
outside the editable directories and are read through `evidence`; the workspace is for drafts, notes, research and
report exports, not for canonical evidence. Free mode remains unrestricted and can write elsewhere under the
operator's permissions.

## Records and guarantees

- Engagement manifests use revisions and conditional updates. Concurrent patches cannot silently overwrite each other; a conflict requires a fresh read. In assessment mode a mutation stores a durable pending proposal (base revision, sha256, diff and exclusions) without changing the approved scope; `engagement` reads effective mode, approval, exclusions and proposed changes. Project JSONC stays live until an explicit session override is written.
- Notes are append-only rows, retaining their text without the former 50-entry eviction. Calls return 25 entries with sequence cursors and metadata (`kind`: observation/pending/blocker/reference, validated artifact/execution/finding `references`). `idempotency_key` (defaulting to the call id) makes a retried write keep one copy. Pending items and blockers stay pinned in the bounded 1,500-character context view even when newer observations push them out of the recent window. Unknown references are refused.
- Tool hooks record the session, agent, tool, timestamps, input and outcome. Provenance includes the Location and effective scope snapshot. Tool and environment versions are explicitly unknown until a specialized executor supplies them.
- Input and result artifacts retain exact serialized tool data as UTF-8 bytes. The store also supports binary artifacts, preserving NULs, non-UTF-8 bytes and line endings. Every artifact has a SHA-256 and byte count checked on retrieval. A digest detects corruption; it is not a signed chain of custody. `evidence` marks its response as a redacted preview of the original private bytes, flags incomplete captures (truncated body, interrupted/timed-out execution, error record) and refuses altered bytes with an integrity failure before previewing.
- Findings have `candidate`, `confirmed` and `discarded` states, a rationale, revision and artifact references. Validation is stored as a record bound to the candidate revision and its completed output evidence: `findings.validate` (or a validation included in a finding write) derives the author session/agent from already recorded executions, keeps the result and execution references, and needs no `cyber_tasks` task. Confirmation requires a prior candidate, a supported validation result with demonstrated security impact, accepted completed outputs from the recorded authorized validation author, an independent support review for the exact candidate revision, validation and evidence, and structured method, identity, expected/observed result, controls, reproduction and remediation. `findings` review stores the reviewer decision with the separate `findings_review` permission; the validation author cannot review its own record, and changing the candidate revision, evidence or validation invalidates earlier reviews. Lists report `confirmation.missing` (what still blocks confirmation), evaluated reviews with subject-match/independence flags, duplicate candidates by dedupe key or title, and concurrent updates use optimistic revisions. Evidence or executions from another engagement, incomplete executions and unauthorized authors are refused. Legacy task-backed validation remains readable and accepted. This establishes provenance and a review contract; technical correctness still requires assessment. Optional metadata records severity, CWE, a CVSS vector and score, confidence, a dedupe key, remediation and references; it is advisory for triage and does not change the confirmation contract. Updates and evidence links commit together or roll back together.

The archive captures what reaches the tool hooks. It does not observe arbitrary traffic, external processes, interactive terminal output or complete files behind a tool's truncated response. A completed tool call is not necessarily a successful command: inspect its output for the command's exit status. The [phase 3 HTTP tools](http.md) supply their own request, response and body artifacts; Kali execution follows in phase 4.

`running` means the before-hook persisted a record and no terminal result has been recorded. A later hook rejection, interruption, defect or process death can leave that state; it must not be interpreted as success or proof that work is still running. Restart preserves it and does not rerun the tool. After-hook storage failures propagate rather than returning a silently unarchived success. Administrative tools (`engagement`, `notes`, `evidence`, `findings`) are excluded from execution capture.

## Retrieval

These tools are native tools, available outside CodeMode:

```json
{"tool":"notes","input":{}}
{"tool":"notes","input":{"before":123}}
{"tool":"evidence","input":{"offset":0}}
{"tool":"evidence","input":{"execution":"execution-id"}}
{"tool":"evidence","input":{"artifact":"artifact-id","position":0}}
{"tool":"findings","input":{}}
```

For notes, pass the oldest returned `seq` as `before`. Execution and finding lists use offsets in pages of 25. Artifact text previews use `next_position` in the redacted text; each page is at most 8,000 characters. Previews are UTF-8 text views, not binary exports. Artifact metadata and the store's `readArtifact(owner, id)` API provide the original media type and verified bytes for subsequent adapters/export integrations.

Create a finding with `write: { revision: 0, title, status, rationale, evidence: [artifactID] }`. The result gives its ID and revision. Supply both with the full replacement fields on an update. Reporting agents may read all four tools but cannot change scope, append notes or write findings.

## Migration and lifecycle

Legacy KV scope remains readable until the first explicit durable scope update. Legacy notes import on access with stable origin keys, so reactivation or concurrent access does not duplicate them. KV is retained for rollback; notes evicted before this phase cannot be recovered. Legacy changes after migration do not replace the archive. Rolling back to phase 1 will not expose notes or scope written only to the new archive.

Raw data may contain credentials. Browser checkpoint previews expose only allowlisted metadata and redact every cookie/localStorage value before pagination. Invalid checkpoints never fall back to raw text. Other previews mask common authorization, cookie, password, token and API-key fields as a convenience filter, not a comprehensive secret detector. Raw archives are neither redacted nor encrypted. The directory is created with mode 0700 where supported; Windows uses inherited ACLs. Keep database backups private.

No automatic retention or session-deletion cascade is enabled: removing a chat does not remove its audit evidence. For a complete backup, stop the background server and copy the entire `opencyber` data directory, including any WAL sidecars. Restore it with the server stopped.

For a portable JSON export or explicit per-engagement purge, run the operator maintenance script from the repository root with the background server stopped. Export includes raw base64 artifacts and verifies their hashes; it refuses to overwrite an existing file. Purge requires the exact owner ID twice, removes only that archive, and retains a tombstone to prevent reimporting legacy KV. It does not erase upstream session messages, old KV, project scope files or previously exported copies, and is not forensic secure erasure.

```powershell
bun packages/core/script/fork-cyber-archive.ts --database C:\audit-profile\data\opencode\opencyber\evidence.sqlite --owner ses_example --output C:\exports\audit.json
bun packages/core/script/fork-cyber-archive.ts --database C:\audit-profile\data\opencode\opencyber\evidence.sqlite --owner ses_example --purge --confirm ses_example
```

## Optional independent profile

The launcher sets data, configuration, cache, state, database, TUI channel and temporary paths before loading application modules. Existing configuration/database overrides cannot redirect it back into the default install. It neither copies old credentials nor changes the default install's database. It starts in `free` mode; pass `--assessment` for the hardened profile or `--free` explicitly. Retired profile flags and mode values stop startup with guidance and are never upgraded. On POSIX it sets a `077` umask and keeps the profile root at `0700`, so the database, evidence and artifacts the child creates stay user-only. Use the same launcher for subsequent service commands so they discover the matching profile's background service.

```powershell
# Installed fork binary
bun script/fork-cyber-profile.ts C:\audit-profile -- opencyber
# Source checkout
bun script/fork-cyber-profile.ts C:\audit-profile -- bun packages/cli/src/index.ts
# Stop that profile's service before backup or purge
bun script/fork-cyber-profile.ts C:\audit-profile -- opencyber service stop
```

Authenticate within the new profile. Provider keys supplied through the inherited environment and explicit command-line server connections remain available; the launcher is on-disk profile separation, not process isolation. Paths are portable: use an absolute POSIX directory on Linux/macOS. Encrypted storage, an export/import UI and automatic retention policies remain follow-up work.

## Validation

Run from `packages/core`:

```sh
bun test test/plugin/fork-cyber.test.ts test/plugin/fork-cyber-store.test.ts test/plugin/fork-cyber-integration.test.ts
```

Tests exercise independent SQLite clients and processes, concurrent first-open initialization, stale revisions, transactional rollback, cross-engagement references, exact binary recovery after closing/reopening, real read-tool success/error capture, report-agent restrictions and retrieval after compaction. They make no external target requests.

Windows/Bun 1.4.2 validation: the final Core regression run passed 95 tests across nine files, with five existing Windows skips. The CLI profile test also passed. Root `bun run check` passed lint and all 35 typecheck tasks. Linux CI and compiled-binary behavior are separate release checks.

## Team review with Neon Postgres

The local SQLite archive stays the source of truth. When a team needs a read-only review copy that several analysts can query, export the session with the `analysis` profile and load it into a private Neon Postgres branch. The analysis profile omits artifact bytes and carries the redacted views. Its `surface_*` arrays stay engagement-level shared context even when a session filter selects descendants; they contain no artifact bytes beyond source artifact IDs. Never import the raw `opencyber-archive-v2` export into a shared database, because it contains original artifact bytes.

Export the engagement:

```bash
opencyber session export <session-id> --profile analysis > engagement.json
```

Create a Neon project and a branch per engagement (for example `eng-<session-id>`). The database only needs one staging table, owned by a dedicated read-only review role:

```sql
create table opencyber_review (
  id bigint generated always as identity primary key,
  imported_at timestamptz not null default now(),
  owner text not null,
  payload jsonb not null
);
```

Import the JSON as a single CSV row. JSONB accepts the JSON text, and `@csv` escapes it correctly:

```bash
jq -r '[.analysis.evidence.owner, (. | tojson)] | @csv' engagement.json > engagement.csv
psql "$DATABASE_URL" -c "\copy opencyber_review(owner, payload) from 'engagement.csv' with (format csv)"
```

Query findings, notes and tasks through the embedded analysis archive:

```sql
create view opencyber_finding as
select r.owner,
       f.id, f.revision, f.title, f.status, f.rationale, f.updated_at
from opencyber_review r
cross join lateral jsonb_to_recordset(r.payload->'analysis'->'evidence'->'findings')
  as f(id text, revision integer, title text, status text, rationale text, updated_at bigint);

select status, count(*) from opencyber_finding group by status;
```

Use the same pattern for `notes`, `executions`, `tasks`, `task_evidence`, `network_budget` and the `surface_*` arrays under `payload->'analysis'->'evidence'`. `payload->'analysis'->'children'` carries descendant traces and their redacted transcripts.

Neon is the recommended managed Postgres for this mirror: a branch per engagement or CI review isolates imports, scale-to-zero fits sporadic review, and the serverless driver is the planned data layer for the team dashboard below. The branch is disposable; the local archive remains authoritative.

Keep the Neon project private and grant the review role only `select` on the review tables. The analysis export is still sensitive: it contains notes, findings and tool metadata. Do not import raw artifacts, credentials or archives the operator has not approved for sharing, and delete the branch when the review ends.

### Roadmap: team web dashboard

The next milestone is a small web dashboard backed by the same schema. A team signs in, selects an engagement and reviews scope, findings, evidence and report status without installing the CLI. The first version is read-only; writes stay in the local operator workflow, and raw artifacts never reach the shared database.

Neon is the planned Postgres backend: one branch per engagement or preview environment, scale-to-zero for idle teams, and the serverless driver for the web runtime. The import path above works today; the dashboard is planned, not shipped. Tracking issue: [#145](https://github.com/nilparra-dev/opencyber/issues/145).

