# Supply chain, SCA and VEX

The `cyber_supply_chain` tool is retired in Phase 3; no current native tool reads OSV snapshots, builds SBOMs or writes VEX statements. Historical supply-chain artifacts and findings remain readable through `evidence` and `cyber_report` without analyzers installed. The mechanism record below is historical.

`cyber_supply_chain` is an R0, offline tool for dependency inventories and advisory matching. It has four actions:

| Action  | Input                                                                  | Output                                                                     |
| ------- | ---------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| `osv`   | A pinned OSV snapshot and explicit package/version pairs               | Matched advisories with severity, fixed version, EPSS and KEV when present |
| `sbom`  | Explicit `package-lock.json` and `requirements*.txt` files             | A CycloneDX 1.6 document stored as an artifact                             |
| `vex`   | A CycloneDX SBOM artifact, a pinned snapshot and advisory or alias IDs | Minimal OpenVEX or CycloneDX VEX statements                                |
| `image` | An offline package inventory artifact and a pinned snapshot            | Advisories for the inventory packages                                      |

No action runs a package manager, contacts a registry, pulls an image, runs an image or sends a network request. Every successful call is a recorded execution with `network: "none"` and an output artifact. Refusals happen before the execution is recorded.

## Pinned OSV snapshot

The snapshot is an `opencyber-osv-snapshot-v1` JSON document. Its `vulns` array contains OSV Schema 1.6 advisory documents:

```json
{
  "format": "opencyber-osv-snapshot-v1",
  "schema_version": "1.6.0",
  "source": "name of the dataset and version",
  "snapshot_version": "label chosen by the operator",
  "vulns": [
    {
      "schema_version": "1.6.0",
      "id": "ADVISORY-ID",
      "aliases": ["CVE-2026-0000"],
      "summary": "One sentence describing the affected behaviour.",
      "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
      "affected": [
        {
          "package": { "ecosystem": "npm", "name": "example-package" },
          "ranges": [
            {
              "type": "SEMVER",
              "events": [{ "introduced": "1.0.0" }, { "fixed": "1.4.3" }]
            }
          ]
        }
      ],
      "database_specific": {
        "severity": "high",
        "epss": 0.91,
        "kev": { "listed": true, "due_date": "2026-01-15" }
      }
    }
  ]
}
```

- `vulns` mirrors the OSV.dev response shape. `format`, `source` and `snapshot_version` are the snapshot envelope, so a match can name the exact dataset it used.
- `affected[].ranges` supports `SEMVER` and `ECOSYSTEM`. Events are `introduced`, `fixed`, `last_affected` and `limit`, in OSV order. `affected[].versions` is an exact list. `GIT` ranges are not evaluated because there is no repository.
- `database_specific.severity`, `.epss` and `.kev` are enrichment used by this tool. Standard OSV consumers ignore them. `epss` is a number from 0 to 1; `kev.listed` and `kev.due_date` are optional. Absent enrichment is reported as `null`, never as zero or false.
- The snapshot is at most 16 MiB and 20,000 advisories. Each advisory has at most 1,000 affected entries, each entry has at most 100 ranges and 10,000 explicit versions, and each range has at most 1,000 events.
- The tool reads the file, computes its SHA-256 and compares it with the `sha256` input before decoding any record. A missing file, an unreadable file, a malformed document or a digest mismatch fails with `invalid_input` and records no execution.

The digest is the only integrity control. It proves that the bytes are the ones the operator pinned. It does not prove that the snapshot is complete, current or produced by a trusted source.

## osv

```json
{
  "action": "osv",
  "snapshot": "advisories/osv-snapshot.json",
  "sha256": "<64 lowercase hex digits>",
  "packages": [{ "ecosystem": "npm", "name": "example-package", "version": "1.4.2" }]
}
```

Matching rules:

- Only `npm` and `PyPI` names with a plain dotted version are evaluated. A version that is not plain dotted, or an unsupported ecosystem, is listed under `unevaluated` with its reason and is never called clean.
- npm names compare exactly. PyPI names compare case-insensitively with each run of `-`, `_` or `.` treated as one `-` (PEP 503).
- A version matches when it is in `affected[].versions` or inside a range. `introduced: "0"` opens a range at its lowest version. `fixed` is exclusive, `last_affected` is inclusive and `limit` is exclusive.
- `fixed` in the result is the first fixed event after an introduced event. Advisories with disjoint ranges report the first fix; use the snapshot's ranges directly for a stricter interval decision.
- One advisory is reported once per package/version pair even when several affected entries match.

The result has the snapshot identity in `advisory`, `evaluated`, `unevaluated_count`, `finding_count`, at most 50 `findings` inline, `next_offset` when more exist, and `results_artifact` with the complete findings and unevaluated list. Each finding carries `id`, `aliases`, `summary`, `severity`, `cvss`, `ecosystem`, `package`, `version`, `fixed`, `epss` and `kev`. `severity` is the operator's label from `database_specific.severity`, or `unknown` when it is absent; `cvss` keeps the OSV `severity` entries unchanged.

## sbom

```json
{ "action": "sbom", "files": ["package-lock.json", "requirements.txt"] }
```

- Supported inputs are `package-lock.json` with lockfile version 2 or 3, and `requirements*.txt` with `name==version` pins. This is the same parser that `cyber_code_review` uses for `sca`.
- Requirement lines without `==` and option lines such as `-r` or `--index-url` are counted as `unpinned`. They are not resolved, because that needs a package manager or a registry.
- Files are project-relative, use forward slashes and must resolve inside the Location. Each file is at most 512 KiB, the call reads at most 2 MiB across at most 25 distinct files, and files must be UTF-8 text without NUL bytes.
- Each unique package/version becomes one `library` component. Its `bom-ref` and `purl` are the package URL: `pkg:npm/name@version` or `pkg:pypi/name@version`. npm scoped names encode `@` as `%40`; PyPI names use the PEP 503 normalized form. A component lists every input file that contributed it under the `opencyber:source` property.
- The document is CycloneDX 1.6. The serial number is derived from the component references, so the same inputs produce the same `bom-ref` set and serial number. It names declared components only; it is not a build graph.

The result lists the per-file package and unpinned counts, `component_count`, `sbom_sha256`, `media_type: "application/vnd.cyclonedx+json"` and `document_artifact`. The full document is stored as a `supply-chain.sbom` artifact.

## vex

```json
{
  "action": "vex",
  "snapshot": "advisories/osv-snapshot.json",
  "sha256": "<64 lowercase hex digits>",
  "sbom": "<document_artifact from sbom>",
  "ids": ["CVE-2026-0000"],
  "format": "openvex"
}
```

- `ids` may name an advisory's primary `id` or any alias. An ID that the pinned snapshot cannot resolve fails with `invalid_input`; the tool does not invent a statement for it.
- Only SBOM components whose package matches the advisory's affected package and ecosystem get a statement. If the SBOM has no such component, the advisory/package pair is returned under `unmatched`. No product is invented.
- The state comes from the pinned range and the component version:

| State                 | Meaning                                                                      |
| --------------------- | ---------------------------------------------------------------------------- |
| `affected`            | The version is in the affected range or the explicit versions list.          |
| `fixed`               | The version is at or above the fixed version.                                |
| `not_affected`        | The version is outside every declared affected range.                        |
| `under_investigation` | A GIT range, an unparsable version or an unusable range prevents a decision. |

- `not_affected` is a version-range exclusion. It does not claim that the vulnerable code was reviewed or is absent from the deployed build.
- The default output is OpenVEX 0.2.0 with `status` set to one of `not_affected`, `affected`, `fixed` or `under_investigation`. A `not_affected` or `under_investigation` statement carries an `impact_statement`; an affected statement with a known fix carries an `action_statement`.
- `format: "cyclonedx"` writes CycloneDX 1.6. CycloneDX has its own vocabulary, so the states map to `not_affected`, `exploitable`, `resolved` and `in_triage`. The OpenVEX state stays readable in `analysis.detail`.
- Up to 200 IDs are accepted. At most 50 statements appear inline; `statement_count`, `next_offset` and the full `document_artifact` describe the rest.

## image

```json
{
  "action": "image",
  "snapshot": "advisories/osv-snapshot.json",
  "sha256": "<64 lowercase hex digits>",
  "artifact": "<inventory artifact>",
  "image": "registry.example.test/app@sha256:<64 lowercase hex digits>"
}
```

- The inventory artifact must be an `opencyber-package-inventory-v1` document of at most 1 MiB:

```json
{
  "format": "opencyber-package-inventory-v1",
  "image": "registry.example.test/app@sha256:<the same digest>",
  "packages": [{ "ecosystem": "npm", "name": "example-package", "version": "1.4.2" }]
}
```

- `image` is optional. When present it must be a digest reference and must equal the inventory's declared `image`. A tag-only reference or a different digest is refused with `invalid_input` before any match.
- The tool never pulls, runs, mounts or inspects an image. The declared digest is trusted; confirming it requires a registry pull, which this action does not do.
- Packages use the same matching, normalization and unevaluated rules as `osv`. Operating-system packages and other ecosystems are counted as unevaluated, never clean.
- The result adds `image` and `inventory` counts to the `osv` result shape, with at most 50 findings inline and the complete list in `results_artifact`.

## Limits

- A match does not prove that the vulnerable code path is reachable, loaded or exploitable. It is a candidate for review and validation.
- Version comparison uses the advisory module's plain dotted comparator. PEP 440 epochs and local versions, distribution revisions such as `1.36.1-r0` and other ecosystem-specific syntaxes are not evaluated. They appear as unevaluated or under investigation.
- The snapshot is not downloaded, refreshed or verified beyond its SHA-256. Completeness, freshness and licensing are operator decisions.
- `sbom` does not resolve dependencies that the supplied lockfile does not contain. A package-lock file with omitted optional or development dependencies produces a correspondingly smaller SBOM.
- VEX statements are minimal. They do not include supplier statements, hashes, subcomponents, timestamps per statement or justifications beyond the state derivation. CycloneDX's `analysis.justification` is not populated.
- The tool reads local files, so it needs both `cyber_supply_chain` and `read` permission for each file. The snapshot path may be absolute, because an operator pin commonly lives outside the project; SBOM inputs must stay inside the Location.

## Registration

The module and tool file are implemented, but the shared registration files are owned by the integrator. The tool is not offered to agents until these edits land:

1. `packages/core/src/plugin/fork-cyber.ts`: import `ForkCyberSupplyChainTools` beside `ForkCyberAnalysisTools` and call `yield* ForkCyberSupplyChainTools.register(runtime)` after the analysis tools.
2. `packages/core/src/fork-cyber/roles.ts`: add `"cyber_supply_chain"` to the `observe` list. Add it to the `cyber-code-review` list if that phase may run supply-chain review.
3. `packages/core/src/fork-cyber/policy.ts`: add `"cyber_supply_chain"` to `assessmentTools`. The internal `development` mode and `free` are unrestricted.
4. `packages/core/src/fork-cyber/decision.ts`: declare `cyber_supply_chain: { osv: "R0", sbom: "R0", vex: "R0", image: "R0" }`.
5. `docs/cyber/tools.md`: change the tool count from 35 to 36 and add the tool row. `docs/cyber/README.md`: add this guide to the reference or snapshot section.
6. The existing `cyber_code_review.sca` and `cyber_container.image_scan` actions can later delegate their matching to `ForkCyberSupplyChain.load`, `match` and `identity`. Until then they keep using `ForkCyberAdvisory` and the older `opencyber-advisory-snapshot-v1` format. See [advisory.md](advisory.md).

## Laboratory

The test file builds its fixtures inline and labels them synthetic. Advisory IDs `OCFX-OSV-*`, packages `ocfx-parser`, `ocfx-py` and `ocfx-tool`, and image digests `1111...` and `2222...` do not describe real software.

Run from `packages/core`:

```sh
bun test test/plugin/fork-cyber-supply-chain.test.ts
```

The laboratory needs no Docker, network access, package manager, registry or model. It covers a vulnerable pin, a fixed pin, a digest mismatch, a missing package, SBOM generation, both VEX formats, an inventory match, a tag-only image reference, a different image digest, a non-inventory artifact, the action discriminator and a denied phase.
