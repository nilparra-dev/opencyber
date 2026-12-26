# Opening old audits

Older OpenCyber profiles, sessions, evidence archives and reports stay readable after upgrades. Opening them does not rerun old tool calls, install retired tools or restore detached runtimes.

## Before opening an old profile

1. Update the binary first. Evidence migrations run forward only: an older binary rejects a database written by a newer schema. Use `opencyber upgrade`, the installer, or the release archive for your platform. Check `opencyber --version` and make sure the new process replaces the old one.
2. Stop the profile's background service before copying or backing up its files. Use the same profile prefix you use for that profile, for example `opencyber service stop`.
3. Keep the original files. Copy the profile directory (or the default `~/.local/share/opencyber` and `~/.local/state/opencyber` directories) to a private backup. The copy is the rollback path if a migration or disk problem appears; do not delete or edit the original SQLite files by hand.
4. Check the profile mode. `review` and `development` profiles are not upgraded automatically; choose `--assessment` or `--free` explicitly when opening an isolated profile. See [modes and migration](modes.md).

## Open the sessions and evidence

With the current binary and the profile's environment active:

```powershell
# List the profile's top-level sessions
opencyber session list --standalone --format json

# Export one session without changing its database
opencyber session export <session-id> --standalone --profile analysis

# Continue a session by ID with an explicit mode
opencyber --assessment run --standalone --session <session-id>
```

```bash
# Same commands on Linux
opencyber session list --standalone --format json
opencyber session export <session-id> --standalone --profile analysis
opencyber --assessment run --standalone --session <session-id>
```

Inside a reopened session, `evidence` reads executions and artifacts from the archive, `report` reads the stored report projection and coverage, and `capabilities` explains the current mode, role and effective catalog. Historical tool rows resolve to the current name when a replacement exists and keep `legacy_tool` when they differ; see [tool name migration](tool-migration.md). Old calls in the transcript are display history, not executable instructions.

Report writeups (`report` format `writeup`) work offline from archived evidence and notes without a browser, new screenshots or target traffic. Historical screenshots, analyzer results, Kali captures and browser records remain readable through `evidence` and `report`. Imported findings from external writeups stay unverified (`imported`) and never count as OpenCyber confirmations.

When a report has no recorded task or obligation coverage, it says `Coverage not evaluated`; absence of coverage records is not evidence that testing was complete. Retired tools are not callable again, and a historical approval does not authorize new traffic.

## Restore or move an audit

To inspect or restore an older copy safely, put the copied database and configuration in a separate isolated profile and open that profile with the current binary. Verify the original database hashes before and after working on the copy. The profile launcher and export/import flow are described in [getting started](getting-started.md) and [storage](storage.md).

If a profile fails to open because of a damaged file or missing dependency, keep the failed copy, restore the private backup into a fresh isolated profile, and report the error with the version and path. Do not point two binaries with different schema versions at the same database at the same time.
