# Tool name migration

Phase 4 shortens the seven native tool names that carried a `cyber_` or `http_` prefix. Stored history keeps the identifier it was recorded with; readers resolve historical names to the callable name when that replacement is registered in the build. This page records which name each release calls and how old rows, permissions and sessions behave.

## Migration table

| Previous name | Final name | Callable name in this release | Historical lookups in this release |
| --- | --- | --- | --- |
| `cyber_capabilities` | `capabilities` | `cyber_capabilities` | mapped once `capabilities` is registered |
| `cyber_report` | `report` | `cyber_report` | mapped once `report` is registered |
| `http_compare` | `compare` | `http_compare` | mapped once `compare` is registered |
| `http_replay` | `replay` | `http_replay` | mapped once `replay` is registered |
| `http_request` | `request` | `http_request` | mapped once `request` is registered |
| `http_sequence` | `sequence` | `http_sequence` | mapped once `sequence` is registered |
| `cyber_proxy` | `proxy` | `cyber_proxy` | mapped once `proxy` is registered |

Retired tools from earlier phases have no replacement. Their stored records remain readable under their historical names and no role or mode offers them again.

## Stored history

The evidence database is append-only for this change: rows keep the `tool` value they were recorded with. `evidence`, decisions and report projections resolve that value to the current name and also return `legacy_tool` (or `legacy_tools` in aggregated report sections) when the stored name differs. Filters such as `evidence.tool` accept either name and match both stored spellings. Report observations, operation counts and unattached executions merge rows that belong to the same tool.

## Persisted permissions

Agent, session and saved permission rules can still contain the old action names. The permission policy keeps each original rule and places the equivalent rule for the final name immediately after it, so last-match-wins order is preserved. A wildcard rule such as `http_*` or `cyber_*` is expanded for the final names it used to cover; the original rule stays in place. An old deny or ask restriction therefore stays attached to the renamed tool, and an old allow never overrides a later rule for the new name. `capabilities.permission_warnings` reports wildcard expansions and rules that list both the old and new name.

Stored engagement manifests keep their action strings. Validation and credential declarations are resolved on read (`http_request` becomes `request`, `cyber_proxy.forward` becomes `proxy.forward`). Normalization never rewrites a stored permission or manifest.

## Reopening previous sessions

Reopening a session with old tool calls reads the stored transcript as recorded. The calls are not executed again; loading, resuming and context assembly only display them.
