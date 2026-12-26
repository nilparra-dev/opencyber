# Web sessions and HTTP sequences

This guide covers the two primitives and the `sequence` tool: a leased web session (`web-session.ts`), a bounded HTTP sequence executor (`http-sequence.ts`) and the R1 registration in `tools/http-sequence.ts`. The tool requires the operator to declare each label and origin under `rules_of_engagement.web_identities`; the model cannot invent an identity. The [integration](#integration) section records the wiring.

## Why

`request` takes headers and cookies from the model. That works for a single request and fails for any workflow that needs state: login, CSRF tokens, MFA, password reset, OAuth, a two-account authorization matrix or business logic. Passing the state back through the model also puts session values in the context, the input artifact and the transcript.

The primitives separate the two concerns:

- A **web session lease** owns one origin and the cookies and header values that origin issued. The model sees the label, the origin and the names, never the values.
- An **HTTP sequence** runs up to sixteen steps with the lease. A step can extract a name from a response, apply it to a later request, assert a condition and stop. The result carries statuses and evidence IDs, not response bodies.

Both are ordinary modules with injected boundaries, so their tests need no Docker, network or model.

## Operator declaration

The tool refuses a label or origin that the approved engagement does not declare. Add the identity to the session manifest, or to `scope.jsonc` under `rules_of_engagement`:

```json
{
  "rules_of_engagement": {
    "web_identities": [
      { "label": "alice", "origin": "https://app.example.test" },
      { "label": "bob", "origin": "https://app.example.test" }
    ]
  }
}
```

Labels are unique and match `^[a-z][a-z0-9-]{0,62}$`. Origins are bare HTTP(S) origins and must already be in scope. Several labels can share one origin, which is what a two-account authorization matrix needs. The model chooses a declared label, never a value. A session starts empty and is filled by the sequence's own login steps.

## Web session

`web-session.ts` exports the state, the lease and the sealing interface.

### State

```ts
type Cookie = {
  name: string
  value: string
  path: string
  expires: number | null // epoch milliseconds; null is a session cookie
  secure: boolean
  http_only: boolean
}

type State = {
  cookies: Cookie[] // at most 64
  headers: Record<string, string> // at most 32, names lower-cased
}
```

A session is one origin. The allowed origin is canonicalised once (`origin()`): HTTP(S) only, no embedded credentials, no path, query or fragment. Cookies are stored for that origin only; there is no parent-domain scope, no cross-origin redirect scope and no second host.

### Sealing

The caller injects the crypto. The default is `aes(key, { owner, label, origin })`, AES-256-GCM with the engagement, label and origin as additional authenticated data. A sealed row copied to another engagement, label or origin does not open. Construct the cipher with the canonical origin that `origin()` returns, and pass that same value to `lease()`; the AAD uses the exact string, so a trailing slash on one side would make a later open fail. A test can inject a fake `Cipher` instead.

```ts
type Cipher = {
  seal: (plaintext: string) => Sealed
  open: (sealed: Sealed) => string
}

type Provider = {
  read: (owner: string, label: string) => Effect.Effect<Stored | undefined, Error>
  write: (record: Stored) => Effect.Effect<void, Error>
}
```

The provider owns durability, expiry and revocation. Its contract matters:

- `undefined` means there is no row, so the lease starts with an empty jar. This is the login case.
- A row that exists but is expired or revoked must make `read` fail. Returning `undefined` would silently replace an expired identity with a new anonymous one.
- Rows are filtered by `owner`; an unscoped read breaks engagement isolation.

### Lease

```ts
ForkCyberWebSession.lease({
  provider,
  cipher: ForkCyberWebSession.aes(key, { owner, label, origin }),
  owner,
  label: "alice",
  origin: "https://app.example.test",
})
```

The lease exposes:

| Member       | Purpose                                                              |
| ------------ | -------------------------------------------------------------------- |
| `label`      | The declared identity label.                                         |
| `origin`     | The one allowed origin.                                              |
| `describe()` | Model-visible description: label, origin, header names, cookie names |
| `inject()`   | Internal request builder: session headers and the cookie header      |
| `cookie()`   | Internal extraction: one cookie value from the jar                   |
| `capture()`  | Parse `Set-Cookie` pairs from a response and update the jar          |
| `secrets()`  | Internal redaction list: the header and cookie values                |
| `release()`  | Seal and persist the current state; idempotent                       |

`describe()` is the only shape a tool may return. It contains names and counts, never values:

```json
{
  "lease": "0b7d...",
  "label": "alice",
  "origin": "https://app.example.test",
  "headers": ["authorization"],
  "cookies": ["session", "csrf"],
  "restored": true,
  "updated_at": 1782864000000
}
```

Call `release()` when the sequence ends. A failed write leaves the lease usable so the caller can retry. Strings cannot be zeroed; buffers used to prepare a request are short-lived, and the values remain in the sealed row rather than in evidence.

### Cookie rules

- `Set-Cookie` is parsed from raw response header pairs. A malformed cookie is ignored; it never fails the step with attacker-controlled text.
- `Max-Age` wins over `Expires`. A non-positive `Max-Age` or an expiry at or before now deletes the matching `name` and `path`.
- `Domain` must match the origin host or a parent domain of it. Because the jar is per-origin, a parent-domain cookie is still only sent to the leased origin.
- `Path` uses the RFC 6265 default when absent. Matching uses the standard path boundary rule.
- `Secure` cookies are sent only to `https:`.
- The jar keeps at most 64 cookies. The oldest entry leaves first when a target sets more.
- Session header names are lower-cased and validated. Framing headers (`host`, `content-length`, `transfer-encoding`, `connection`, `upgrade`, `proxy-authorization`, `expect`) and `cookie`/`set-cookie` are reserved. A session cannot own them, and a sequence step cannot replace them.

## HTTP sequence

`http-sequence.ts` exports the input schemas, the executor contract and `run`.

### Input

The sequence has one to sixteen steps. The lease supplies the origin; the sequence does not accept another one.

```json
{
  "steps": [
    {
      "name": "login",
      "url": "/login",
      "method": "POST",
      "body": "username=alice&password={{password}}",
      "extract": [
        { "name": "csrf", "source": "json", "selector": "csrf_token" },
        { "name": "session_id", "source": "cookie", "selector": "session" }
      ],
      "assert": [{ "source": "status", "operator": "equals", "expected": "200" }]
    },
    {
      "name": "account",
      "url": "/account/{{user_id}}",
      "apply": [{ "value": "csrf", "target": "header", "name": "X-CSRF-Token" }],
      "assert": [{ "source": "json", "selector": "owner", "operator": "equals", "expected": "alice" }]
    }
  ]
}
```

A step carries `name`, `url`, optional `method`, `headers`, `body`, `extract`, `apply`, `assert` and `timeout_ms`. Defaults are `GET` and 15 000 ms; the timeout range is 1 to 120 000 ms. Bodies are at most 1 MiB. Each `extract`, `apply` and `assert` list is at most eight entries.

### Extract

Extraction is closed on purpose. There is no user-supplied regular expression, so a step cannot spend the budget in a backtracking match.

| Source   | Selector                           | Result                             |
| -------- | ---------------------------------- | ---------------------------------- |
| `json`   | Dotted path, for example `user.id` | A string, finite number or boolean |
| `header` | Header name                        | The first value, case-insensitive  |
| `cookie` | Cookie name                        | The newest non-expired jar cookie  |
| `status` | None                               | The status as a decimal string     |

JSON selectors support object keys and non-negative array indexes. The body must be JSON. A missing path, a non-scalar value or a value over 8 192 characters fails the step. Extracted values are held in memory and are never returned; the result lists names only.

### Apply

An extracted name can be applied to a later request as a header or a query parameter:

```json
{ "value": "csrf", "target": "header", "name": "X-CSRF-Token" }
```

The same names work as `{{name}}` placeholders in the step URL, header values, body and assertion `expected` values. A path placeholder is one segment: the value is percent-encoded, so it cannot add a query parameter or fragment, and the values `.` and `..` are refused because the URL parser normalises them into a parent path. Query placeholders are filled after the query is parsed, so they cannot split or add parameters. An apply that names a value no earlier step extracts is refused before the first request. Session headers and `cookie` cannot be applied; the lease owns them.

### Assert

A step can assert on `status`, `header`, `json` or `body`. Operators are `equals`, `contains`, `not_contains` and `exists`. `equals` and the contains operators compare strings; a JSON number or boolean is converted to its string form. A missing selector or a missing header fails the assertion. `expected` may contain placeholders.

### Result

```json
{
  "lease": {
    "label": "alice",
    "origin": "https://app.example.test",
    "headers": ["authorization"],
    "cookies": ["session"],
    "restored": true
  },
  "steps": [
    {
      "index": 0,
      "name": "login",
      "method": "POST",
      "path": "/login",
      "status": 200,
      "evidence": "output-artifact-id",
      "extracted": ["csrf", "session_id"],
      "assertions": [{ "source": "status", "selector": null, "operator": "equals", "passed": true }],
      "outcome": "passed",
      "error": null
    }
  ],
  "extracted": ["csrf", "session_id"],
  "evidence": ["output-artifact-id"],
  "verdict": "passed",
  "stopped_at": null,
  "reason": null
}
```

`verdict` is `passed`, `failed` or `error`:

- `passed`: every step ran and every assertion passed.
- `failed`: a step ran, its evidence was captured and an assertion failed. Remaining steps are `skipped`.
- `error`: a step could not be built, the executor failed, the step timed out, extraction failed or the response left the origin. Remaining steps are `skipped`.

`stopped_at` is the index of the failing step. `reason` is a redacted sentence. Each executed step keeps its evidence ID, status, timing, response media type/bytes/hash/completeness and extracted names; a skipped step has null status and evidence. The result also reports `completed_steps`, `last_completed_step` and `last_executed_step` without exposing cookie or header values. A cancelled run persists its redacted partial progress with `termination: "interrupted"` and the remaining steps skipped, so reopening or reading evidence shows the last completed step without executing any step again. Response bodies and header values are never in the result.

## Enforcement

1. **Step budget.** One to sixteen steps, checked again in `run` for callers that bypass schema decoding.
2. **One origin.** Every step URL is resolved against the lease origin before any traffic. A step that changes origin, uses URL credentials or a fragment is refused. The final URL is checked again after placeholder substitution because an extracted value can change the host or scheme.
3. **No redirect widening.** The executor contract fixes `redirects: 0`. The real adapter must pass that value to `ForkCyberHttp.run`. A reply whose URL leaves the lease origin fails the step before cookies are captured. A cross-origin `Location` can still be asserted; it is never followed.
4. **Per-step timeout.** `Effect.timeoutOrElse` interrupts a step at its deadline. The sequence stops with `error`.
5. **Identity cannot be replaced.** Step headers and applies that name a session header or `cookie` are refused. Session values are injected after step headers, so they win.
6. **Bounded state.** At most 32 step headers, 64 jar cookies, 32 session headers and 1 MiB of body. Header values with CR or LF are refused after substitution.

## Evidence and redaction

The executor returns one evidence ID per reply. The tool adapter maps it from the HTTP output artifact. The sequence itself never writes evidence and never reads a body into the result.

Error text from a transport or a target can echo a cookie, an extracted token or a labelled secret. `disclose()` replaces every exact session and extracted value with `[REDACTED]`, runs the shared redactor over the result and truncates to 2 000 characters. Assertion results expose the source, selector, operator and a generic reason, never the compared values.

## Integration

Status: applied. The tool lives in `packages/core/src/fork-cyber/tools/http-sequence.ts`, not in `tools/web.ts`. It uses `store.webSession` and requires the operator to declare the label and origin in `rules_of_engagement.web_identities`. `store-web-session.ts` owns the protected key path, loading and read-only availability probe; the tool does not import or expose the credential catalog. Each row is filtered by audit owner and its AES-GCM binding covers owner, label and origin, so an audit cannot read, copy or restore another audit's, identity's or origin's state. `capabilities` reports only `environment.web_session` availability (`available` or `blocked`) and a block reason when the key file is invalid or unreadable. The rest of this section is the original design record.

### `http.ts`

No edit is required for `sequence`. The adapter calls the existing `ForkCyberHttp.run` at line 112 with the request fields and `redirects: 0`; the existing redirect budget at line 280 then returns exactly one hop. `Capture.headers` (line 45 onward) is already raw name/value pairs, and `Capture.response_body` is the artifact to read for extraction.

If a later change adds `identity` to `request` itself:

1. Add `identity: Schema.optional(ForkCyberWebSession.Label)` to `Request` (line 15).
2. Add a session resolver to `Assessment` (line 67) that returns a lease for the request origin.
3. In `run` (line 112), lease before `prepareRequest`, inject after the target and scope checks, and re-check the origin on every redirect hop. Never put an injected value in the input artifact or provenance.
4. Release the lease in a finalizer. This is a separate change: `sequence` already has the lease and does not need it.

### `tools/web.ts`

Add one `editor.add` after `request` (line 154), before `http_discover` (line 167):

```ts
editor.add({
  name: "sequence",
  options: { codemode: false },
  input: Schema.Struct({
    identity: ForkCyberWebSession.Label,
    origin: Schema.String,
    ...ForkCyberHttpSequence.Sequence.fields,
  }),
  description:
    'Run a bounded same-origin sequence with one declared web identity. Example: {"action":"run","label":"alice","origin":"https://app.example.test","steps":[{"name":"login","url":"/login","method":"POST","body":"user=alice&password=fixture"}]}.',
  execute: (input, context) =>
    Effect.gen(function* () {
      const owner = yield* topLevel(context.sessionID)
      yield* permission.assert({
        action: "sequence",
        resources: [input.origin],
        save: ["*"],
        sessionID: context.sessionID,
        agent: context.agent,
        source: { type: "tool", messageID: context.messageID, id: context.id },
      })
      const key = yield* ForkCyberCredentials.loadKey(path.join(global.state, "opencyber", "credential.key"))
      const allowed = ForkCyberWebSession.origin(input.origin)
      const cipher = ForkCyberWebSession.aes(key, { owner, label: input.identity, origin: allowed })
      const lease = yield* ForkCyberWebSession.lease({
        provider: webSessionProvider(store),
        cipher,
        owner,
        label: input.identity,
        origin: allowed,
      })
      return yield* ForkCyberHttpSequence.run(
        lease,
        executor(store, owner, () => httpAssessment(context, "sequence")),
        { steps: input.steps },
      ).pipe(
        Effect.map((result) => ({ content: JSON.stringify(result) })),
        Effect.ensuring(lease.release()),
        Effect.mapError((error) => ForkCyberDiagnostics.toolError(error, "sequence")),
      )
    }),
})
```

The adapter:

```ts
const executor = (store, owner, assessment) => (request) =>
  ForkCyberHttp.run(store, assessment, {
    url: request.url,
    method: request.method,
    headers: request.headers,
    ...(request.body === undefined ? {} : { body: request.body }),
    timeout_ms: request.timeout_ms,
    redirects: request.redirects,
  }).pipe(
    Effect.flatMap(([hop]) =>
      store.readArtifact(owner, hop.capture.response_body).pipe(
        Effect.map((artifact) => ({
          url: hop.capture.url,
          status: hop.capture.status,
          headers: hop.capture.headers,
          body: artifact.bytes.toString("utf8"),
          evidence: hop.output,
        })),
      ),
    ),
  )
```

Also required in the tool layer:

- Declare `sequence` as R1 next to `request` in `decision.ts` (line 79), add it to `assessmentTools` in `policy.ts` (after line 56), and add it to `assess` and `web` in `roles.ts` (lines 57 and 70).
- Require the approved engagement to declare the identity label and an origin in scope. The store is not an authorization boundary.
- Record a `store.start`/`store.finish` pair for the sequence. Its input holds the label, origin and step templates, never session values. The step evidence IDs are the completion evidence.
- Return `lease.describe()` inside the result, not the lease object.
- Run the release in a finalizer and surface a release failure as a tool error.

### Credential store

The cleanest store shape is a dedicated table rather than another rebuild of `engagement_credential`:

```sql
CREATE TABLE IF NOT EXISTS web_session (
  owner TEXT NOT NULL, label TEXT NOT NULL, origin TEXT NOT NULL,
  nonce TEXT NOT NULL, ciphertext TEXT NOT NULL,
  expires_at INTEGER NOT NULL, revoked_at INTEGER,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  PRIMARY KEY(owner, label))
```

1. Add the next free migration step in `store-migrations.ts` after version 16 (line 279). The next free step is 17 in the current tree; version 16 belongs to the OAST core.
2. Add methods in `store-credentials.ts` next to `putCredential` (line 55): `registerWebSession`, `saveWebSession`, `webSession` and `revokeWebSession`. They return metadata only; `ciphertext` never leaves the provider.
3. Attach the module at `store.ts` line 318 and expose it in the return object at line 330.
4. Add the table to `store-archive.ts` export and purge, before `engagement`; a purge that leaves the jar behind lets a later read recover a session for a closed engagement.
5. The provider maps a row to `Stored`, fails on `revoked_at` or `expires_at <= now`, and returns `undefined` only when no row exists.
6. Reuse the existing key file at `path.join(global.state, "opencyber", "credential.key")` with `ForkCyberWebSession.aes`. Do not add a second key. The applied implementation exposes this through `store-web-session.ts` (`keyFile`, `loadKey`, `status`) using the neutral `key-file.ts` helper, so `sequence` stays independent of the retired `cyber_credentials` tool and existing sealed sessions remain readable.
7. The operator registers a session label with its origin and expiry through an operator script, never the model. The model names the label only.

The alternative, a `web_session` value in `engagement_credential`, also needs another CHECK rebuild (versions 11 and 12 show the pattern), an `origin` column and changes to the credential lease. A separate table keeps the credential lease's write-capable refusal and the web session's mutable jar separate.

## Tests

From `packages/core`:

```sh
bun test test/plugin/fork-cyber-http-sequence.test.ts
bun check src/fork-cyber/web-session.ts src/fork-cyber/http-sequence.ts test/plugin/fork-cyber-http-sequence.test.ts
```

The suite uses a fake provider, a fake cipher and a fake executor. It covers:

- Cookie and header injection from a seeded lease, and a release/reload round trip.
- `Set-Cookie` capture, JSON extraction, a header apply and a query apply.
- A failed assertion that stops the sequence and leaves the later step skipped.
- An origin-changing step refused before any request, and a step header that tries to replace the identity.
- An executor error whose message contains a cookie value, returned redacted.
- The 16-step cap and a per-step timeout.
- A path placeholder that would escape its segment, refused before the second request.
- The default AES cipher opening only under the same engagement, label and origin.

Local result on Windows with Bun 1.4.4: 9 tests passed, 52 assertions. The isolated `bun check` passed across 43 files, and `bun typecheck` from `packages/core` passed across 2,197 files.

## Limits

- The jar is one origin by design. A workflow that spans two hosts needs two identities and two sequences; there is no cross-origin cookie transfer.
- Login is not built in. The sequence posts the form the operator or model describes; the tool layer decides which labels are declared.
- The sequence does not follow redirects, run JavaScript, solve MFA or handle OAuth browser flows. Rendered flows require an available external browser integration; no native browser tool is exposed.
- Extraction is JSON, header, cookie or status only. There is no XPath, CSS selector, HTML parsing, regex or multipart parsing.
- Values are strings in memory. Release zeroes nothing; the sealed row is the durable copy. Error text is redacted, but a target that transforms a value can still echo a form the redactor does not know.
- The executor contract assumes a UTF-8 body. Binary responses are evidence, not extractable values.
- The sequence stops on the first failure. There is no retry, branch or loop, and no step can wait for a condition other than its timeout.
- `sequence` is not registered and `request` does not accept an identity yet. The integration above is the remaining work.
- The store adapter must distinguish `no row` from `expired or revoked row`; hiding both as `undefined` turns an expired identity into a fresh anonymous session.
- Session values are injected into the HTTP request, and `ForkCyberHttp.run` stores that request as its input artifact. The jar and header values therefore sit in private evidence, as `request` already does for model-supplied credentials. The sequence never returns them and `cyber_artifacts` redacts matches, but an engagement export can contain the bytes. A redacted record override in `http.ts`, or encryption at rest, is the follow-up.
