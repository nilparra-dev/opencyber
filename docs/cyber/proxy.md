# Intercepting proxy

`proxy` is a local HTTP/1.1 intercepting proxy. It pauses an exchange, returns it to the model, and resumes it after the model edits, forwards, drops or answers it. It is the Burp-style loop built into the harness: request interception, response interception, match and replace, history, and the same scope, pacing and evidence path as `request`.

The proxy does not replace the remaining tools. `replay` is still the replay path for a captured exchange and `compare` compares two captures; the former `cyber_fuzz` and `cyber_interact` tools are retired, and their stored runs and callbacks remain readable as evidence.

## Start it

```json
{ "action": "start" }
```

The result includes `proxy_url`, `bind`, `port`, `loopback_only`, `hold_ms`, `protocols`, `ca_file`, `ca_pem`, `ca_spki`, `leaf_spki`, `pause`, plus the selected interception mode. The listener binds `127.0.0.1` only on a random port unless `port` is supplied; `stop` closes the listener, releases the port and drops pending flows. A client uses it as an HTTP proxy:

```sh
curl -x http://127.0.0.1:54321 --noproxy "" --cacert /path/to/ca.pem https://app.example.test/
```

Use `--noproxy ""` whenever the target is loopback. Most shells export `NO_PROXY=127.0.0.1,localhost,::1`, and curl then ignores `-x` and goes direct. The request looks successful but never reaches the proxy.

On Windows, curl commonly uses Schannel. If `--cacert` fails with `CERT_TRUST_REVOCATION_STATUS_UNKNOWN`, add `--ssl-no-revoke`. That disables the revocation lookup only, not chain verification.

For HTTPS, the proxy terminates TLS with a per-host certificate signed by its own CA. The CA is generated once and reused. It is regenerated when it is close to expiry, so a client trust store may need the new `ca.pem` after that. `ca.pem` is public. `ca-key.pem` is the private half and stays in the same directory; every start tightens the directory to `0700` and key to `0600` on POSIX (on Windows the profile directory ACL protects it). The key is never included in evidence archives or returned by `status`. Do not export or share the key.

### Dedicated Chrome profile

`start` also returns a `browser` object with the profile directory, the Chrome arguments and a ready-to-run `command`. It opens a dedicated Chrome with the proxy and the proxy CA pinned. If you already use an external Browse MCP, install its extension once in that profile and pair it with `browse`; OpenCyber does not download or register Browse automatically. This keeps the proxy CA out of your personal browser.

Before running `browser.command`, run `browser.pair_command` (`browse pair`) and capture the pairing code. Give the code to the operator before or while the extension page opens. The code is valid for 10 minutes. Set `intercept` to `off` while pairing the extension; the Chrome Web Store page otherwise pauses in the proxy. Turning interception off now releases any flow that was already paused.

```json
{
  "profile": "<data>/opencyber/assessment-chrome",
  "args": [
    "--user-data-dir=<data>/opencyber/assessment-chrome",
    "--proxy-server=http://127.0.0.1:54321",
    "--proxy-bypass-list=127.0.0.1;localhost;::1",
    "--ignore-certificate-errors-spki-list=<leaf_spki>",
    "--disable-quic",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"
  ],
  "command": "Start-Process chrome.exe -ArgumentList '...'",
  "extension": "https://chromewebstore.google.com/detail/mfnicocicmmlkpjnaffgihfjhdgjkdjg",
  "pair_command": "browse pair"
}
```

Run `browser.command` from the start result. It opens Chrome with the dedicated profile and the extension page. If you use the optional external Browse MCP, add its extension once. From then on, that Chrome profile sends HTTP and HTTPS through `proxy`, and the proxy accepts its own CA without touching the Windows certificate store.

The profile and any external Browse pairing persist across OpenCyber sessions. The proxy port and leaf key change on every start, so relaunch the dedicated Chrome with the new `browser.command`. Close the old dedicated Chrome first; Chrome reuses an existing process with the same profile and ignores the new proxy arguments. You do not need to install the extension or enter a pairing code again unless you delete the profile, remove the extension or unpair the browser.

`--ignore-certificate-errors-spki-list` is scoped to that Chrome process and the proxy's leaf public key. Chromium checks the leaf certificate, not the CA, so the proxy uses one leaf key for every host and `leaf_spki` identifies it. The CA still signs each host certificate and the proxy still verifies the real upstream certificate. Do not use `--ignore-certificate-errors`, which disables verification for every certificate. The dedicated profile has no personal logins unless you add them. The bypass list keeps the local browse relay out of the proxy, and `--disable-quic` keeps Chrome from sending HTTP/3 outside it. WebSockets still fail because the proxy rejects upgrades.

If the proxy restarts, its leaf key changes. Relaunch the dedicated Chrome with the new `browser.command` before continuing.

Because loopback is bypassed, a local target that must reach the proxy needs a non-loopback hostname. `localtest.me` resolves to `127.0.0.1`: keep the target on `127.0.0.1:8787` and browse to `http://localtest.me:8787/...`. The proxy resolves that name to `127.0.0.1` and captures the request.

The external browse extension is installed from the Chrome Web Store (`mfnicocicmmlkpjnaffgihfjhdgjkdjg`) by the operator when they choose to use it; it is not downloaded by OpenCyber. External MCP servers, including Browse, are counted apart from the 11 native tools and are available only when the operator configures them.

### Personal browser

Installing `ca.pem` in the Windows `CurrentUser` root store works with your everyday Chrome, but it is a persistent trust anchor for every app that uses that store. It does not scope the proxy to the engagement. Use the dedicated Chrome profile above unless you explicitly accept that tradeoff.

The proxy lives until `stop` or plugin shutdown. `status` reports the URL, pending flows and rule count.

Start the client detached before calling `next`. A foreground client waits for the response, so the model cannot call `next` until the 120-second hold expires. In Code Mode the `shell` tool may not expose `background`, so use the host's detached-process mechanism. On Windows PowerShell:

```powershell
$out = "$env:TEMP\proxy.out"
$err = "$env:TEMP\proxy.err"
Start-Process -FilePath curl.exe -ArgumentList '-sS --noproxy "" -x http://127.0.0.1:54321 -H "X-Test: before" -d "before" http://127.0.0.1:8787/hello' -RedirectStandardOutput $out -RedirectStandardError $err -NoNewWindow
```

Pass `-ArgumentList` as one string when an argument contains a space. An array joins its entries without adding quotes, and curl then reads `X-Test:` and `before` as separate arguments.

## Intercept a flow

`intercept` starts as `request`. The other modes are `off`, `response` and `both`.

`pause` on `start` limits which URLs pause. It accepts hosts or URL prefixes. An empty list pauses everything. Non-matching traffic still forwards and is recorded in history, so a dedicated browser's background traffic does not have to be forwarded by hand.

```json
{ "action": "start", "intercept": "request", "pause": ["app.example.test", "localtest.me"] }
```

Switching `intercept` to `off` releases every flow that is already paused and returns `released` with the count. The model does not need to forward them one by one.

```json
{ "action": "next", "phase": "request", "timeout_ms": 30000 }
```

`next` waits for a paused exchange and returns its flow ID, method, URL, headers and a body preview. The body preview is limited to 16 KiB; the original bytes stay in the request that the proxy holds. Sensitive header values are shown as `[REDACTED]`.

Resume it with `forward`:

```json
{
  "action": "forward",
  "flow": "flow-id",
  "request": {
    "headers": [{ "name": "X-Test", "value": "1" }],
    "remove_headers": ["X-Old"],
    "body": "changed body"
  }
}
```

`headers` contains overrides. It does not replace the whole header list, so a model can change one header without resending a session cookie or token. `remove_headers` removes names. `body` replaces the body and accepts UTF-8 text or `{ "base64": "..." }`.

Do not set `Host`, `Content-Length`, `Transfer-Encoding`, `Connection` or `Content-Encoding`. The transport owns those, and the proxy recalculates framing after a body edit. A forward that tries to set one is rejected with an input error, and the flow stays pending so it can be retried.

`drop` closes the client connection. `respond` sends a synthetic response and never contacts the target:

```json
{ "action": "respond", "flow": "flow-id", "status": 418, "body": "teapot" }
```

A paused flow is held for `hold_ms` (120 seconds by default). After that the proxy forwards it unchanged and records `timed_out`; `status` reports `hold_ms` and `pending`.

With `response` or `both`, the same loop runs after the target responds. The response flow carries the upstream status, headers, body preview and evidence ID. `forward` accepts `status`, `headers`, `remove_headers` and `body`. The original upstream response stays in evidence; an edited body is stored as a separate artifact.

`history` returns the newest flows first, up to 50 per page. It defaults to a compact summary and accepts a filter:

```json
{
  "action": "history",
  "filter": { "url_contains": "github.com", "status": 200 },
  "detail": "summary",
  "limit": 20
}
```

Filters are `url_contains`, `host`, `method`, `status`, `outcome`, `phase` and `edited`. Use `detail: "full"` for headers and the full body preview, or `get` with a flow ID for one full flow. Every flow distinguishes `request_source`/`response_source` (`original`, `modified`, `synthetic` or `not_available`), `request_modified`, `response_modified`, `request_rules_applied` and `response_rules_applied`, so an upstream response, a modified response and a synthetic response are never conflated. With interception off, every exchange still appears in history with its evidence ID. For an edited request, history shows the final headers and body that were sent, and `edited_artifact` points at the stored request artifact. For an edited response, history shows the final status, headers and body, and `edited_artifact` points at the stored response body. The original upstream response stays in `evidence`. A forwarded flow's `evidence` ID is an HTTP output artifact, so `replay` can repeat it with another account or another body.

## Rules

Rules apply before interception, so traffic can flow unattended and the model only reviews what matters. This is the match-and-replace path:

```json
{
  "action": "rules",
  "rules": [
    {
      "phase": "request",
      "match": { "url_prefix": "https://app.example.test/", "methods": ["POST"] },
      "set_headers": [{ "name": "X-Environment", "value": "staging" }]
    },
    {
      "phase": "response",
      "match": { "url_prefix": "https://app.example.test/" },
      "set_headers": [{ "name": "X-Reviewed", "value": "true" }],
      "replace_body": { "search": "production", "replace": "staging" }
    }
  ]
}
```

Rules are ordered. `match` supports a URL prefix, methods, one header (name and optional substring) and a body substring. `replace_body` is an exact string replacement over UTF-8 bodies; binary bodies are left unchanged. At most 32 rules are accepted. Setting the rules replaces the previous set.

`set_headers` cannot change transport headers such as `Host`, `Content-Length`, `Transfer-Encoding`, `Connection` or `Content-Encoding`. The transport owns those.

## Scope, evidence and limits

Every forwarded hop goes through the same `ForkCyberHttp` path as `request`: the destination is checked against the engagement scope, DNS answers are checked and the chosen address is pinned, and the shared `max_rps` budget applies. A CONNECT to an out-of-scope host is refused before the TLS handshake. Changing the URL in a flow is checked again.

The proxy only accepts HTTP/1.1 over HTTP and HTTPS. WebSocket upgrades, h2c/HTTP/2, other protocol upgrades and malformed protocol attempts receive an explicit HTTP error instead of a silent close and are counted in `status.protocols.unsupported` (`websocket`, `upgrade`, `http2`, `parse_error`) with `last_unsupported`; `status.protocols.supported` is `["http/1.1"]`. The client must trust the proxy CA for HTTPS. TLS verification to the target remains enabled; there is no insecure switch.

Request bodies are limited to 1 MiB, responses to 4 MiB, and a flow carries at most 64 request headers. GET and HEAD bodies are rejected by the underlying HTTP client; use POST or a form when a body edit is part of the test. At most 64 CONNECT tunnels stay open at once. A truncated response is marked with `x-opencyber-truncated: true`. The response is normalized to identity encoding when the target sends gzip, deflate or br.

The proxy binds localhost. Any local process that can reach the port can use it while it runs, and the engagement scope still applies. In free mode no permission prompt appears. In assessment mode the tool is R1, keeps scope and evidence, and asks for the usual origin permission instead of a prompt per request. The operator is still responsible for authorizing the engagement.

## Browser smoke test

For a dedicated Chrome run:

1. `start` with `intercept: "off"` and `pause` set to the exact target URLs, for example `["http://localtest.me:8787/hello", "https://github.com/"]`. Only those URLs pause later; Chrome background traffic forwards and is recorded.
2. Run `browse pair`, capture the pairing code, then run `browser.command`. Give the operator the code.
3. The operator installs the browse extension in the dedicated profile and enters the code.
4. `browse.status` lists the new browser. Use its id or name when opening tabs, so the personal browser is left alone.
5. Load the setup page while interception is off. Set `intercept` to `request` before the request you want to edit.
6. Use `next`, `forward`, `drop` or `respond`. `history` with a filter and `detail: "summary"` finds the flow; `get` returns its full headers and body.
7. Set `intercept` to `off` to release any remaining paused flow, then wait for the browser to settle.

The local target should use a non-loopback hostname such as `localtest.me`; loopback is on the proxy bypass list so the browse relay keeps working. For a body edit, submit a POST form. A top-level GET navigation cannot carry a body through the HTTP client.

## Validation

Run from `packages/core`:

```sh
bun test test/plugin/fork-cyber-proxy.test.ts test/plugin/fork-cyber-architecture.test.ts test/plugin/fork-cyber-decision.test.ts
```

The proxy suite covers plain HTTP forwarding, request interception and edits, response interception, synthetic responses, drops, rules, HTTPS interception with a generated CA, CA reuse and out-of-scope CONNECT refusal. It also checks that a transport-header mistake returns an input error and leaves the flow pending, and that history shows the final request and response with their edited artifacts. The TLS fixture under `test/fixture/fork-cyber-tls-*.pem` is public test material.
