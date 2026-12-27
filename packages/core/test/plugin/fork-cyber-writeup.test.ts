import { expect, test } from "bun:test"
import { Effect } from "effect"
import { mkdir } from "node:fs/promises"
import { existsSync } from "node:fs"
import path from "node:path"
import { ForkCyberStore } from "@opencode/core/fork-cyber/store"
import { ForkCyberWriteup } from "@opencode/core/fork-cyber/writeup"
import { tmpdirScoped } from "../fixture/tmpdir"

const PNG_1X1 = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
  "base64",
)

test("writeup exports Markdown, HTML, real screenshots, rendered SVG evidence cards, and external findings", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const db = path.join(tmp.path, "evidence.sqlite")
        const store = yield* ForkCyberStore.open(db)
        const owner = "ses_writeup"

        yield* store.start({
          id: "exec-web",
          owner,
          session: owner,
          agent: "cyber-free",
          tool: "cyber_browser",
          input: { url: "https://app.example.test/admin" },
        })
        const [pngRow] = yield* store.artifact(owner, "exec-web", "browser.screenshot", PNG_1X1, "image/png")
        yield* store.finish(owner, "exec-web", "completed", { ok: true })

        yield* store.start({
          id: "exec-appendix",
          owner,
          session: owner,
          agent: "cyber-free",
          tool: "browse_screenshot",
          input: { url: "https://app.example.test/" },
        })
        yield* store.artifact(owner, "exec-appendix", "browser.screenshot", PNG_1X1, "image/png")
        yield* store.finish(owner, "exec-appendix", "completed", { ok: true })

        yield* store.start({
          id: "exec-cli",
          owner,
          session: owner,
          agent: "cyber-free",
          tool: "request",
          input: { url: "https://api.example.test/v1/echo" },
        })
        const [cliRow] = yield* store.finish(owner, "exec-cli", "completed", {
          request: "GET /v1/echo?q=<script>alert(1)</script> HTTP/1.1",
          response: "200 OK\nAuthorization: Bearer SECRET_TOKEN_12345\n\n<script>alert(1)</script>",
        })

        yield* store.finding(owner, {
          id: "f-web",
          revision: 0,
          title: "Exposed Admin Console",
          status: "candidate",
          rationale: "Unauthenticated access to /admin panel.",
          evidence: [pngRow!.id],
          metadata: {
            severity: "high",
            cvss_score: 8.2,
            cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
            cwe: "CWE-306",
            remediation: "Require administrator authentication on /admin.",
          },
        })

        yield* store.finding(owner, {
          id: "f-api",
          revision: 0,
          title: "Reflected Payload in Echo API",
          status: "candidate",
          rationale: "API reflects unsanitized HTML payload.",
          evidence: [cliRow!.id],
          metadata: { severity: "medium", cwe: "CWE-79" },
        })

        yield* store.append(owner, "Rate limit encountered on /api/login after 50 requests.")

        const outDir = path.join(tmp.path, "reports", "custom-writeup")
        const result = yield* ForkCyberWriteup.generate({
          store,
          owner,
          directory: tmp.path,
          configDir: tmp.path,
          cyberMode: "free",
          report: { limitations: ["Production database mutation was out of scope."] },
          input: {
            title: "Example App Security Assessment",
            target: "app.example.test",
            author: "Security Team",
            output_dir: outDir,
            render_pdf: false,
            extra_findings: [
              {
                title: "Legacy Audit IDOR on /api/invoices/42",
                severity: "critical",
                cvss_score: 9.1,
                asset: "https://app.example.test/api/invoices/42",
                impact: "Any authenticated user can read another tenant's invoices.",
                reproduction: "Replay GET /api/invoices/42 with User B session cookie.",
                remediation: "Enforce tenant ownership check before returning invoice records.",
                raw_evidence: "GET /api/invoices/42 -> 200 OK {\"tenant\":\"other\"}",
              },
            ],
          },
        })

        expect(result.findings_count).toBe(3)
        // Linked finding screenshot only; the unlinked appendix capture is excluded by default.
        expect(result.real_captures_count).toBe(1)
        expect(result.rendered_evidence_count).toBe(2)
        expect(existsSync(result.markdown)).toBe(true)
        expect(existsSync(result.html)).toBe(true)
        expect(result.excluded_defaults.notes).toMatchObject({ count: 1, opt_in_field: "include_notes" })
        expect(result.excluded_defaults.unlinked_captures).toMatchObject({
          count: 1,
          opt_in_field: "include_unlinked_captures",
        })

        const md = yield* Effect.promise(() => Bun.file(result.markdown).text())
        const html = yield* Effect.promise(() => Bun.file(result.html).text())

        expect(md).toContain("# Example App Security Assessment")
        expect(md).toContain("Legacy Audit IDOR on /api/invoices/42")
        expect(md).toContain("Exposed Admin Console")
        expect(md).toContain("Real Surface Capture")
        expect(md).toContain("Rendered from Archived Evidence")
        // Private notes and captures not linked to any finding stay out of shared reports by default.
        expect(md).not.toContain("Appendix: Surface Captures")
        expect(md).not.toContain("Rate limit encountered on /api/login")
        expect(md).not.toContain("SECRET_TOKEN_12345")

        // Ensure XSS payloads in evidence are strictly HTML-escaped in report.html
        expect(html).not.toContain("<script>alert(1)</script>")
        expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;")
        expect(html).toContain("data:image/png;base64,")
        // Text evidence is printed as text; the rendered card stays in assets/ for Markdown.
        expect(html).not.toContain("data:image/svg+xml;base64,")
        expect(html).not.toContain("Rate limit encountered on /api/login")

        const explicit = yield* ForkCyberWriteup.generate({
          store,
          owner,
          directory: tmp.path,
          configDir: tmp.path,
          cyberMode: "free",
          report: { limitations: ["Production database mutation was out of scope."] },
          input: {
            title: "Example App Security Assessment (with private appendices)",
            output_dir: path.join(tmp.path, "reports", "custom-writeup-explicit"),
            render_pdf: false,
            include_notes: true,
            include_unlinked_captures: true,
          },
        })
        expect(explicit.real_captures_count).toBe(2)
        expect(explicit.excluded_defaults).toEqual({ notes: null, unlinked_captures: null })
        const explicitMd = yield* Effect.promise(() => Bun.file(explicit.markdown).text())
        expect(explicitMd).toContain("Appendix: Surface Captures")
        expect(explicitMd).toContain("Rate limit encountered on /api/login")
      }),
    ),
  )
})

test("imported findings stay unverified and preserve the source-declared status as metadata", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const result = yield* ForkCyberWriteup.generate({
          store,
          owner: "ses_imported",
          directory: tmp.path,
          configDir: tmp.path,
          cyberMode: "free",
          report: {},
          input: {
            output_dir: path.join(tmp.path, "reports", "imported-writeup"),
            render_pdf: false,
            extra_findings: [
              { title: "Only a title from an external report" },
              {
                title: "Source calls this confirmed without local evidence",
                status: "confirmed",
                rationale: "Copied from an external report.",
              },
            ],
          },
        })

        expect(result.findings).toHaveLength(2)
        expect(result.findings[0]).toMatchObject({
          code: "F-001",
          title: "Only a title from an external report",
          severity: "info",
          status: "imported",
          imported: true,
        })
        expect(result.findings[0]?.source_status).toBeUndefined()
        expect(result.findings[1]).toMatchObject({
          code: "F-002",
          title: "Source calls this confirmed without local evidence",
          severity: "info",
          status: "imported",
          imported: true,
          source_status: "confirmed",
        })
        expect(result.findings[1]?.visuals).toEqual([
          { file: expect.any(String), provenance: "rendered_evidence" },
        ])
        expect(result.findings.some((finding) => finding.status === "confirmed")).toBe(false)
        const md = yield* Effect.promise(() => Bun.file(result.markdown).text())
        const html = yield* Effect.promise(() => Bun.file(result.html).text())
        expect(md).toContain("- **Status:** imported")
        expect(md).toContain("source declared confirmed; not independently verified by OpenCyber")
        expect(md).not.toContain("- **Status:** confirmed")
        expect(html).toContain("<tr><th>Status</th><td>Imported</td></tr>")
        expect(html).toContain("<tr><th>Declared by source</th><td>Confirmed</td></tr>")
      }),
    ),
  )
})

test("HTTP evidence reads as a request and its response, in the order they were sent", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const owner = "ses_http"
        const capture = Effect.fnUntraced(function* (id: string, route: string, sentAt: number) {
          const url = `https://app.example.test${route}`
          yield* store.start({ id, owner, session: owner, agent: "build", tool: "request", input: { url } })
          const [sent] = yield* store.artifact(
            owner,
            id,
            "http.request",
            Buffer.from(JSON.stringify({ url, method: "GET", headers: { Authorization: "Bearer SECRET_TOKEN_12345" } })),
            "application/json",
          )
          const [received] = yield* store.artifact(
            owner,
            id,
            "http.response.body",
            Buffer.from('{"owner":"ana","note":"<b>x</b>"}'),
            "application/json",
          )
          const [output] = yield* store.finish(owner, id, "completed", {
            format: "opencyber-http-v1",
            execution: id,
            request_artifact: sent!.id,
            response_body: received!.id,
            url,
            status: 200,
            http_version: "1.1",
            headers: ["Content-Type", "application/json", "Set-Cookie", "sid=SECRET_COOKIE", "Connection", "close"],
            bytes: 33,
            sha256: "0".repeat(64),
            address: "192.0.2.1",
            elapsed_ms: 3,
            admitted_at: sentAt,
            media_type: "application/json",
            request_method: "GET",
            scope: {
              engagement: "http",
              authorized_by: "operator",
              authorization_ref: "test",
              scope: { domains: ["app.example.test"], cidrs: [], excluded: [] },
              rules_of_engagement: { no_dos: true, max_rps: 1, window: "test", contact: "operator" },
            },
          })
          return output!.id
        })
        const later = yield* capture("exec-later", "/api/second", 2000)
        const earlier = yield* capture("exec-earlier", "/api/first", 1000)
        yield* store.finding(owner, {
          id: "f-http",
          revision: 0,
          title: "Readable exchange",
          status: "candidate",
          rationale: "Two recorded requests",
          evidence: [later, earlier],
        })
        const result = yield* ForkCyberWriteup.generate({
          store,
          owner,
          directory: tmp.path,
          configDir: tmp.path,
          cyberMode: "free",
          report: {},
          input: { output_dir: path.join(tmp.path, "reports", "http"), render_pdf: false },
        })
        const html = yield* Effect.promise(() => Bun.file(result.html).text())
        const md = yield* Effect.promise(() => Bun.file(result.markdown).text())
        for (const text of [html, md]) {
          expect(text).toContain("GET /api/first HTTP/1.1")
          expect(text.indexOf("GET /api/first HTTP/1.1")).toBeLessThan(text.indexOf("GET /api/second HTTP/1.1"))
          expect(text).toContain("Authorization: [REDACTED]")
          expect(text).not.toContain("SECRET")
          expect(text).not.toContain("opencyber-http-v1")
          expect(text).not.toContain("Connection: close")
        }
        expect(html).toContain("Figure F-001.1. GET /api/first, answered 200.")
        expect(html).toContain("&lt;b&gt;x&lt;/b&gt;")
      }),
    ),
  )
})

test("JSON, Markdown and HTML share one status and evidence projection for a mixed audit", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const owner = "ses_mixed"
        const validation = {
          task: "validation-task",
          asset: "app.example.test",
          method: "dynamic" as const,
          identity: "peer account",
          expected: "the peer request is denied",
          observed: "the owner item is returned to the peer",
          impact: "a peer identity reads another account's item",
          controls: "the owner request succeeds and the anonymous request is denied",
          reproduction: "repeat the recorded request as the peer account",
          remediation: "check object ownership before returning the item",
        }
        const validator = { owner, session: "validator", agent: "cyber-validate" }
        yield* store.coordination.run(validator, {
          action: "create",
          key: "validation-task",
          asset: validation.asset,
          phase: "cyber-validate",
          procedure: "Reproduce the fixture claim with a healthy control",
          hypothesis: "A peer identity reads another account's item",
        })
        yield* store.coordination.run(validator, { action: "claim", key: "validation-task", revision: 1 })
        yield* store.start({
          id: "validation-execution",
          owner,
          session: validator.session,
          agent: validator.agent,
          tool: "read",
          input: {},
        })
        const output = (yield* store.finish(owner, "validation-execution", "completed", {
          note: "fixture validation output",
        }))[0]!.id
        yield* store.coordination.run(validator, {
          action: "complete",
          key: "validation-task",
          revision: 2,
          outcome: "supported",
          rationale: "The peer read the owner item and the healthy control denied it",
          evidence: [output],
        })
        yield* store.start({
          id: "shot-execution",
          owner,
          session: owner,
          agent: "build",
          tool: "browse_screenshot",
          input: {},
        })
        const shot = (yield* store.artifact(owner, "shot-execution", "browser.screenshot", PNG_1X1, "image/png"))[0]!.id
        yield* store.finish(owner, "shot-execution", "completed", { ok: true })
        const findingInput = (id: string, title: string, status: "candidate" | "confirmed" | "discarded", rationale: string, evidence: readonly string[]) => ({
          id,
          revision: status === "confirmed" ? 1 : 0,
          title,
          status,
          rationale,
          evidence,
          ...(status === "confirmed" ? { validation } : {}),
        })
        yield* store.finding(owner, findingInput("f-confirmed", "Confirmed", "candidate", "Confirmed rationale", [output]))
        yield* store.advice.review(
          owner,
          { session: "critic", agent: "cyber-critic" },
          {
            finding: "f-confirmed",
            revision: 1,
            validation,
            evidence: [output],
            verdict: "support",
            reasons: "Reproduced from the recorded output",
            control: "The healthy control denied the peer identity",
          },
        )
        yield* store.finding(owner, findingInput("f-confirmed", "Confirmed", "confirmed", "Confirmed rationale", [output]))
        yield* store.finding(owner, findingInput("f-candidate", "Candidate", "candidate", "Candidate rationale", []))
        yield* store.finding(owner, findingInput("f-discarded", "Discarded", "discarded", "", []))
        const result = yield* ForkCyberWriteup.generate({
          store,
          owner,
          directory: tmp.path,
          configDir: tmp.path,
          cyberMode: "free",
          report: {},
          input: {
            output_dir: path.join(tmp.path, "reports", "mixed-writeup"),
            render_pdf: false,
            finding_screenshots: [{ finding_id: "f-confirmed", artifact_id: shot }],
            extra_findings: [
              {
                title: "Imported",
                status: "confirmed",
                rationale: "External report claim without local evidence",
              },
            ],
          },
        })
        expect(result.summary).toEqual({
          findings: 4,
          by_status: { confirmed: 1, candidate: 1, discarded: 1, imported: 1 },
          by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 4 },
          evidence: { real_captures: 1, rendered_representations: 2 },
        })
        expect(result.findings_count).toBe(4)
        expect(result.real_captures_count).toBe(1)
        expect(result.rendered_evidence_count).toBe(2)
        expect(result.findings_by_status).toEqual(result.summary.by_status)
        expect(result.evidence_summary).toEqual(result.summary.evidence)
        const md = yield* Effect.promise(() => Bun.file(result.markdown).text())
        const html = yield* Effect.promise(() => Bun.file(result.html).text())
        for (const text of ["Confirmed", "Candidate", "Discarded", "Imported"]) {
          expect(md).toContain(`| ${text} | 1 |`)
          expect(html).toContain(`<tr><td>${text}</td><td>1</td></tr>`)
        }
        expect(md).toContain("| Real captures | 1 |")
        expect(md).toContain("| Rendered evidence representations | 2 |")
        expect(html).toContain("<tr><td>Real captures</td><td>1</td></tr>")
        expect(html).toContain("<tr><td>Rendered evidence representations</td><td>2</td></tr>")
      }),
    ),
  )
})

test("an empty audit reports consistent zero counts in JSON, Markdown and HTML", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const result = yield* ForkCyberWriteup.generate({
          store,
          owner: "ses_empty",
          directory: tmp.path,
          configDir: tmp.path,
          cyberMode: "free",
          report: {},
          input: {
            output_dir: path.join(tmp.path, "reports", "empty-writeup"),
            render_pdf: false,
          },
        })
        expect(result.summary).toEqual({
          findings: 0,
          by_status: { confirmed: 0, candidate: 0, discarded: 0, imported: 0 },
          by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
          evidence: { real_captures: 0, rendered_representations: 0 },
        })
        expect(result.findings_count).toBe(0)
        expect(result.real_captures_count).toBe(0)
        expect(result.rendered_evidence_count).toBe(0)
        const md = yield* Effect.promise(() => Bun.file(result.markdown).text())
        const html = yield* Effect.promise(() => Bun.file(result.html).text())
        expect(md).toContain("_No findings recorded._")
        expect(md).toContain("| Imported | 0 |")
        expect(md).toContain("| Rendered evidence representations | 0 |")
        expect(html).toContain('<p class="muted">No findings recorded.</p>')
        expect(html).toContain("<tr><td>Imported</td><td>0</td></tr>")
        expect(html).toContain("<tr><td>Rendered evidence representations</td><td>0</td></tr>")
      }),
    ),
  )
})

test("writeup preview lists included and excluded material without writing or asking approval", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const owner = "ses_preview"
        yield* store.start({
          id: "preview-run",
          owner,
          session: owner,
          agent: "build",
          tool: "request",
          input: {},
        })
        const output = (yield* store.finish(owner, "preview-run", "completed", { ok: true }))[0]!.id
        yield* store.artifact(owner, "preview-run", "browser.screenshot", PNG_1X1, "image/png")
        yield* store.finding(owner, {
          id: "preview-finding",
          revision: 0,
          title: "Preview finding",
          status: "candidate",
          rationale: "Visible in preview.",
          evidence: [output],
        })
        yield* store.append(owner, "Private operator note that must stay excluded.")
        const previewDir = path.join(tmp.path, "reports", "preview-only")
        const preview = yield* ForkCyberWriteup.generate({
          store,
          owner,
          directory: tmp.path,
          configDir: tmp.path,
          cyberMode: "assessment",
          report: {},
          input: {
            output_dir: previewDir,
            preview: true,
            render_pdf: false,
          },
        })
        expect(preview).toMatchObject({
          status: "preview",
          written: false,
          output_dir: previewDir,
          files: {
            markdown: path.join(previewDir, "report.md"),
            html: path.join(previewDir, "report.html"),
            pdf: null,
          },
          findings_count: 1,
          included: { notes: 0, unlinked_captures: 0 },
          excluded_defaults: {
            notes: { count: 1, opt_in_field: "include_notes" },
            unlinked_captures: { count: 1, opt_in_field: "include_unlinked_captures" },
          },
        })
        expect(preview.findings[0]).toMatchObject({ id: "preview-finding", title: "Preview finding" })
        expect(existsSync(previewDir)).toBe(false)

        const external = path.join(tmp.path, "external-preview")
        const externalPreview = yield* ForkCyberWriteup.generate({
          store,
          owner,
          directory: tmp.path,
          configDir: tmp.path,
          cyberMode: "assessment",
          report: {},
          input: { output_dir: external, preview: true, render_pdf: false },
        })
        expect(externalPreview).toMatchObject({
          status: "preview",
          written: false,
          output_dir: null,
          files: null,
          destination: {
            status: "requires_approval",
            requested: external,
            reason: "approval_required",
          },
        })
        expect(existsSync(external)).toBe(false)

        const optedIn = yield* ForkCyberWriteup.generate({
          store,
          owner,
          directory: tmp.path,
          configDir: tmp.path,
          cyberMode: "free",
          report: {},
          input: {
            output_dir: path.join(tmp.path, "reports", "opted-in-preview"),
            preview: true,
            include_notes: true,
            include_unlinked_captures: true,
            render_pdf: false,
          },
        })
        expect(optedIn.excluded_defaults).toEqual({ notes: null, unlinked_captures: null })
        expect(optedIn.included).toMatchObject({ notes: 1, unlinked_captures: 1 })
      }),
    ),
  )
})

test("a failed PDF render preserves Markdown and HTML and reports the failure", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const store = yield* ForkCyberStore.open(path.join(tmp.path, "evidence.sqlite"))
        const previous = process.env.OPENCYBER_TEST_BROWSER
        process.env.OPENCYBER_TEST_BROWSER = process.execPath
        yield* Effect.addFinalizer(() =>
          Effect.sync(() => {
            if (previous === undefined) delete process.env.OPENCYBER_TEST_BROWSER
            else process.env.OPENCYBER_TEST_BROWSER = previous
          }),
        )
        yield* store.start({
          id: "pdf-run",
          owner: "ses_pdf",
          session: "ses_pdf",
          agent: "build",
          tool: "request",
          input: {},
        })
        const output = (yield* store.finish("ses_pdf", "pdf-run", "completed", { ok: true }))[0]!.id
        yield* store.finding("ses_pdf", {
          id: "pdf-finding",
          revision: 0,
          title: "PDF failure keeps html and markdown",
          status: "candidate",
          rationale: "Fixture",
          evidence: [output],
        })
        const result = yield* ForkCyberWriteup.generate({
          store,
          owner: "ses_pdf",
          directory: tmp.path,
          configDir: tmp.path,
          cyberMode: "free",
          report: {},
          input: {
            output_dir: path.join(tmp.path, "reports", "pdf-failure"),
            render_pdf: true,
          },
        })
        expect(result).toMatchObject({
          pdf: null,
          pdf_status: "failed",
          pdf_note: expect.stringContaining("report.html and report.md were preserved"),
        })
        expect(result.pdf_error).toBeString()
        expect(existsSync(result.markdown)).toBe(true)
        expect(existsSync(result.html)).toBe(true)
        expect(existsSync(path.join(result.output_dir ?? "", "report.pdf"))).toBe(false)
        const markdown = yield* Effect.promise(() => Bun.file(result.markdown).text())
        expect(markdown).toContain("PDF failure keeps html and markdown")
      }),
    ),
  )
})

test("writeup exports from archived evidence with network disabled and no browser", async () => {
  await Effect.runPromise(
    Effect.scoped(
      Effect.gen(function* () {
        const tmp = yield* tmpdirScoped()
        const config = path.join(tmp.path, "config")
        yield* Effect.promise(() => mkdir(config, { recursive: true }))
        yield* Effect.promise(() =>
          Bun.write(
            path.join(config, "opencyber-browser.jsonc"),
            JSON.stringify({ executable: path.join(tmp.path, "missing-browser") }),
          ),
        )
        const env = { ...process.env }
        delete env.OPENCYBER_TEST_BROWSER
        const child = Bun.spawn(
          [
            process.execPath,
            "--preload",
            path.resolve(import.meta.dir, "../fixture/fork-cyber-disable-network.ts"),
            path.resolve(import.meta.dir, "../fixture/fork-cyber-offline-export.ts"),
            tmp.path,
          ],
          { stdout: "pipe", stderr: "pipe", env },
        )
        const [stdout, stderr, exitCode] = yield* Effect.promise(() =>
          Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]),
        )
        if (exitCode !== 0) throw new Error(`offline export failed with exit ${exitCode}: ${stderr}`)
        expect(stderr).not.toContain("network disabled")
        const result = JSON.parse(stdout.trim().split("\n").at(-1)!)
        expect(result).toMatchObject({
          pdf: null,
          coverage: "not_evaluated",
          obligation: "not_evaluated",
          findings_count: 1,
        })
        expect(result.pdf_note).toContain("No headless")
        const md = yield* Effect.promise(() => Bun.file(result.markdown).text())
        expect(md).toContain("Offline report")
        expect(md).toContain("Archived candidate")
        expect(md).toContain("Coverage not evaluated: no historical task coverage")
        expect(md).toContain("Absence of obligations is not complete coverage.")
        expect(md).not.toContain("SECRET")
      }),
    ),
  )
})
