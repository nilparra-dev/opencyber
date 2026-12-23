import { expect, test } from "bun:test"
import { Effect } from "effect"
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
          tool: "browse_screenshot",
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
          tool: "http_request",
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
        expect(result.real_captures_count).toBe(2)
        expect(result.rendered_evidence_count).toBe(2)
        expect(existsSync(result.markdown)).toBe(true)
        expect(existsSync(result.html)).toBe(true)

        const md = yield* Effect.promise(() => Bun.file(result.markdown).text())
        const html = yield* Effect.promise(() => Bun.file(result.html).text())

        expect(md).toContain("# Example App Security Assessment")
        expect(md).toContain("Legacy Audit IDOR on /api/invoices/42")
        expect(md).toContain("Exposed Admin Console")
        expect(md).toContain("Real Surface Capture")
        expect(md).toContain("Rendered from Archived Evidence")
        expect(md).toContain("Appendix: Surface Captures")
        expect(md).toContain("Rate limit encountered on /api/login")
        expect(md).not.toContain("SECRET_TOKEN_12345")

        // Ensure XSS payloads in evidence are strictly HTML-escaped in report.html
        expect(html).not.toContain("<script>alert(1)</script>")
        expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;")
        expect(html).toContain("data:image/png;base64,")
        expect(html).toContain("data:image/svg+xml;base64,")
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
        expect(html).toContain("<span class=\"meta-pill\">imported</span>")
        expect(html).toContain("<span class=\"meta-pill\">source: confirmed</span>")
      }),
    ),
  )
})
